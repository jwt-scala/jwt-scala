package pdi.jwt

import java.math.BigInteger
import java.security.interfaces.{
  ECPrivateKey,
  ECPublicKey,
  RSAPrivateCrtKey,
  RSAPrivateKey,
  RSAPublicKey
}
import java.security.spec.{
  ECFieldFp,
  ECPoint,
  ECPrivateKeySpec,
  ECPublicKeySpec,
  PKCS8EncodedKeySpec,
  RSAPrivateCrtKeySpec,
  RSAPrivateKeySpec,
  X509EncodedKeySpec
}
import java.security.{
  GeneralSecurityException,
  KeyFactory,
  MessageDigest,
  PrivateKey,
  PublicKey,
  Signature
}
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import scala.annotation.nowarn
import scala.util.{Success, Try}

import pdi.jwt.algorithms.*
import pdi.jwt.exceptions.*

/** A JSON Web Key as defined by [[https://www.rfc-editor.org/rfc/rfc7517 RFC 7517]].
  *
  * The `RSA`, `EC`, `OKP` and `AKP` key types are modelled by [[AsymmetricJwk]], and the `oct` key
  * type by [[SymmetricJwk]]. An asymmetric key always has public parameters and may also hold a
  * private key, see [[AsymmetricJwk.privateKey]]. For `RSA` keys, the private parameters `d`, `p`,
  * `q`, `dp`, `dq` and `qi` are read and written, and they must be all there or, for the CRT
  * members, none; the `oth` member of multi-prime keys is ignored. For `AKP` keys the private
  * parameter is the `priv` seed.
  *
  * [[toJson]] only ever writes the public parameters, so nothing for a symmetric key but its
  * metadata. Use `formatJwk` of the JSON modules with [[JwkFormatOptions.withIncludePrivate]] to
  * write the private ones, and the secret of a symmetric key.
  *
  * The certificate members `x5c`, `x5t`, `x5t#S256` and `x5u` are ignored too: no certificate chain
  * is read, validated or checked against the key, and they are never written by `toJson`.
  *
  * Keys are immutable values. Use the companion factories to construct them, named accessors to
  * inspect them and `withKeyId`, `withUse`, `withAlgorithm` or `withKeyOperations` to update their
  * metadata. They deliberately do not expose case-class `copy`, extractors or `Product` APIs, so
  * that the model can evolve without changing those public signatures.
  */
sealed trait Jwk {

  /** The `kid` member. */
  def keyId: Option[String]

  /** The `use` member. */
  def use: Option[JwkUse]

  /** The raw `alg` member, which may name a non-signature algorithm. */
  def algorithm: Option[String]

  /** The `key_ops` member, `None` when absent. */
  def keyOperations: Option[Set[String]]

  /** The public key of this JWK.
    *
    * Only asymmetric keys have one, a symmetric key throws.
    *
    * @throws java.security.spec.InvalidKeySpecException
    *   if the JDK refuses the parameters as a key
    * @throws java.security.NoSuchAlgorithmException
    *   if the JDK has no key factory for this type of key
    * @throws java.lang.UnsupportedOperationException
    *   if this is a symmetric key
    */
  @deprecated("Only asymmetric keys have a public key, use AsymmetricJwk.publicKey", "12.1.0")
  def publicKey: PublicKey

  /** The SHA-256 thumbprint of this key, see [[JwkThumbprint]].
    *
    * Beware that RFC 7638 has the thumbprint of a symmetric key be the hash of its secret. It gives
    * away nothing about a strong secret, but anyone who has it can guess a weak one offline. Do not
    * publish or log the thumbprint of such a key, nor use it as its `kid`.
    */
  def thumbprint: JwkThumbprint = JwkThumbprint.sha256(this)

  /** This key as a JSON object, with its public parameters only: `kty`, then `kid`, `use`, `alg`
    * and `key_ops` when present, then the parameters of the key type. The private key, if any, is
    * never written. See `formatJwk` of the JSON modules to write it.
    *
    * As the secret of a symmetric key is not written, nor is its `k` member, which `parseJwk`
    * requires: that key can not be read back from this JSON.
    */
  def toJson: String = JwtUtils.hashToJson(
    jsonMembers(includePrivate = false).map {
      case (name, JwkValue.Str(value))   => name -> value
      case (name, JwkValue.Strs(values)) => name -> values
    }
  )

  /** The members of the JSON form of this key, in order. Private members come last, and only when
    * asked for.
    */
  private[jwt] def jsonMembers(includePrivate: Boolean): Seq[(String, JwkValue)] =
    Seq[(String, Option[JwkValue])](
      "kty" -> Some(JwkValue.Str(keyType)),
      "kid" -> keyId.map(JwkValue.Str(_)),
      "use" -> use.map(u => JwkValue.Str(u.value)),
      "alg" -> algorithm.map(JwkValue.Str(_)),
      "key_ops" -> keyOperations.map(ops => JwkValue.Strs(ops.toSeq.sorted))
    ).collect { case (name, Some(value)) => name -> value } ++
      (keyMembers ++ (if (includePrivate) privateMembers else Nil)).map { case (name, value) =>
        name -> JwkValue.Str(value)
      }

  private[jwt] def keyType: String

  /** The key parameters, as JSON string members in `toJson` order. */
  private[jwt] def keyMembers: Seq[(String, String)]

  /** The private parameters, as JSON string members. Empty without a private key. For a symmetric
    * key, this is its secret.
    */
  private[jwt] def privateMembers: Seq[(String, String)]

  /** The members of the RFC 7638 canonical form, in lexicographic order. */
  private[jwt] def thumbprintMembers: Seq[(String, String)] =
    (("kty" -> keyType) +: keyMembers).sortBy(_._1)

  /** Whether a token signed with this algorithm can be verified with this key. */
  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean
}

/** A JWK of the `RSA`, `EC` or `OKP` key type, which has a public key and may have a private key.
  */
sealed trait AsymmetricJwk extends Jwk {

  /** The public key of this JWK.
    *
    * @throws java.security.spec.InvalidKeySpecException
    *   if the JDK refuses the parameters as a key
    * @throws java.security.NoSuchAlgorithmException
    *   if the JDK has no key factory for this type of key
    */
  override def publicKey: PublicKey

  /** The private key of this JWK, `None` when it only holds public parameters.
    *
    * Its type is narrowed by the subclasses. For `AKP` keys, the JDK key is made when the key is
    * created, but a failure to do so only surfaces when accessing it, as the ML-DSA `KeyFactory` is
    * only in JDK 24+.
    *
    * @throws java.security.spec.InvalidKeySpecException
    *   if the JDK refuses the parameters as a key
    * @throws java.security.NoSuchAlgorithmException
    *   if the JDK has no key factory for this type of key
    */
  def privateKey: Option[PrivateKey]
}

object AsymmetricJwk {

  /** Build a JWK from a JDK public key.
    *
    * @throws JwtNonSupportedAlgorithm
    *   if the key is not an RSA, EC, ML-DSA or Ed25519 / Ed448 key
    * @throws JwtNonSupportedCurve
    *   if the key is an EC key on a curve other than P-256, P-384 or P-521
    */
  def fromPublicKey(
      key: PublicKey,
      keyId: Option[String] = None,
      use: Option[JwkUse] = None,
      algorithm: Option[String] = None,
      keyOperations: Option[Set[String]] = None
  ): AsymmetricJwk = key match {
    case rsa: RSAPublicKey =>
      RsaJwk(keyId, use, algorithm, rsa.getModulus, rsa.getPublicExponent, keyOperations)
    case ec: ECPublicKey =>
      val curve = EcCurve
        .of(ec.getParams)
        .getOrElse(throw new JwtNonSupportedCurve(ec.getParams.toString))
      EcJwk(keyId, use, algorithm, curve, ec.getW.getAffineX, ec.getW.getAffineY, keyOperations)
    case mlDsa @ MlDsaKeyEncoding(mlDsaAlgorithm) =>
      AkpJwk(
        keyId,
        use,
        mlDsaAlgorithm,
        JwtBase64.encodeString(MlDsaKeyEncoding.rawPublicKey(mlDsaAlgorithm, mlDsa.getEncoded)),
        keyOperations
      )
    case other =>
      val encoded = Option(other.getEncoded).getOrElse(Array.emptyByteArray)
      val curve = OkpCurve
        .all()
        .find { curve =>
          val header = curve.x509Header
          encoded.length == header.length + curve.keyLength &&
          encoded.take(header.length).sameElements(header)
        }
        .getOrElse(throw new JwtNonSupportedAlgorithm(other.getAlgorithm))
      OkpJwk(
        keyId,
        use,
        algorithm,
        curve,
        JwtBase64.encodeString(encoded.drop(curve.x509Header.length)),
        keyOperations
      )
  }
}

/** A JWK of the `oct` key type, which holds a secret key. Its secret is a private member: it is
  * written by `formatJwk` of the JSON modules when asked for, never by [[toJson]].
  */
sealed trait SymmetricJwk extends Jwk {

  /** The secret key. */
  def key: SecretKey

  /** @throws java.lang.UnsupportedOperationException
    *   always, as a symmetric key has no public key
    */
  override def publicKey: PublicKey =
    throw new UnsupportedOperationException("A symmetric key has no public key.")
}

/** A JWK that can not be used to verify tokens, as it is not supported or its cryptographic
  * material is not valid. See [[UnsupportedJwk]] and [[InvalidJwk]].
  *
  * Parsing only gives such a key when [[JwkParseOptions]] do not reject it, so that one bad key
  * does not make a whole JWK Set unusable, as RFC 7517 section 5 has implementations do. The key
  * keeps the `kid`, `use`, `alg`, `key_ops` and `kty` members that could be read, and no other:
  * they are the only ones that `toJson` and the `formatJwk` methods write, so that JSON can not be
  * parsed back into a key. Selecting it with `decodeWithJwks` fails with its [[errorMessage]].
  */
sealed trait UnusableJwk extends Jwk {

  /** The `kty` member of the document, `None` when it is missing or is not a string. */
  def kty: Option[String]

  /** Why the key can not be used: what is not supported, or the validation error. */
  def errorMessage: String

  /** The exception that parsing the key failed with, which parsing throws for this key when asked
    * to reject it, see [[JwkParseOptions]].
    */
  private[jwt] def cause: Throwable

  /** @throws java.lang.UnsupportedOperationException
    *   always, as the key could not be read
    */
  override def publicKey: PublicKey =
    throw new UnsupportedOperationException(s"The key is not usable: $errorMessage")

  override def thumbprint: JwkThumbprint =
    throw new UnsupportedOperationException(s"The key is not usable: $errorMessage")

  override private[jwt] def jsonMembers(includePrivate: Boolean): Seq[(String, JwkValue)] =
    super.jsonMembers(includePrivate).filterNot { case (name, _) => name == "kty" && kty.isEmpty }

  private[jwt] def keyType: String = kty.getOrElse("")

  private[jwt] def keyMembers: Seq[(String, String)] = Nil

  private[jwt] def privateMembers: Seq[(String, String)] = Nil

  override private[jwt] def thumbprintMembers: Seq[(String, String)] =
    throw new UnsupportedOperationException(s"The key is not usable: $errorMessage")

  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean = false
}

/** A JWK that is well formed as far as could be told, but of a key type, curve or algorithm that is
  * not supported, e.g. a `kty` of `foo`, or an `OKP` key on `X25519`. The [[errorMessage]] says
  * what is not supported.
  */
final class UnsupportedJwk private[jwt] (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val keyOperations: Option[Set[String]],
    val kty: Option[String],
    private[jwt] val cause: Throwable
) extends UnusableJwk {

  def errorMessage: String = Jwk.messageOf(cause)

  override def equals(other: Any): Boolean = other match {
    case that: UnsupportedJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      keyOperations == that.keyOperations && kty == that.kty && errorMessage == that.errorMessage
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, keyOperations, kty, errorMessage).hashCode()

  override def toString: String =
    s"UnsupportedJwk($keyId,$use,$algorithm,$keyOperations,$kty,$errorMessage)"
}

/** A JWK of a supported key type that can not be read: a member is missing or is not of the right
  * type, or its cryptographic material failed validation, e.g. a parameter that is not valid
  * base64url or of the wrong length, a point that is not on its curve, a key the JDK refuses, or a
  * private key that is not the one of the public key. It is also what a value that is not a JSON
  * object, in a JWK Set, is read as. The [[errorMessage]] is the validation error.
  */
final class InvalidJwk private[jwt] (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val keyOperations: Option[Set[String]],
    val kty: Option[String],
    private[jwt] val cause: Throwable
) extends UnusableJwk {

  def errorMessage: String = Jwk.messageOf(cause)

  override def equals(other: Any): Boolean = other match {
    case that: InvalidJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      keyOperations == that.keyOperations && kty == that.kty && errorMessage == that.errorMessage
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, keyOperations, kty, errorMessage).hashCode()

  override def toString: String =
    s"InvalidJwk($keyId,$use,$algorithm,$keyOperations,$kty,$errorMessage)"
}

/** The value of a member of the JSON form of a key, which JSON modules turn into their own
  * representation.
  */
sealed private[jwt] trait JwkValue
private[jwt] object JwkValue {
  final case class Str(value: String) extends JwkValue
  final case class Strs(values: Seq[String]) extends JwkValue
}

object Jwk {

  /** Build a JWK from a JDK public key, see [[AsymmetricJwk.fromPublicKey]], which returns a more
    * specific type.
    *
    * @throws JwtNonSupportedAlgorithm
    *   if the key is not an RSA, EC or Ed25519 / Ed448 key
    * @throws JwtNonSupportedCurve
    *   if the key is an EC key on a curve other than P-256, P-384 or P-521
    */
  def fromPublicKey(
      key: PublicKey,
      keyId: Option[String] = None,
      use: Option[JwkUse] = None,
      algorithm: Option[String] = None,
      keyOperations: Option[Set[String]] = None
  ): Jwk = AsymmetricJwk.fromPublicKey(key, keyId, use, algorithm, keyOperations)

  /** Build a JWK from a JDK secret key.
    *
    * @throws JwtValidationException
    *   if the key has no encoded form, or it is empty
    */
  def fromSecretKey(
      key: SecretKey,
      keyId: Option[String] = None,
      use: Option[JwkUse] = None,
      algorithm: Option[String] = None,
      keyOperations: Option[Set[String]] = None
  ): SymmetricJwk = OctetJwk(keyId, use, algorithm, key, keyOperations)

  /** Build a JWK from its members, which JSON modules read from their own representation.
    *
    * Private members are read too, when `d` is present.
    *
    * `member` returns the string value of a member, or `None` when it is absent, and throws
    * `JwtNonStringException` when it is present with another type. `listMember` does the same for a
    * member that is an array of strings. They are only called for the members relevant to the type
    * of key.
    */
  private[jwt] def fromMembers(
      member: String => Option[String],
      listMember: String => Option[List[String]]
  ): Jwk =
    try readMembers(member, listMember)
    catch {
      // Whatever of the metadata can be read is kept, so that the key can be told apart
      case e @ (_: JwtNonSupportedAlgorithm | _: JwtNonSupportedCurve) =>
        new UnsupportedJwk(
          lenient(member("kid")),
          lenient(member("use")).map(JwkUse.fromString),
          lenient(member("alg")),
          lenient(listMember("key_ops")).map(_.toSet),
          lenient(member("kty")),
          e
        )
      // Only what reading and validating a key is known to throw, so that a bug is not hidden
      case e @ (_: JwtException | _: IllegalArgumentException | _: GeneralSecurityException) =>
        new InvalidJwk(
          lenient(member("kid")),
          lenient(member("use")).map(JwkUse.fromString),
          lenient(member("alg")),
          lenient(listMember("key_ops")).map(_.toSet),
          lenient(member("kty")),
          e
        )
    }

  private def lenient[A](read: => Option[A]): Option[A] =
    try read
    catch { case _: JwtNonStringException => None }

  /** The key for a JSON value of a JWK Set that is not an object, which has no members to read. */
  private[jwt] def notAnObject: Jwk =
    new InvalidJwk(
      None,
      None,
      None,
      None,
      None,
      new JwtValidationException("A JWK must be a JSON object.")
    )

  private[jwt] def messageOf(e: Throwable): String =
    Option(e.getMessage).filter(_.nonEmpty).getOrElse(e.getClass.getSimpleName)

  private def readMembers(
      member: String => Option[String],
      listMember: String => Option[List[String]]
  ): Jwk = {
    val keyId = member("kid")
    val use = member("use").map(JwkUse.fromString)
    val algorithm = member("alg")
    val keyOperations = listMember("key_ops").map(_.toSet)

    requiredMember(member, "kty") match {
      case "RSA" => RsaJwk.fromMembers(keyId, use, algorithm, keyOperations, member)
      case "EC"  => EcJwk.fromMembers(keyId, use, algorithm, keyOperations, member)
      case "oct" => OctetJwk.fromMembers(keyId, use, algorithm, keyOperations, member)
      case "OKP" =>
        val crv = requiredMember(member, "crv")
        val curve = OkpCurve.fromName(crv).getOrElse(throw new JwtNonSupportedCurve(crv))
        val x = JwtBase64.encodeString(
          JwtUtils.decodeFixed("x", requiredMember(member, "x"), curve.keyLength)
        )
        val d = member("d").map(d =>
          JwtBase64.encodeString(JwtUtils.decodeFixed("d", d, curve.keyLength))
        )
        OkpJwk.fromMembers(
          keyId,
          use,
          algorithm,
          keyOperations,
          curve,
          x,
          OkpJwk.readPublicKey(curve, x),
          d.map(OkpJwk.readPrivateKey(curve, _))
        )
      case "AKP" =>
        val akpAlgorithm = AkpJwk.algorithmOf(requiredMember(member, "alg"))
        val pub = JwtBase64.encodeString(
          JwtUtils.decodeFixed("pub", requiredMember(member, "pub"), akpAlgorithm.publicKeyLength)
        )
        val priv = member("priv").map(priv =>
          JwtBase64.encodeString(JwtUtils.decodeFixed("priv", priv, AkpJwk.SeedLength))
        )
        AkpJwk.fromMembers(
          keyId,
          use,
          keyOperations,
          akpAlgorithm,
          pub,
          AkpJwk.readKeys(akpAlgorithm, pub, priv)
        )
      case other => throw new JwtNonSupportedAlgorithm(other)
    }
  }

  private[jwt] def requiredMember(member: String => Option[String], name: String): String =
    member(name).getOrElse(throw new JwtNonStringException(name))

  /** Check that the private key is the one of the public key, by signing with it and verifying with
    * the other.
    *
    * @throws JwtValidationException
    *   if they do not match
    */
  private[jwt] def requireKeyPair(
      signatureAlgorithm: String,
      publicKey: PublicKey,
      privateKey: PrivateKey
  ): Unit = {
    val data = JwtUtils.bytify("jwk")
    val matches =
      try {
        val signer = Signature.getInstance(signatureAlgorithm)
        signer.initSign(privateKey)
        signer.update(data)
        val signature = signer.sign()
        val verifier = Signature.getInstance(signatureAlgorithm)
        verifier.initVerify(publicKey)
        verifier.update(data)
        verifier.verify(signature)
      } catch {
        case _: GeneralSecurityException => false
      }
    if (!matches) throw new JwtValidationException("The private key does not match the public key.")
  }
}

object RsaJwk {

  /** @throws java.security.spec.InvalidKeySpecException
    *   if the JDK refuses the modulus and exponent as a key
    */
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      modulus: BigInteger,
      exponent: BigInteger,
      keyOperations: Option[Set[String]] = None
  ): RsaJwk =
    new RsaJwk(keyId, use, algorithm, JwtUtils.rsaPublicKey(modulus, exponent), keyOperations, None)

  /** Build a key from its JDK keys, checking that they are a pair.
    *
    * @throws JwtValidationException
    *   if the private key is not the one of the public key
    */
  private[jwt] def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      publicKey: RSAPublicKey,
      keyOperations: Option[Set[String]],
      privateKey: Option[RSAPrivateKey]
  ): RsaJwk = {
    privateKey.foreach(Jwk.requireKeyPair("SHA256withRSA", publicKey, _))
    new RsaJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)
  }

  /** Build a key from its `n` and `e` members and, for a private key, its `d` member along with
    * either none or all of `p`, `q`, `dp`, `dq` and `qi`.
    *
    * @throws JwtNonStringException
    *   if the private members are partial, naming the first one that is missing
    */
  private[jwt] def fromMembers(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      keyOperations: Option[Set[String]],
      member: String => Option[String]
  ): RsaJwk = {
    def required(name: String): BigInteger =
      JwtUtils.decodeUInt(name, Jwk.requiredMember(member, name))
    val modulus = required("n")
    val exponent = required("e")
    val publicKey = JwtUtils.rsaPublicKey(modulus, exponent)
    val crtNames = Seq("p", "q", "dp", "dq", "qi")
    val privateKey =
      if (member("d").isEmpty && crtNames.forall(member(_).isEmpty)) None
      else {
        // Any private member makes the key a private key, which must then be complete: `d`, and
        // either none or all of the CRT members.
        val privateExponent = required("d")
        val spec =
          if (crtNames.forall(member(_).isEmpty))
            new RSAPrivateKeySpec(modulus, privateExponent)
          else
            new RSAPrivateCrtKeySpec(
              modulus,
              exponent,
              privateExponent,
              required("p"),
              required("q"),
              required("dp"),
              required("dq"),
              required("qi")
            )
        Some(KeyFactory.getInstance(JwtUtils.RSA).generatePrivate(spec).asInstanceOf[RSAPrivateKey])
      }
    apply(keyId, use, algorithm, publicKey, keyOperations, privateKey)
  }
}

/** An `RSA` JWK. Its parameters are those of its public key. */
final class RsaJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val publicKey: RSAPublicKey,
    val keyOperations: Option[Set[String]],
    val privateKey: Option[RSAPrivateKey]
) extends AsymmetricJwk {

  def modulus: BigInteger = publicKey.getModulus

  def exponent: BigInteger = publicKey.getPublicExponent

  def withKeyId(keyId: Option[String]): RsaJwk =
    new RsaJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  def withUse(use: Option[JwkUse]): RsaJwk =
    new RsaJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  def withAlgorithm(algorithm: Option[String]): RsaJwk =
    new RsaJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  def withKeyOperations(keyOperations: Option[Set[String]]): RsaJwk =
    new RsaJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  /** Replace the private key.
    *
    * @throws JwtValidationException
    *   if the private key is not the one of the public key of this JWK
    */
  def withPrivateKey(privateKey: Option[RSAPrivateKey]): RsaJwk =
    RsaJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  override def equals(other: Any): Boolean = other match {
    case that: RsaJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      modulus == that.modulus && exponent == that.exponent && keyOperations == that.keyOperations &&
      privateKey == that.privateKey
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, modulus, exponent, keyOperations, privateKey).hashCode()

  private def privateSuffix: String = privateKey.fold("")(_ => ",<private>")

  override def toString: String =
    s"RsaJwk($keyId,$use,$algorithm,$modulus,$exponent,$keyOperations$privateSuffix)"

  /** The `n` member: the modulus as unsigned big-endian base64url. */
  def n: String = JwtUtils.encodeUInt(modulus)

  /** The `e` member: the public exponent as unsigned big-endian base64url. */
  def e: String = JwtUtils.encodeUInt(exponent)

  private[jwt] def keyType = "RSA"

  private[jwt] def keyMembers = Seq("n" -> n, "e" -> e)

  private[jwt] def privateMembers: Seq[(String, String)] = privateKey.toSeq.flatMap {
    case crt: RSAPrivateCrtKey =>
      Seq(
        "d" -> JwtUtils.encodeUInt(crt.getPrivateExponent),
        "p" -> JwtUtils.encodeUInt(crt.getPrimeP),
        "q" -> JwtUtils.encodeUInt(crt.getPrimeQ),
        "dp" -> JwtUtils.encodeUInt(crt.getPrimeExponentP),
        "dq" -> JwtUtils.encodeUInt(crt.getPrimeExponentQ),
        "qi" -> JwtUtils.encodeUInt(crt.getCrtCoefficient)
      )
    case key => Seq("d" -> JwtUtils.encodeUInt(key.getPrivateExponent))
  }

  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean =
    algorithm.isInstanceOf[JwtRSAAlgorithm]
}

object EcJwk {

  /** @throws JwtValidationException
    *   if a coordinate does not fit the curve length, is negative, or the point is not on the curve
    */
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      curve: EcCurve,
      xCoordinate: BigInteger,
      yCoordinate: BigInteger,
      keyOperations: Option[Set[String]] = None
  ): EcJwk = {
    new EcJwk(
      keyId,
      use,
      algorithm,
      ecPublicKey(curve, xCoordinate, yCoordinate),
      keyOperations,
      None
    )
  }

  /** Build a key from its JDK keys, checking that they are a pair.
    *
    * @throws JwtValidationException
    *   if the private key is not the one of the public key
    */
  private[jwt] def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      publicKey: ECPublicKey,
      keyOperations: Option[Set[String]],
      privateKey: Option[ECPrivateKey]
  ): EcJwk = {
    privateKey.foreach(Jwk.requireKeyPair("SHA256withECDSA", publicKey, _))
    new EcJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)
  }

  /** Build a key from its `crv`, `x`, `y` and, when present, `d` members. */
  private[jwt] def fromMembers(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      keyOperations: Option[Set[String]],
      member: String => Option[String]
  ): EcJwk = {
    val crv = Jwk.requiredMember(member, "crv")
    val curve = EcCurve.fromName(crv).getOrElse(throw new JwtNonSupportedCurve(crv))
    def coordinate(name: String): BigInteger =
      new BigInteger(
        1,
        JwtUtils.decodeFixed(name, Jwk.requiredMember(member, name), curve.coordinateLength)
      )
    val publicKey = ecPublicKey(curve, coordinate("x"), coordinate("y"))
    val privateKey = member("d").map { d =>
      val s = new BigInteger(1, JwtUtils.decodeFixed("d", d, curve.coordinateLength))
      KeyFactory
        .getInstance(JwtUtils.ECDSA)
        .generatePrivate(new ECPrivateKeySpec(s, curve.parameterSpec))
        .asInstanceOf[ECPrivateKey]
    }
    apply(keyId, use, algorithm, publicKey, keyOperations, privateKey)
  }

  private def ecPublicKey(
      curve: EcCurve,
      xCoordinate: BigInteger,
      yCoordinate: BigInteger
  ): ECPublicKey = {
    JwtUtils.requireFits(xCoordinate, curve.coordinateLength)
    JwtUtils.requireFits(yCoordinate, curve.coordinateLength)
    if (!isOnCurve(curve, xCoordinate, yCoordinate))
      throw new JwtValidationException("The point is not on the curve.")
    KeyFactory
      .getInstance(JwtUtils.ECDSA)
      .generatePublic(
        new ECPublicKeySpec(new ECPoint(xCoordinate, yCoordinate), curve.parameterSpec)
      )
      .asInstanceOf[ECPublicKey]
  }

  private def isOnCurve(curve: EcCurve, x: BigInteger, y: BigInteger): Boolean = {
    val ecCurve = curve.parameterSpec.getCurve
    val p = ecCurve.getField.asInstanceOf[ECFieldFp].getP
    val inRange = x.compareTo(p) < 0 && y.compareTo(p) < 0
    inRange && y.multiply(y).mod(p) == x
      .pow(3)
      .add(ecCurve.getA.multiply(x))
      .add(ecCurve.getB)
      .mod(p)
  }
}

/** An `EC` JWK. Its curve and coordinates are those of its public key.
  *
  * @throws JwtNonSupportedCurve
  *   if the curve of the public key is not supported
  */
final class EcJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val publicKey: ECPublicKey,
    val keyOperations: Option[Set[String]],
    val privateKey: Option[ECPrivateKey]
) extends AsymmetricJwk {

  def curve: EcCurve = EcCurve
    .of(publicKey.getParams)
    .getOrElse(throw new JwtNonSupportedCurve(publicKey.getParams.toString))

  def xCoordinate: BigInteger = publicKey.getW.getAffineX

  def yCoordinate: BigInteger = publicKey.getW.getAffineY

  def withKeyId(keyId: Option[String]): EcJwk =
    new EcJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  def withUse(use: Option[JwkUse]): EcJwk =
    new EcJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  def withAlgorithm(algorithm: Option[String]): EcJwk =
    new EcJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  def withKeyOperations(keyOperations: Option[Set[String]]): EcJwk =
    new EcJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  /** Replace the private key.
    *
    * @throws JwtValidationException
    *   if the private key is not the one of the public key of this JWK
    */
  def withPrivateKey(privateKey: Option[ECPrivateKey]): EcJwk =
    EcJwk(keyId, use, algorithm, publicKey, keyOperations, privateKey)

  override def equals(other: Any): Boolean = other match {
    case that: EcJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      curve == that.curve && xCoordinate == that.xCoordinate && yCoordinate == that.yCoordinate &&
      keyOperations == that.keyOperations && privateKey == that.privateKey
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations, privateKey).hashCode()

  private def privateSuffix: String = privateKey.fold("")(_ => ",<private>")

  override def toString: String =
    s"EcJwk($keyId,$use,$algorithm,$curve,$xCoordinate,$yCoordinate,$keyOperations$privateSuffix)"

  /** The `x` member: the coordinate as base64url of exactly `curve.coordinateLength` bytes. */
  def x: String = JwtUtils.encodeFixed(xCoordinate, curve.coordinateLength)

  /** The `y` member: the coordinate as base64url of exactly `curve.coordinateLength` bytes. */
  def y: String = JwtUtils.encodeFixed(yCoordinate, curve.coordinateLength)

  private[jwt] def keyType = "EC"

  private[jwt] def keyMembers = Seq("crv" -> curve.name, "x" -> x, "y" -> y)

  /** The `d` member: the private value as base64url of exactly `curve.coordinateLength` bytes. */
  private[jwt] def privateMembers: Seq[(String, String)] =
    privateKey.toSeq.map(key => "d" -> JwtUtils.encodeFixed(key.getS, curve.coordinateLength))

  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean =
    (algorithm, curve) match {
      case (JwtAlgorithm.ES256, EcCurve.P256) => true
      case (JwtAlgorithm.ES384, EcCurve.P384) => true
      case (JwtAlgorithm.ES512, EcCurve.P521) => true
      case _                                  => false
    }
}

object OkpJwk {

  /** @throws JwtValidationException
    *   if `x` does not decode to `curve.keyLength` bytes
    * @throws java.lang.IllegalArgumentException
    *   if `x` is not valid base64url
    */
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      curve: OkpCurve,
      x: String,
      keyOperations: Option[Set[String]] = None
  ): OkpJwk = {
    JwtUtils.requireDecodedLength("x", x, curve.keyLength)
    new OkpJwk(keyId, use, algorithm, curve, x, keyOperations, readPublicKey(curve, x), None)
  }

  /** Build a key from its curve, its `x` member and the JDK keys. The private key, if any, is
    * validated against the curve and the public key.
    *
    * @param x
    *   the `x` member: the raw public key as unpadded base64url
    * @throws JwtValidationException
    *   if the keys are not the ones of the curve, or of each other
    */
  private[jwt] def fromMembers(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      keyOperations: Option[Set[String]],
      curve: OkpCurve,
      x: String,
      publicKey: PublicKey,
      privateKey: Option[PrivateKey]
  ): OkpJwk = {
    privateKey.foreach(requirePrivateKey(curve, publicKey, _))
    new OkpJwk(keyId, use, algorithm, curve, x, keyOperations, publicKey, privateKey)
  }

  /** Make the JDK public key from the `x` member as unpadded base64url. */
  private[jwt] def readPublicKey(curve: OkpCurve, x: String): PublicKey =
    KeyFactory
      .getInstance(JwtUtils.EdDSA)
      .generatePublic(new X509EncodedKeySpec(curve.x509Header ++ JwtBase64.decode(x)))

  /** Make the JDK private key from the `d` member as unpadded base64url. */
  private[jwt] def readPrivateKey(curve: OkpCurve, d: String): PrivateKey =
    KeyFactory
      .getInstance(JwtUtils.EdDSA)
      .generatePrivate(new PKCS8EncodedKeySpec(curve.pkcs8Header ++ JwtBase64.decode(d)))

  private[jwt] def requirePrivateKey(
      curve: OkpCurve,
      publicKey: PublicKey,
      privateKey: PrivateKey
  ): Unit = {
    val _ = rawPrivateKey(curve, privateKey)
    Jwk.requireKeyPair(JwtUtils.EdDSA, publicKey, privateKey)
  }

  /** The `d` member of a private key of the curve.
    *
    * @throws JwtValidationException
    *   if it is not a private key of the curve
    */
  private[jwt] def rawPrivateKey(curve: OkpCurve, key: PrivateKey): String = {
    val encoded = Option(key.getEncoded).getOrElse(Array.emptyByteArray)
    val header = curve.pkcs8Header
    if (
      encoded.length != header.length + curve.keyLength ||
      !encoded.take(header.length).sameElements(header)
    )
      throw new JwtValidationException(s"The private key is not a ${curve.name} private key.")
    JwtBase64.encodeString(encoded.drop(header.length))
  }
}

/** An `OKP` JWK (RFC 8037) holding an Ed25519 or Ed448 key.
  *
  * @param x
  *   the `x` member: the raw public key as unpadded base64url
  */
final class OkpJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val curve: OkpCurve,
    val x: String,
    val keyOperations: Option[Set[String]],
    val publicKey: PublicKey,
    val privateKey: Option[PrivateKey]
) extends AsymmetricJwk {

  def withKeyId(keyId: Option[String]): OkpJwk =
    new OkpJwk(keyId, use, algorithm, curve, x, keyOperations, publicKey, privateKey)

  def withUse(use: Option[JwkUse]): OkpJwk =
    new OkpJwk(keyId, use, algorithm, curve, x, keyOperations, publicKey, privateKey)

  def withAlgorithm(algorithm: Option[String]): OkpJwk =
    new OkpJwk(keyId, use, algorithm, curve, x, keyOperations, publicKey, privateKey)

  def withKeyOperations(keyOperations: Option[Set[String]]): OkpJwk =
    new OkpJwk(keyId, use, algorithm, curve, x, keyOperations, publicKey, privateKey)

  /** Replace the private key.
    *
    * @throws JwtValidationException
    *   if the private key is not a private key of the curve, or the one of the public key
    */
  def withPrivateKey(privateKey: Option[PrivateKey]): OkpJwk =
    OkpJwk.fromMembers(keyId, use, algorithm, keyOperations, curve, x, publicKey, privateKey)

  override def equals(other: Any): Boolean = other match {
    case that: OkpJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      curve == that.curve && x == that.x && keyOperations == that.keyOperations &&
      rawPrivate == that.rawPrivate
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, curve, x, keyOperations, rawPrivate).hashCode()

  private def rawPrivate: Option[String] =
    privateKey.map(OkpJwk.rawPrivateKey(curve, _))

  override def toString: String =
    s"OkpJwk($keyId,$use,$algorithm,$curve,$x,$keyOperations${rawPrivate.fold("")(_ => ",<private>")})"

  /** The raw public key. A fresh array is returned on every call. */
  def keyBytes: Array[Byte] = JwtBase64.decode(x)

  private[jwt] def keyType = "OKP"

  private[jwt] def keyMembers = Seq("crv" -> curve.name, "x" -> x)

  private[jwt] def privateMembers: Seq[(String, String)] =
    privateKey.toSeq.map(key => "d" -> OkpJwk.rawPrivateKey(curve, key))

  @nowarn("cat=deprecation")
  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean =
    (algorithm, curve) match {
      case (JwtAlgorithm.EdDSA, _)                  => true
      case (JwtAlgorithm.Ed25519, OkpCurve.Ed25519) => true
      case _                                        => false
    }
}

object AkpJwk {

  /** The size in bytes of the `priv` member of an AKP key, a seed, RFC 9964 section 4. */
  private[jwt] val SeedLength = 32

  /** @param pub
    *   the `pub` member: the raw public key as unpadded base64url
    * @throws JwtValidationException
    *   if `pub` does not decode to `signatureAlgorithm.publicKeyLength` bytes
    * @throws java.lang.IllegalArgumentException
    *   if `pub` is not valid base64url
    */
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      signatureAlgorithm: JwtMLDSAAlgorithm,
      pub: String,
      keyOperations: Option[Set[String]] = None
  ): AkpJwk = {
    JwtUtils.requireDecodedLength("pub", pub, signatureAlgorithm.publicKeyLength)
    new AkpJwk(
      keyId,
      use,
      signatureAlgorithm,
      pub,
      keyOperations,
      readKeys(signatureAlgorithm, pub, None)
    )
  }

  private[jwt] def algorithmOf(alg: String): JwtMLDSAAlgorithm =
    JwtAlgorithm.fromString(alg) match {
      case mlDsa: JwtMLDSAAlgorithm => mlDsa
      case _                        => throw new JwtNonSupportedAlgorithm(alg)
    }

  /** Build a key from its algorithm, its `pub` member and the JDK keys, if they could be made.
    *
    * Making JDK keys needs an ML-DSA `KeyFactory`, which JDKs before 24 do not have. When it
    * failed, the key can still be written as JSON, but accessing its JDK keys rethrows the failure.
    * When it succeeded, the private key, if any, is validated against the algorithm and the public
    * key.
    *
    * @throws JwtValidationException
    *   if the private key is not one of the algorithm, or the pair of the public key
    */
  private[jwt] def fromMembers(
      keyId: Option[String],
      use: Option[JwkUse],
      keyOperations: Option[Set[String]],
      signatureAlgorithm: JwtMLDSAAlgorithm,
      pub: String,
      keys: Try[(PublicKey, Option[PrivateKey])]
  ): AkpJwk = {
    keys match {
      case Success((publicKey, Some(privateKey))) =>
        val _ = rawPrivateKey(signatureAlgorithm, privateKey)
        Jwk.requireKeyPair(signatureAlgorithm.fullName, publicKey, privateKey)
      case _ => ()
    }
    new AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations, keys)
  }

  /** Make the JDK keys from the `pub` and, if given, `priv` members as unpadded base64url. */
  private[jwt] def readKeys(
      signatureAlgorithm: JwtMLDSAAlgorithm,
      pub: String,
      priv: Option[String]
  ): Try[(PublicKey, Option[PrivateKey])] = Try {
    val factory = KeyFactory.getInstance(signatureAlgorithm.fullName)
    (
      factory.generatePublic(
        new X509EncodedKeySpec(MlDsaKeyEncoding.spki(signatureAlgorithm, JwtBase64.decode(pub)))
      ),
      priv.map(priv =>
        factory.generatePrivate(
          new PKCS8EncodedKeySpec(
            MlDsaKeyEncoding.pkcs8Header(signatureAlgorithm) ++ JwtBase64.decode(priv)
          )
        )
      )
    )
  }

  /** The `priv` member of a private key of the algorithm: its seed.
    *
    * @throws JwtValidationException
    *   if it is not a private key of the algorithm, encoded as a seed (RFC 9881)
    */
  private[jwt] def rawPrivateKey(
      signatureAlgorithm: JwtMLDSAAlgorithm,
      key: PrivateKey
  ): String = {
    val encoded = Option(key.getEncoded).getOrElse(Array.emptyByteArray)
    val header = MlDsaKeyEncoding.pkcs8Header(signatureAlgorithm)
    if (
      encoded.length != header.length + SeedLength ||
      !encoded.take(header.length).sameElements(header)
    )
      throw new JwtValidationException(
        s"The private key is not a ${signatureAlgorithm.name} private key encoded as a seed."
      )
    JwtBase64.encodeString(encoded.drop(header.length))
  }
}

/** An `AKP` JWK ([[https://www.rfc-editor.org/rfc/rfc9964 RFC 9964]]) holding an ML-DSA key.
  *
  * Making the JDK keys of such a key requires a JDK that provides the ML-DSA `KeyFactory`, which is
  * the case from JDK 24 on. Without it, the key can still be parsed and written as JSON, but
  * `publicKey` and `privateKey` throw, and `toString` does not.
  *
  * The private key is the seed of the `priv` member, so it must be encoded as a seed (RFC 9881) to
  * be held by a key, which is how JDK 24+ encodes the ones it generates.
  *
  * @param signatureAlgorithm
  *   the `alg` member, which is required for AKP keys
  * @param pub
  *   the `pub` member: the raw public key as unpadded base64url
  */
final class AkpJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val signatureAlgorithm: JwtMLDSAAlgorithm,
    val pub: String,
    val keyOperations: Option[Set[String]],
    keys: Try[(PublicKey, Option[PrivateKey])]
) extends AsymmetricJwk {

  /** The `alg` member. */
  def algorithm: Option[String] = Some(signatureAlgorithm.name)

  def withKeyId(keyId: Option[String]): AkpJwk =
    new AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations, keys)

  def withUse(use: Option[JwkUse]): AkpJwk =
    new AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations, keys)

  def withKeyOperations(keyOperations: Option[Set[String]]): AkpJwk =
    new AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations, keys)

  /** Replace the private key. If the JDK keys of this JWK could not be made, see the class
    * documentation, the private key is not validated and is ignored.
    *
    * @throws JwtValidationException
    *   if the private key is not one of the algorithm, or the pair of the public key
    */
  def withPrivateKey(privateKey: Option[PrivateKey]): AkpJwk = keys match {
    case Success((publicKey, _)) =>
      AkpJwk.fromMembers(
        keyId,
        use,
        keyOperations,
        signatureAlgorithm,
        pub,
        Success((publicKey, privateKey))
      )
    case _ => this
  }

  override def equals(other: Any): Boolean = other match {
    case that: AkpJwk =>
      keyId == that.keyId && use == that.use && signatureAlgorithm == that.signatureAlgorithm &&
      pub == that.pub && keyOperations == that.keyOperations && rawPrivate == that.rawPrivate
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, signatureAlgorithm, pub, keyOperations, rawPrivate).hashCode()

  private def rawPrivate: Option[String] =
    keys.toOption.flatMap(_._2).map(AkpJwk.rawPrivateKey(signatureAlgorithm, _))

  override def toString: String =
    s"AkpJwk($keyId,$use,${signatureAlgorithm.name},$pub,$keyOperations${rawPrivate.fold("")(_ =>
        ",<private>"
      )})"

  /** The raw public key. A fresh array is returned on every call. */
  def keyBytes: Array[Byte] = JwtBase64.decode(pub)

  /** @throws java.security.GeneralSecurityException
    *   if the JDK has no ML-DSA `KeyFactory`, or refuses the key
    */
  def publicKey: PublicKey = keys.get._1

  /** @throws java.security.GeneralSecurityException
    *   if the JDK has no ML-DSA `KeyFactory`, or refuses the key
    */
  def privateKey: Option[PrivateKey] = keys.get._2

  private[jwt] def keyType = "AKP"

  private[jwt] def keyMembers = Seq("pub" -> pub)

  private[jwt] def privateMembers: Seq[(String, String)] =
    privateKey.toSeq.map(key => "priv" -> AkpJwk.rawPrivateKey(signatureAlgorithm, key))

  /** RFC 9964 section 6: `alg`, `kty` and `pub`. */
  override private[jwt] def thumbprintMembers =
    Seq("alg" -> signatureAlgorithm.name, "kty" -> keyType, "pub" -> pub)

  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean =
    algorithm == signatureAlgorithm
}

object OctetJwk {

  /** @throws JwtValidationException
    *   if the key has no encoded form, or it is empty
    */
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      key: SecretKey,
      keyOperations: Option[Set[String]] = None
  ): OctetJwk = {
    if (Option(key.getEncoded).forall(_.isEmpty))
      throw new JwtValidationException("The secret key has no encoded form or is empty.")
    new OctetJwk(keyId, use, algorithm, key, keyOperations)
  }

  /** Build a key from its `k` member.
    *
    * The `alg` member, when present, gives the algorithm of the `SecretKeySpec`: the JCA name of
    * the HMAC algorithm if it is one, e.g. `HmacSHA256` for `HS256`, and otherwise the member as it
    * is. Without it, the algorithm is `RAW`, which the HMAC of SunJCE accepts, but other providers
    * may not.
    *
    * @throws JwtValidationException
    *   if `k` is empty
    */
  private[jwt] def fromMembers(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      keyOperations: Option[Set[String]],
      member: String => Option[String]
  ): OctetJwk = {
    val bytes = JwtUtils.decodeBytes("k", Jwk.requiredMember(member, "k"))
    val keyAlgorithm = algorithm.filter(_.nonEmpty).fold("RAW") { alg =>
      Try(JwtAlgorithm.fromString(alg)).toOption
        .collect { case hmac: JwtHmacAlgorithm => hmac.fullName }
        .getOrElse(alg)
    }
    new OctetJwk(keyId, use, algorithm, new SecretKeySpec(bytes, keyAlgorithm), keyOperations)
  }
}

/** An `oct` JWK (RFC 7518 section 6.4) holding a secret key, such as the one of an HMAC.
  *
  * The secret, the `k` member, is never written by `toJson` nor by `toString`, so the output of
  * `toJson` cannot be read back as a key.
  *
  * The thumbprint of this key is the hash of its secret, see [[Jwk.thumbprint]].
  *
  * The length of the secret is not checked. RFC 7518 section 3.2 requires a key to be at least as
  * long as the output of the hash of the HMAC algorithm that it is used with, it is up to the
  * caller to follow that.
  */
final class OctetJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val key: SecretKey,
    val keyOperations: Option[Set[String]]
) extends SymmetricJwk {

  def withKeyId(keyId: Option[String]): OctetJwk =
    new OctetJwk(keyId, use, algorithm, key, keyOperations)

  def withUse(use: Option[JwkUse]): OctetJwk =
    new OctetJwk(keyId, use, algorithm, key, keyOperations)

  def withAlgorithm(algorithm: Option[String]): OctetJwk =
    new OctetJwk(keyId, use, algorithm, key, keyOperations)

  def withKeyOperations(keyOperations: Option[Set[String]]): OctetJwk =
    new OctetJwk(keyId, use, algorithm, key, keyOperations)

  override def equals(other: Any): Boolean = other match {
    case that: OctetJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      keyOperations == that.keyOperations && MessageDigest.isEqual(secret, that.secret)
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, keyOperations, java.util.Arrays.hashCode(secret)).hashCode()

  override def toString: String = s"OctetJwk($keyId,$use,$algorithm,$keyOperations)"

  private def secret: Array[Byte] = key.getEncoded

  private[jwt] def keyType = "oct"

  private[jwt] def keyMembers = Nil

  private[jwt] def privateMembers: Seq[(String, String)] = Seq(
    "k" -> JwtBase64.encodeString(secret)
  )

  // The secret is a required member of the canonical form
  override private[jwt] def thumbprintMembers: Seq[(String, String)] =
    privateMembers :+ ("kty" -> keyType)

  private[jwt] def isCompatibleWith(algorithm: JwtAlgorithm): Boolean =
    algorithm.isInstanceOf[JwtHmacAlgorithm]
}
