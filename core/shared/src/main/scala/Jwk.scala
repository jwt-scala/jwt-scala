package pdi.jwt

import java.math.BigInteger
import java.security.interfaces.{ECPublicKey, RSAPublicKey}
import java.security.spec.{ECFieldFp, ECPoint, ECPublicKeySpec, X509EncodedKeySpec}
import java.security.{KeyFactory, PublicKey}
import scala.annotation.nowarn

import pdi.jwt.algorithms.*
import pdi.jwt.exceptions.*

/** A public JSON Web Key as defined by [[https://www.rfc-editor.org/rfc/rfc7517 RFC 7517]].
  *
  * Only the public parameters of `RSA`, `EC`, `OKP` and `AKP` keys are modelled. Private members
  * such as `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `priv` are ignored: they are never read when
  * parsing and never written by `toJson`.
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

  /** @throws java.security.spec.InvalidKeySpecException
    *   if the JDK refuses the parameters as a key
    * @throws java.security.NoSuchAlgorithmException
    *   if the JDK has no key factory for this type of key
    */
  def publicKey: PublicKey

  /** The SHA-256 thumbprint of this key, see [[JwkThumbprint]]. */
  def thumbprint: JwkThumbprint = JwkThumbprint.sha256(this)

  def toJson: String = JwtUtils.hashToJson(
    Seq[(String, Option[Any])](
      "kty" -> Option(keyType),
      "kid" -> keyId,
      "use" -> use.map(_.value),
      "alg" -> algorithm,
      "key_ops" -> keyOperations.map(_.toSeq.sorted)
    ).collect { case (name, Some(value)) => name -> value } ++ keyMembers
  )

  private[jwt] def keyType: String

  /** The key parameters, as JSON string members in `toJson` order. */
  private[jwt] def keyMembers: Seq[(String, String)]

  /** The members of the RFC 7638 canonical form, in lexicographic order. */
  private[jwt] def thumbprintMembers: Seq[(String, String)] =
    (("kty" -> keyType) +: keyMembers).sortBy(_._1)

  /** Whether a token signed with this algorithm can be verified with this key. */
  private[jwt] def isCompatibleWith(algorithm: JwtAsymmetricAlgorithm): Boolean
}

object Jwk {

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
  ): Jwk = key match {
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

  /** Build a JWK from its members, which JSON modules read from their own representation.
    *
    * `member` returns the string value of a member, or `None` when it is absent, and throws
    * `JwtNonStringException` when it is present with another type. `listMember` does the same for a
    * member that is an array of strings. They are only called for the members relevant to the type
    * of key.
    */
  private[jwt] def fromMembers(
      member: String => Option[String],
      listMember: String => Option[List[String]]
  ): Jwk = {
    def required(name: String): String =
      member(name).getOrElse(throw new JwtNonStringException(name))

    val keyId = member("kid")
    val use = member("use").map(JwkUse.fromString)
    val algorithm = member("alg")
    val keyOperations = listMember("key_ops").map(_.toSet)

    required("kty") match {
      case "RSA" =>
        RsaJwk(
          keyId,
          use,
          algorithm,
          JwtUtils.decodeUInt("n", required("n")),
          JwtUtils.decodeUInt("e", required("e")),
          keyOperations
        )
      case "EC" =>
        val crv = required("crv")
        val curve = EcCurve.fromName(crv).getOrElse(throw new JwtNonSupportedCurve(crv))
        EcJwk(
          keyId,
          use,
          algorithm,
          curve,
          new BigInteger(1, JwtUtils.decodeFixed("x", required("x"), curve.coordinateLength)),
          new BigInteger(1, JwtUtils.decodeFixed("y", required("y"), curve.coordinateLength)),
          keyOperations
        )
      case "OKP" =>
        val crv = required("crv")
        val curve = OkpCurve.fromName(crv).getOrElse(throw new JwtNonSupportedCurve(crv))
        OkpJwk(
          keyId,
          use,
          algorithm,
          curve,
          JwtBase64.encodeString(JwtUtils.decodeFixed("x", required("x"), curve.keyLength)),
          keyOperations
        )
      case "AKP" => AkpJwk.fromMembers(keyId, use, keyOperations, required)
      case other => throw new JwtNonSupportedAlgorithm(other)
    }
  }
}

object RsaJwk {
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      modulus: BigInteger,
      exponent: BigInteger,
      keyOperations: Option[Set[String]] = None
  ): RsaJwk = new RsaJwk(keyId, use, algorithm, modulus, exponent, keyOperations)
}

final class RsaJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val modulus: BigInteger,
    val exponent: BigInteger,
    val keyOperations: Option[Set[String]]
) extends Jwk {

  def withKeyId(keyId: Option[String]): RsaJwk =
    RsaJwk(keyId, use, algorithm, modulus, exponent, keyOperations)

  def withUse(use: Option[JwkUse]): RsaJwk =
    RsaJwk(keyId, use, algorithm, modulus, exponent, keyOperations)

  def withAlgorithm(algorithm: Option[String]): RsaJwk =
    RsaJwk(keyId, use, algorithm, modulus, exponent, keyOperations)

  def withKeyOperations(keyOperations: Option[Set[String]]): RsaJwk =
    RsaJwk(keyId, use, algorithm, modulus, exponent, keyOperations)

  override def equals(other: Any): Boolean = other match {
    case that: RsaJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      modulus == that.modulus && exponent == that.exponent && keyOperations == that.keyOperations
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, modulus, exponent, keyOperations).hashCode()

  override def toString: String =
    s"RsaJwk($keyId,$use,$algorithm,$modulus,$exponent,$keyOperations)"

  lazy val publicKey: RSAPublicKey = JwtUtils.rsaPublicKey(modulus, exponent)

  /** The `n` member: the modulus as unsigned big-endian base64url. */
  lazy val n: String = JwtUtils.encodeUInt(modulus)

  /** The `e` member: the public exponent as unsigned big-endian base64url. */
  lazy val e: String = JwtUtils.encodeUInt(exponent)

  private[jwt] def keyType = "RSA"

  private[jwt] def keyMembers = Seq("n" -> n, "e" -> e)

  private[jwt] def isCompatibleWith(algorithm: JwtAsymmetricAlgorithm): Boolean =
    algorithm.isInstanceOf[JwtRSAAlgorithm]
}

object EcJwk {
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      curve: EcCurve,
      xCoordinate: BigInteger,
      yCoordinate: BigInteger,
      keyOperations: Option[Set[String]] = None
  ): EcJwk = new EcJwk(keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations)
}

/** @throws JwtValidationException
  *   if a coordinate does not fit the curve length, is negative, or the point is not on the curve
  */
final class EcJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val curve: EcCurve,
    val xCoordinate: BigInteger,
    val yCoordinate: BigInteger,
    val keyOperations: Option[Set[String]]
) extends Jwk {
  JwtUtils.requireFits(xCoordinate, curve.coordinateLength)
  JwtUtils.requireFits(yCoordinate, curve.coordinateLength)
  if (!isOnCurve) throw new JwtValidationException("The point is not on the curve.")

  def withKeyId(keyId: Option[String]): EcJwk =
    EcJwk(keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations)

  def withUse(use: Option[JwkUse]): EcJwk =
    EcJwk(keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations)

  def withAlgorithm(algorithm: Option[String]): EcJwk =
    EcJwk(keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations)

  def withKeyOperations(keyOperations: Option[Set[String]]): EcJwk =
    EcJwk(keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations)

  override def equals(other: Any): Boolean = other match {
    case that: EcJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      curve == that.curve && xCoordinate == that.xCoordinate && yCoordinate == that.yCoordinate &&
      keyOperations == that.keyOperations
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, curve, xCoordinate, yCoordinate, keyOperations).hashCode()

  override def toString: String =
    s"EcJwk($keyId,$use,$algorithm,$curve,$xCoordinate,$yCoordinate,$keyOperations)"

  /** The `x` member: the coordinate as base64url of exactly `curve.coordinateLength` bytes. */
  lazy val x: String = JwtUtils.encodeFixed(xCoordinate, curve.coordinateLength)

  /** The `y` member: the coordinate as base64url of exactly `curve.coordinateLength` bytes. */
  lazy val y: String = JwtUtils.encodeFixed(yCoordinate, curve.coordinateLength)

  lazy val publicKey: ECPublicKey =
    KeyFactory
      .getInstance("EC")
      .generatePublic(
        new ECPublicKeySpec(new ECPoint(xCoordinate, yCoordinate), curve.parameterSpec)
      )
      .asInstanceOf[ECPublicKey]

  private def isOnCurve: Boolean = {
    val ecCurve = curve.parameterSpec.getCurve
    val p = ecCurve.getField.asInstanceOf[ECFieldFp].getP
    val inRange = xCoordinate.compareTo(p) < 0 && yCoordinate.compareTo(p) < 0
    inRange && yCoordinate.multiply(yCoordinate).mod(p) == xCoordinate
      .pow(3)
      .add(ecCurve.getA.multiply(xCoordinate))
      .add(ecCurve.getB)
      .mod(p)
  }

  private[jwt] def keyType = "EC"

  private[jwt] def keyMembers = Seq("crv" -> curve.name, "x" -> x, "y" -> y)

  private[jwt] def isCompatibleWith(algorithm: JwtAsymmetricAlgorithm): Boolean =
    (algorithm, curve) match {
      case (JwtAlgorithm.ES256, EcCurve.P256) => true
      case (JwtAlgorithm.ES384, EcCurve.P384) => true
      case (JwtAlgorithm.ES512, EcCurve.P521) => true
      case _                                  => false
    }
}

object OkpJwk {
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      algorithm: Option[String],
      curve: OkpCurve,
      x: String,
      keyOperations: Option[Set[String]] = None
  ): OkpJwk = new OkpJwk(keyId, use, algorithm, curve, x, keyOperations)
}

/** An `OKP` JWK (RFC 8037) holding an Ed25519 or Ed448 public key.
  *
  * Building the `publicKey` of such a key requires a JDK that provides the `EdDSA` `KeyFactory`,
  * which is the case from JDK 15 on. See [[OkpCurve]].
  *
  * @param x
  *   the `x` member: the raw public key as unpadded base64url
  * @throws JwtValidationException
  *   if `x` does not decode to `curve.keyLength` bytes
  * @throws java.lang.IllegalArgumentException
  *   if `x` is not valid base64url
  */
final class OkpJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val algorithm: Option[String],
    val curve: OkpCurve,
    val x: String,
    val keyOperations: Option[Set[String]]
) extends Jwk {
  JwtUtils.requireDecodedLength("x", x, curve.keyLength)

  def withKeyId(keyId: Option[String]): OkpJwk =
    OkpJwk(keyId, use, algorithm, curve, x, keyOperations)

  def withUse(use: Option[JwkUse]): OkpJwk =
    OkpJwk(keyId, use, algorithm, curve, x, keyOperations)

  def withAlgorithm(algorithm: Option[String]): OkpJwk =
    OkpJwk(keyId, use, algorithm, curve, x, keyOperations)

  def withKeyOperations(keyOperations: Option[Set[String]]): OkpJwk =
    OkpJwk(keyId, use, algorithm, curve, x, keyOperations)

  override def equals(other: Any): Boolean = other match {
    case that: OkpJwk =>
      keyId == that.keyId && use == that.use && algorithm == that.algorithm &&
      curve == that.curve && x == that.x && keyOperations == that.keyOperations
    case _ => false
  }

  override def hashCode(): Int =
    (keyId, use, algorithm, curve, x, keyOperations).hashCode()

  override def toString: String = s"OkpJwk($keyId,$use,$algorithm,$curve,$x,$keyOperations)"

  /** The raw public key. A fresh array is returned on every call. */
  def keyBytes: Array[Byte] = JwtBase64.decode(x)

  lazy val publicKey: PublicKey =
    KeyFactory
      .getInstance(JwtUtils.EdDSA)
      .generatePublic(new X509EncodedKeySpec(curve.x509Header ++ keyBytes))

  private[jwt] def keyType = "OKP"

  private[jwt] def keyMembers = Seq("crv" -> curve.name, "x" -> x)

  @nowarn("cat=deprecation")
  private[jwt] def isCompatibleWith(algorithm: JwtAsymmetricAlgorithm): Boolean =
    (algorithm, curve) match {
      case (JwtAlgorithm.EdDSA, _)                  => true
      case (JwtAlgorithm.Ed25519, OkpCurve.Ed25519) => true
      case _                                        => false
    }
}

object AkpJwk {
  def apply(
      keyId: Option[String],
      use: Option[JwkUse],
      signatureAlgorithm: JwtMLDSAAlgorithm,
      pub: String,
      keyOperations: Option[Set[String]] = None
  ): AkpJwk = new AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations)

  private[jwt] def algorithmOf(alg: String): JwtMLDSAAlgorithm =
    JwtAlgorithm.fromString(alg) match {
      case mlDsa: JwtMLDSAAlgorithm => mlDsa
      case _                        => throw new JwtNonSupportedAlgorithm(alg)
    }

  private[jwt] def fromMembers(
      keyId: Option[String],
      use: Option[JwkUse],
      keyOperations: Option[Set[String]],
      required: String => String
  ): AkpJwk = {
    val algorithm = algorithmOf(required("alg"))
    AkpJwk(
      keyId,
      use,
      algorithm,
      JwtBase64.encodeString(
        JwtUtils.decodeFixed("pub", required("pub"), algorithm.publicKeyLength)
      ),
      keyOperations
    )
  }
}

/** An `AKP` JWK ([[https://www.rfc-editor.org/rfc/rfc9964 RFC 9964]]) holding an ML-DSA public key.
  *
  * The `priv` member of a JWK, when present, is ignored. Building the `publicKey` of such a key
  * requires a JDK that provides the ML-DSA `KeyFactory`.
  *
  * @param signatureAlgorithm
  *   the `alg` member, which is required for AKP keys
  * @param pub
  *   the `pub` member: the raw public key as unpadded base64url
  * @throws JwtValidationException
  *   if `pub` does not decode to `signatureAlgorithm.publicKeyLength` bytes
  * @throws java.lang.IllegalArgumentException
  *   if `pub` is not valid base64url
  */
final class AkpJwk private (
    val keyId: Option[String],
    val use: Option[JwkUse],
    val signatureAlgorithm: JwtMLDSAAlgorithm,
    val pub: String,
    val keyOperations: Option[Set[String]]
) extends Jwk {
  JwtUtils.requireDecodedLength("pub", pub, signatureAlgorithm.publicKeyLength)

  /** The `alg` member. */
  def algorithm: Option[String] = Some(signatureAlgorithm.name)

  def withKeyId(keyId: Option[String]): AkpJwk =
    AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations)

  def withUse(use: Option[JwkUse]): AkpJwk =
    AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations)

  def withKeyOperations(keyOperations: Option[Set[String]]): AkpJwk =
    AkpJwk(keyId, use, signatureAlgorithm, pub, keyOperations)

  override def equals(other: Any): Boolean = other match {
    case that: AkpJwk =>
      keyId == that.keyId && use == that.use && signatureAlgorithm == that.signatureAlgorithm &&
      pub == that.pub && keyOperations == that.keyOperations
    case _ => false
  }

  override def hashCode(): Int = (keyId, use, signatureAlgorithm, pub, keyOperations).hashCode()

  override def toString: String =
    s"AkpJwk($keyId,$use,${signatureAlgorithm.name},$pub,$keyOperations)"

  /** The raw public key. A fresh array is returned on every call. */
  def keyBytes: Array[Byte] = JwtBase64.decode(pub)

  lazy val publicKey: PublicKey =
    KeyFactory
      .getInstance(signatureAlgorithm.fullName)
      .generatePublic(new X509EncodedKeySpec(MlDsaKeyEncoding.spki(signatureAlgorithm, keyBytes)))

  private[jwt] def keyType = "AKP"

  private[jwt] def keyMembers = Seq("pub" -> pub)

  /** RFC 9964 section 6: `alg`, `kty` and `pub`. */
  override private[jwt] def thumbprintMembers =
    Seq("alg" -> signatureAlgorithm.name, "kty" -> keyType, "pub" -> pub)

  private[jwt] def isCompatibleWith(algorithm: JwtAsymmetricAlgorithm): Boolean =
    algorithm == signatureAlgorithm
}
