package pdi.jwt

import java.security.{Key, PrivateKey, PublicKey}
import javax.crypto.SecretKey
import scala.collection.IterableOnce
import scala.util.{Failure, Try}

import pdi.jwt.algorithms.*
import pdi.jwt.exceptions.{
  JwtEmptyAlgorithmException,
  JwtLengthException,
  JwtNonEmptyAlgorithmException,
  JwtUnknownKeyIdException,
  JwtValidationException
}

object JwtJsonCommon {

  /** Read each candidate once, in input order. */
  private[jwt] def readJwkSetKeys[J](keys: IterableOnce[J])(readKey: J => Jwk): JwkSet =
    JwkSet(keys.iterator.map(readKey).toList)
}

trait JwtJsonCommon[J, H, C] extends JwtCore[H, C] {
  protected def parse(value: String): J
  protected def stringify(value: J): String
  protected def getAlgorithm(header: J): Option[JwtAlgorithm]

  protected def extractAlgorithm(header: JwtHeader): Option[JwtAlgorithm] = header.algorithm
  protected def extractExpiration(claim: JwtClaim): Option[Long] = claim.expiration
  protected def extractNotBefore(claim: JwtClaim): Option[Long] = claim.notBefore

  /** The `kid` of a header. Only the headers of type `JwtHeader` carry one, override this for a
    * custom header type to use `decodeWithJwks` with it.
    */
  protected def extractKeyId(header: H): Option[String] = header match {
    case jwtHeader: JwtHeader => jwtHeader.keyId
    case _                    => None
  }

  def encode(header: J, claim: J): String = getAlgorithm(header) match {
    case None => encode(stringify(header), stringify(claim))
    case _    => throw new JwtNonEmptyAlgorithmException()
  }

  def encode(header: J, claim: J, key: String): String = getAlgorithm(header) match {
    case Some(algo: JwtAlgorithm) => encode(stringify(header), stringify(claim), key, algo)
    case _                        => throw new JwtEmptyAlgorithmException()
  }

  def encode(header: J, claim: J, key: Key): String = (getAlgorithm(header), key) match {
    case (Some(algo: JwtHmacAlgorithm), k: SecretKey) =>
      encode(stringify(header), stringify(claim), k, algo)
    case (Some(algo: JwtAsymmetricAlgorithm), k: PrivateKey) =>
      encode(stringify(header), stringify(claim), k, algo)
    case _ =>
      throw new JwtValidationException(
        "The key type doesn't match the algorithm type. It's either a SecretKey and a HMAC algorithm or a PrivateKey and a RSA or ECDSA algorithm. And an algorithm is required of course."
      )
  }

  def encode(claim: J): String =
    encode(stringify(claim))

  def encode(claim: J, key: String, algorithm: JwtAlgorithm): String =
    encode(stringify(claim), key, algorithm)

  def encode(claim: J, key: SecretKey, algorithm: JwtHmacAlgorithm): String =
    encode(stringify(claim), key, algorithm)

  def encode(claim: J, key: PrivateKey, algorithm: JwtAsymmetricAlgorithm): String =
    encode(stringify(claim), key, algorithm)

  def decodeJsonAll(token: String, options: JwtOptions): Try[(J, J, String)] =
    decodeRawAll(token, options).map { tuple => (parse(tuple._1), parse(tuple._2), tuple._3) }

  def decodeJsonAll(token: String): Try[(J, J, String)] =
    decodeJsonAll(token, JwtOptions.DEFAULT)

  def decodeJsonAll(
      token: String,
      key: String,
      algorithms: Seq[JwtHmacAlgorithm],
      options: JwtOptions
  ): Try[(J, J, String)] =
    decodeRawAll(token, key, algorithms, options).map { tuple =>
      (parse(tuple._1), parse(tuple._2), tuple._3)
    }

  def decodeJsonAll(
      token: String,
      key: String,
      algorithms: Seq[JwtHmacAlgorithm]
  ): Try[(J, J, String)] =
    decodeJsonAll(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJsonAll(
      token: String,
      key: String,
      algorithms: => Seq[JwtAsymmetricAlgorithm],
      options: JwtOptions
  ): Try[(J, J, String)] =
    decodeRawAll(token, key, algorithms, options).map { tuple =>
      (parse(tuple._1), parse(tuple._2), tuple._3)
    }

  def decodeJsonAll(
      token: String,
      key: String,
      algorithms: => Seq[JwtAsymmetricAlgorithm]
  ): Try[(J, J, String)] =
    decodeJsonAll(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJsonAll(
      token: String,
      key: SecretKey,
      algorithms: Seq[JwtHmacAlgorithm],
      options: JwtOptions
  ): Try[(J, J, String)] =
    decodeRawAll(token, key, algorithms, options).map { tuple =>
      (parse(tuple._1), parse(tuple._2), tuple._3)
    }

  def decodeJsonAll(
      token: String,
      key: SecretKey,
      algorithms: Seq[JwtHmacAlgorithm]
  ): Try[(J, J, String)] =
    decodeJsonAll(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJsonAll(token: String, key: SecretKey, options: JwtOptions): Try[(J, J, String)] =
    decodeJsonAll(token, key, JwtAlgorithm.allHmac(), options)

  def decodeJsonAll(token: String, key: SecretKey): Try[(J, J, String)] =
    decodeJsonAll(token, key, JwtOptions.DEFAULT)

  def decodeJsonAll(
      token: String,
      key: PublicKey,
      algorithms: Seq[JwtAsymmetricAlgorithm],
      options: JwtOptions
  ): Try[(J, J, String)] =
    decodeRawAll(token, key, algorithms, options).map { tuple =>
      (parse(tuple._1), parse(tuple._2), tuple._3)
    }

  def decodeJsonAll(
      token: String,
      key: PublicKey,
      algorithms: Seq[JwtAsymmetricAlgorithm]
  ): Try[(J, J, String)] =
    decodeJsonAll(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJsonAll(token: String, key: PublicKey, options: JwtOptions): Try[(J, J, String)] =
    decodeJsonAll(token, key, JwtAlgorithm.allAsymmetric(), options)

  def decodeJsonAll(token: String, key: PublicKey): Try[(J, J, String)] =
    decodeJsonAll(token, key, JwtOptions.DEFAULT)

  def decodeJson(token: String, options: JwtOptions): Try[J] =
    decodeJsonAll(token, options).map(_._2)

  def decodeJson(token: String): Try[J] =
    decodeJson(token, JwtOptions.DEFAULT)

  def decodeJson(
      token: String,
      key: String,
      algorithms: Seq[JwtHmacAlgorithm],
      options: JwtOptions
  ): Try[J] =
    decodeJsonAll(token, key, algorithms, options).map(_._2)

  def decodeJson(token: String, key: String, algorithms: Seq[JwtHmacAlgorithm]): Try[J] =
    decodeJson(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJson(
      token: String,
      key: String,
      algorithms: => Seq[JwtAsymmetricAlgorithm],
      options: JwtOptions
  ): Try[J] =
    decodeJsonAll(token, key, algorithms, options).map(_._2)

  def decodeJson(token: String, key: String, algorithms: => Seq[JwtAsymmetricAlgorithm]): Try[J] =
    decodeJson(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJson(
      token: String,
      key: SecretKey,
      algorithms: Seq[JwtHmacAlgorithm],
      options: JwtOptions
  ): Try[J] =
    decodeJsonAll(token, key, algorithms, options).map(_._2)

  def decodeJson(token: String, key: SecretKey, algorithms: Seq[JwtHmacAlgorithm]): Try[J] =
    decodeJson(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJson(token: String, key: SecretKey, options: JwtOptions): Try[J] =
    decodeJson(token, key, JwtAlgorithm.allHmac(), options)

  def decodeJson(token: String, key: SecretKey): Try[J] =
    decodeJson(token, key, JwtOptions.DEFAULT)

  def decodeJson(
      token: String,
      key: PublicKey,
      algorithms: Seq[JwtAsymmetricAlgorithm],
      options: JwtOptions
  ): Try[J] =
    decodeJsonAll(token, key, algorithms, options).map(_._2)

  def decodeJson(token: String, key: PublicKey, algorithms: Seq[JwtAsymmetricAlgorithm]): Try[J] =
    decodeJson(token, key, algorithms, JwtOptions.DEFAULT)

  def decodeJson(token: String, key: PublicKey, options: JwtOptions): Try[J] =
    decodeJson(token, key, JwtAlgorithm.allAsymmetric(), options)

  def decodeJson(token: String, key: PublicKey): Try[J] =
    decodeJson(token, key, JwtOptions.DEFAULT)

  /** Parse a JWK document, keeping a key that is not supported or invalid as an [[UnsupportedJwk]]
    * or an [[InvalidJwk]], and a document that is not a JSON object as an [[InvalidJwk]].
    */
  protected def parseJwkLenient(json: String): Jwk

  /** Parse a JWK Set document, keeping the keys that are not supported or invalid, see
    * [[parseJwkLenient]]. An entry of the `keys` array that is not a JSON object is an
    * [[InvalidJwk]].
    */
  protected def parseJwkSetLenient(json: String): JwkSet

  /** Parse a JWK with [[JwkParseOptions.strict]]: a key that is invalid or not supported throws. */
  final def parseJwk(json: String): Jwk = parseJwk(json, JwkParseOptions.strict)

  /** Parse a JWK Set with [[JwkParseOptions.lenient]]: a key that is invalid or not supported is
    * kept, as an [[InvalidJwk]] or an [[UnsupportedJwk]], and fails with the reason when it is
    * selected by `decodeWithJwks`.
    */
  final def parseJwkSet(json: String): JwkSet = parseJwkSet(json, JwkParseOptions.lenient)

  /** Parse a JWK of the `RSA`, `EC`, `OKP`, `AKP` (ML-DSA) or `oct` key type. Private members such
    * as `d`, `p` or `q` are read into the `privateKey` of the key when `d` is present, and the `k`
    * member of an `oct` key is its secret key.
    *
    * A key that is not supported, or that can not be read, throws, unless `options` accept it: it
    * is then an [[UnsupportedJwk]] or an [[InvalidJwk]], which carry the error message and the
    * `kid`, `alg`, `kty`, `use` and `key_ops` members that could be read. A key can not be read
    * when a member that is required is missing or is not of the right type, or when its
    * cryptographic material is not valid, see [[JwkParseOptions]]. A document that is not a JSON
    * object is an [[InvalidJwk]] too.
    *
    * If a member is repeated in the document, the last one is used, as RFC 7517 section 4 allows.
    * Members that are not understood are ignored.
    *
    * Parsing the output of `Jwk.toJson` does not work for an `oct` key, as it has no `k`.
    *
    * @throws pdi.jwt.exceptions.JwtNonStringException
    *   if a member, such as the `kty`, `kid`, `key_ops` or the `k` of an `oct` key, is missing or
    *   has the wrong type, or the private members of an `RSA` key are partial, when rejected
    * @throws pdi.jwt.exceptions.JwtNonSupportedAlgorithm
    *   if the key type is not `RSA`, `EC`, `OKP`, `AKP` (ML-DSA) or `oct`, when rejected
    * @throws pdi.jwt.exceptions.JwtNonSupportedCurve
    *   if the curve is not supported, when rejected
    * @throws pdi.jwt.exceptions.JwtValidationException
    *   if the document is not a JSON object, or a key parameter is empty, has the wrong length or
    *   is a point that is not on the curve, or the private key is not the one of the public key,
    *   when rejected
    * @throws java.lang.IllegalArgumentException
    *   if a key parameter is not valid base64url, when rejected
    * @throws java.lang.Exception
    *   the parse error of the JSON library if the document is not valid JSON
    */
  final def parseJwk(json: String, options: JwkParseOptions): Jwk =
    checkParsed(parseJwkLenient(json), options)

  /** Parse a JWK Set. RFC 7517 section 5 has implementations ignore the keys of a set that use a
    * `kty` that they do not understand, that are missing required members or that have values that
    * are out of the supported ranges. Unless `options` reject them, such keys are kept as an
    * [[UnsupportedJwk]] or an [[InvalidJwk]], see
    * [[parseJwk(json:String,options:pdi\.jwt\.JwkParseOptions)*]], which never match a token but
    * explain why when selected. An entry of the `keys` array that is not a JSON object is an
    * [[InvalidJwk]] too. When they are rejected, the exception of the first such key is thrown. The
    * last of a repeated member is used, and the members of the set that are not understood are
    * ignored. If the document is not valid JSON, the parse error of the JSON library is let
    * through.
    *
    * @throws pdi.jwt.exceptions.JwtValidationException
    *   if the document has no `keys` array
    */
  final def parseJwkSet(json: String, options: JwkParseOptions): JwkSet = {
    val set = parseJwkSetLenient(json)
    set.keys.foreach(checkParsed(_, options))
    set
  }

  private def checkParsed(jwk: Jwk, options: JwkParseOptions): Jwk = jwk match {
    case invalid: InvalidJwk if options.rejectInvalid             => throw invalid.cause
    case unsupported: UnsupportedJwk if options.rejectUnsupported => throw unsupported.cause
    case other                                                    => other
  }

  /** Write a JWK as a JSON object, with the members of `Jwk.toJson`. The private key of the JWK, if
    * any, is only written when `options` include it, see [[JwkFormatOptions.withIncludePrivate]].
    * The output is indented as per [[JwkFormatOptions.withPrettyPrint]], in the manner of the JSON
    * library.
    */
  def formatJwk(jwk: Jwk, options: JwkFormatOptions): String

  /** Write a JWK with the default options, which are to pretty print the public parameters only. */
  def formatJwk(jwk: Jwk): String = formatJwk(jwk, JwkFormatOptions.default)

  /** Write a JWK Set as a JSON object with a `keys` array, each key being written as per
    * [[formatJwk(jwk:pdi\.jwt\.Jwk,options:pdi\.jwt\.JwkFormatOptions)*]]. The private keys are
    * only written when `options` include them.
    */
  def formatJwkSet(keys: JwkSet, options: JwkFormatOptions): String

  /** Write a JWK Set with the default options, which are to pretty print the public parameters
    * only.
    */
  def formatJwkSet(keys: JwkSet): String = formatJwkSet(keys, JwkFormatOptions.default)

  /** Decode a token verified with a key of the set that has the `kid` of its header.
    *
    * As kid values need not be unique in a set (RFC 7517 section 4.5), the first key with the `kid`
    * that is usable for the token is selected. If none is, the failure is the reason the key is not
    * usable when only one key has the `kid`, and otherwise says that multiple keys matched but none
    * were candidates, listing the reason for each. A key that could not be parsed, see
    * [[UnsupportedJwk]] and [[InvalidJwk]], is never usable and its reason is its error message.
    *
    * The key must agree with the algorithm: `RS*` with an RSA key, `ES256`, `ES384` and `ES512`
    * with an EC key on P-256, P-384 and P-521, `EdDSA` with an OKP key, `ML-DSA-*` with the AKP key
    * of the same algorithm, `HS*` with an `oct` key. The token is then verified with the public key
    * of an asymmetric key, or the secret key of a symmetric one. It must not be meant for
    * encryption, its `key_ops`, when present, must contain `verify`, and its `alg`, when present,
    * must be the one of the header.
    *
    * Fetching and caching the set is left to the caller.
    *
    * @return
    *   if successful, the claim of the token. Otherwise a `Failure` holding a
    *   `JwtUnknownKeyIdException` when the token has a `kid` that no key of the set carries, or
    *   another `JwtException`, e.g. a `JwtValidationException` when the token has no `kid` or the
    *   key found is not usable for the token, or the exception that `decode` gives, e.g. the
    *   `IllegalArgumentException` of a header that is not valid base64url, the parsing failure of a
    *   header that is not valid JSON or the `java.security.SignatureException` of a signature that
    *   the JDK rejects as malformed. These exceptions of `decode` are passed through as they are.
    * @param token
    *   a JSON Web Token as a Base64 url-safe encoded String
    * @param keys
    *   the keys the token can be signed with
    * @param algorithms
    *   a list of possible algorithms that the token can use, asymmetric and HMAC ones. See
    *   [[https://jwt-scala.github.io/jwt-scala/#security-concerns Security concerns]] for more
    *   infos.
    * @param options
    *   the validations to perform on the token once its key is selected
    */
  def decodeWithJwks(
      token: String,
      keys: JwkSet,
      algorithms: Seq[JwtAlgorithm],
      options: JwtOptions
  ): Try[C] =
    Try(selectJwk(token, keys, algorithms)).flatMap {
      case jwk: AsymmetricJwk =>
        decode(
          token,
          jwk.publicKey,
          algorithms.collect { case algorithm: JwtAsymmetricAlgorithm => algorithm },
          options
        )
      case jwk: SymmetricJwk =>
        decode(
          token,
          jwk.key,
          algorithms.collect { case algorithm: JwtHmacAlgorithm => algorithm },
          options
        )
      case jwk: UnusableJwk =>
        Failure(new JwtValidationException(jwk.errorMessage))
    }

  def decodeWithJwks(token: String, keys: JwkSet, algorithms: Seq[JwtAlgorithm]): Try[C] =
    decodeWithJwks(token, keys, algorithms, JwtOptions.DEFAULT)

  private def selectJwk(
      token: String,
      keys: JwkSet,
      algorithms: Seq[JwtAlgorithm]
  ): Jwk = {
    val header = tokenHeader(token)
    val algorithm = extractAlgorithm(header) match {
      case None                                    => throw new JwtEmptyAlgorithmException()
      case Some(algo) if algorithms.contains(algo) => algo
      case Some(_)                                 =>
        throw new JwtValidationException("Invalid signature for this token or wrong algorithm.")
    }
    val keyId = extractKeyId(header).getOrElse(
      throw new JwtValidationException("The token header has no key id (kid).")
    )
    val candidates = keys.findAll(keyId)
    if (candidates.isEmpty) throw new JwtUnknownKeyIdException(keyId)
    candidates.find(unusableReason(_, algorithm).isEmpty).getOrElse {
      val reasons = candidates.flatMap(unusableReason(_, algorithm))
      reasons match {
        case single :: Nil => throw new JwtValidationException(single)
        case _             =>
          throw new JwtValidationException(
            s"Multiple keys matched the key id (kid) [$keyId] but none of them were candidates for the token: " +
              reasons.zipWithIndex.map { case (reason, i) => s"(${i + 1}) $reason" }.mkString(" ")
          )
      }
    }
  }

  private def unusableReason(jwk: Jwk, algorithm: JwtAlgorithm): Option[String] =
    if (jwk.isInstanceOf[UnusableJwk]) Some(jwk.asInstanceOf[UnusableJwk].errorMessage)
    else if (!jwk.isCompatibleWith(algorithm))
      Some("The type or curve of the key doesn't match the algorithm.")
    else if (jwk.use.contains(JwkUse.Encryption))
      Some("The key is meant for encryption, not for signatures.")
    else if (jwk.keyOperations.exists(!_.contains("verify")))
      Some("The key is not meant to verify signatures (key_ops).")
    else if (jwk.algorithm.exists(_ != algorithm.name))
      Some("The algorithm of the key differs from the one of the token.")
    else None

  private def tokenHeader(token: String): H = {
    val parts = JwtUtils.splitString(token, '.')
    if (parts.length != 2 && parts.length != 3)
      throw new JwtLengthException(
        "Expected the token to be composed of 2 or 3 parts separated by dots."
      )
    parseHeader(JwtBase64.decodeString(parts(0)))
  }
}
