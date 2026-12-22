package pdi.jwt

import java.time.Clock
import scala.util.matching.Regex

/** Lightweight implementation of [[JwtCore]] using only Strings. Most of the time, you should use a
  * lib implementing JSON rather than this object. But just in case you need pure Scala support with
  * no JSON dependency, here it is.
  *
  * To see a full list of samples, check the
  * [[https://jwt-scala.github.io/jwt-scala/jwt-core-jwt.html online documentation]].
  *
  * '''Note''': this object uses a minimal top-level JSON object scanner to extract registered
  * claims (`alg`, `iss`, `sub`, `exp`, `nbf`, `iat`, `jti`) without parsing the full payload into a
  * JSON AST. For full JSON support (including `aud` and typed custom claims), use one of the
  * JSON-backed modules.
  */
object Jwt extends Jwt(Clock.systemUTC) {
  def apply(clock: Clock) = new Jwt(clock)

  private def isExtractedClaim(field: JwtJsonScanner.JsonField): Boolean = field match {
    case JwtJsonScanner.JsonField("iss" | "sub" | "jti", _, _: JwtJsonScanner.JsonString) => true
    case JwtJsonScanner.JsonField("exp" | "nbf" | "iat", _, _: JwtJsonScanner.JsonLong)   => true
    case _                                                                                => false
  }
}

class Jwt(override val clock: Clock) extends JwtCore[JwtHeader, JwtClaim] {
  protected def extractAlgorithm(header: String): Option[JwtAlgorithm] =
    JwtJsonScanner.extractString(header, "alg").flatMap {
      case "" | "none"  => None
      case name: String => Some(JwtAlgorithm.fromString(name))
    }

  protected def extractIssuer(claim: String): Option[String] =
    JwtJsonScanner.extractString(claim, "iss")

  protected def extractSubject(claim: String): Option[String] =
    JwtJsonScanner.extractString(claim, "sub")

  protected def extractExpiration(claim: String): Option[Long] =
    JwtJsonScanner.extractLong(claim, "exp")

  protected def extractNotBefore(claim: String): Option[Long] =
    JwtJsonScanner.extractLong(claim, "nbf")

  protected def extractIssuedAt(claim: String): Option[Long] =
    JwtJsonScanner.extractLong(claim, "iat")

  protected def extractJwtId(claim: String): Option[String] =
    JwtJsonScanner.extractString(claim, "jti")

  private val clearStartRegex = "\\{ *,".r
  protected def clearStart(json: String): String =
    clearStartRegex.replaceFirstIn(json, "{")

  private val clearMiddleRegex = ", *(?=,)".r
  protected def clearMiddle(json: String): String =
    clearMiddleRegex.replaceAllIn(json, "")

  private val clearEndRegex = ", *\\}".r
  protected def clearEnd(json: String): String =
    clearEndRegex.replaceFirstIn(json, "}")

  protected def clearRegex(json: String, regex: Regex): String =
    regex.replaceFirstIn(json, "")

  protected def clearAll(json: String): String =
    JwtJsonScanner.filterObject(json)(Jwt.isExtractedClaim)

  protected def headerToJson(header: JwtHeader): String = header.toJson
  protected def claimToJson(claim: JwtClaim): String = claim.toJson

  protected def extractAlgorithm(header: JwtHeader): Option[JwtAlgorithm] = header.algorithm
  protected def extractExpiration(claim: JwtClaim): Option[Long] = claim.expiration
  protected def extractNotBefore(claim: JwtClaim): Option[Long] = claim.notBefore

  protected def parseHeader(header: String): JwtHeader = JwtHeader(extractAlgorithm(header))

  protected def parseClaim(claim: String): JwtClaim =
    JwtClaim(
      content = clearAll(claim),
      issuer = extractIssuer(claim),
      subject = extractSubject(claim),
      expiration = extractExpiration(claim),
      notBefore = extractNotBefore(claim),
      issuedAt = extractIssuedAt(claim),
      jwtId = extractJwtId(claim)
    )
}
