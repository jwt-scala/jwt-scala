package pdi.jwt

import java.time.Clock
import scala.util.matching.Regex

/** Test implementation of [[JwtCore]] using only Strings. Most of the time, you should use a lib
  * implementing JSON and shouldn't be using this object. But just in case you need pure Scala
  * support, here it is.
  *
  * To see a full list of samples, check the
  * [[https://jwt-scala.github.io/jwt-scala/jwt-core-jwt.html online documentation]].
  *
  * '''Warning''': since there is no JSON support in Scala, this object doesn't have any way to
  * parse a JSON string as an AST, so it only uses regex with all the limitations it implies. Try
  * not to use keys like `exp` and `nbf` in sub-objects of the claim. For example, if you try to use
  * the following claim: `{"user":{"exp":1},"exp":1300819380}`, it should be correct but it will
  * fail because the regex extracting the expiration will return `1` instead of `1300819380`. Sorry
  * about that.
  */
object Jwt extends Jwt(Clock.systemUTC) {
  def apply(clock: Clock) = new Jwt(clock)
}

class Jwt(override val clock: Clock) extends JwtCore[JwtHeader, JwtClaim] {
  private val extractAlgorithmRegex = "\"alg\" *: *\"([a-zA-Z0-9-]+)\"".r
  protected def extractAlgorithm(header: String): Option[JwtAlgorithm] =
    (extractAlgorithmRegex.findFirstMatchIn(header)).map(_.group(1)).flatMap {
      case "none"       => None
      case name: String => Some(JwtAlgorithm.fromString(name))
    }

  // Finds the first `"<key>": "<value>"` member and returns the start of the member and the
  // bounds of the raw value. The value is scanned without a regex so that escape sequences such
  // as \" or \/ are handled and long values cannot overflow the regex engine's stack.
  private def findStringValue(json: String, key: Regex): Option[(Int, Int, Int)] =
    key.findFirstMatchIn(json).flatMap { m =>
      var i = m.end
      while (i < json.length && json.charAt(i) != '"') {
        i += (if (json.charAt(i) == '\\') 2 else 1)
      }
      if (i < json.length) Some((m.start, m.end, i)) else None
    }

  private def extractString(claim: String, key: Regex): Option[String] =
    findStringValue(claim, key).map(v => unescapeJson(claim.substring(v._2, v._3)))

  private def clearString(json: String, key: Regex): String =
    findStringValue(json, key).fold(json)(v => json.substring(0, v._1) + json.substring(v._3 + 1))

  private def unescapeJson(value: String): String = {
    val builder = new java.lang.StringBuilder(value.length)
    var i = 0
    while (i < value.length) {
      val c = value.charAt(i)
      if (c != '\\' || i + 1 == value.length) {
        builder.append(c)
        i += 1
      } else if (value.charAt(i + 1) == 'u' && isHexEscape(value, i + 2)) {
        builder.append(Integer.parseInt(value.substring(i + 2, i + 6), 16).toChar)
        i += 6
      } else {
        val escaped = value.charAt(i + 1) match {
          case 'b'   => '\b'
          case 'f'   => '\f'
          case 'n'   => '\n'
          case 'r'   => '\r'
          case 't'   => '\t'
          case other => other
        }
        builder.append(escaped)
        i += 2
      }
    }
    builder.toString
  }

  private def isHexEscape(value: String, start: Int): Boolean = {
    val end = start + 4
    end <= value.length && value.substring(start, end).forall(isAsciiHexDigit)
  }

  private def isAsciiHexDigit(ch: Char): Boolean =
    (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')

  private val extractIssuerRegex = "\"iss\" *: *\"".r
  protected def extractIssuer(claim: String): Option[String] =
    extractString(claim, extractIssuerRegex)

  private val extractSubjectRegex = "\"sub\" *: *\"".r
  protected def extractSubject(claim: String): Option[String] =
    extractString(claim, extractSubjectRegex)

  private val extractExpirationRegex = "\"exp\" *: *([0-9]+)".r
  protected def extractExpiration(claim: String): Option[Long] =
    (extractExpirationRegex.findFirstMatchIn(claim)).map(_.group(1)).map(_.toLong)

  private val extractNotBeforeRegex = "\"nbf\" *: *([0-9]+)".r
  protected def extractNotBefore(claim: String): Option[Long] =
    (extractNotBeforeRegex.findFirstMatchIn(claim)).map(_.group(1)).map(_.toLong)

  private val extractIssuedAtRegex = "\"iat\" *: *([0-9]+)".r
  protected def extractIssuedAt(claim: String): Option[Long] =
    (extractIssuedAtRegex.findFirstMatchIn(claim)).map(_.group(1)).map(_.toLong)

  private val extractJwtIdRegex = "\"jti\" *: *\"".r
  protected def extractJwtId(claim: String): Option[String] =
    extractString(claim, extractJwtIdRegex)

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

  protected def clearAll(json: String): String = {
    val dirtyJson = List[String => String](
      clearString(_, extractIssuerRegex),
      clearString(_, extractSubjectRegex),
      clearRegex(_, extractExpirationRegex),
      clearRegex(_, extractNotBeforeRegex),
      clearRegex(_, extractIssuedAtRegex),
      clearString(_, extractJwtIdRegex)
    ).foldLeft(json)((acc, clear) => clear(acc))

    clearStart(clearEnd(clearMiddle(dirtyJson)))
  }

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
