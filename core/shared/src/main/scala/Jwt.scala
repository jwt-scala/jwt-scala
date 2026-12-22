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

  final private case class JsonMember(
      key: String,
      memberStart: Int,
      memberEnd: Int,
      valueStart: Int,
      valueEnd: Int
  )

  private def isWs(c: Char): Boolean =
    c == ' ' || c == '\t' || c == '\r' || c == '\n'

  private def skipWs(s: String, from: Int): Int = {
    var i = from
    while (i < s.length && isWs(s.charAt(i))) i += 1
    i
  }

  private def scanStringEnd(s: String, openQuote: Int): Int = {
    var i = openQuote + 1
    while (i < s.length) {
      val c = s.charAt(i)
      if (c == '"') return i
      i += (if (c == '\\') 2 else 1)
    }
    -1
  }

  private def skipValue(s: String, start: Int): Int = {
    val first = s.charAt(start)
    if (first == '"') {
      val end = scanStringEnd(s, start)
      if (end < 0) -1 else end + 1
    } else if (first == '{' || first == '[') {
      var depth = 0
      var i = start
      while (i < s.length) {
        val c = s.charAt(i)
        if (c == '"') {
          val end = scanStringEnd(s, i)
          if (end < 0) return -1
          i = end + 1
        } else if (c == '{' || c == '[') {
          depth += 1
          i += 1
        } else if (c == '}' || c == ']') {
          depth -= 1
          i += 1
          if (depth == 0) return i
        } else {
          i += 1
        }
      }
      -1
    } else {
      var i = start
      while (i < s.length) {
        val c = s.charAt(i)
        if (isWs(c) || c == ',' || c == '}' || c == ']') return if (i == start) -1 else i
        i += 1
      }
      if (i == start) -1 else i
    }
  }

  private def parseObject(s: String): Option[List[JsonMember]] = {
    var i = skipWs(s, 0)
    if (i >= s.length || s.charAt(i) != '{') return None
    i = skipWs(s, i + 1)
    if (i >= s.length) return None
    if (s.charAt(i) == '}') return if (skipWs(s, i + 1) == s.length) Some(Nil) else None

    val members = List.newBuilder[JsonMember]
    while (i < s.length) {
      val memberStart = i
      if (s.charAt(i) != '"') return None
      val keyEnd = scanStringEnd(s, i)
      if (keyEnd < 0) return None
      val key = unescapeJson(s, i + 1, keyEnd)

      i = skipWs(s, keyEnd + 1)
      if (i >= s.length || s.charAt(i) != ':') return None

      val valueStart = skipWs(s, i + 1)
      if (valueStart >= s.length) return None
      val valueEnd = skipValue(s, valueStart)
      if (valueEnd < 0) return None

      members += JsonMember(key, memberStart, valueEnd, valueStart, valueEnd)

      i = skipWs(s, valueEnd)
      if (i >= s.length) return Some(members.result())
      s.charAt(i) match {
        case '}' =>
          return if (skipWs(s, i + 1) == s.length) Some(members.result()) else None
        case ',' =>
          i = skipWs(s, i + 1)
        case _ =>
          return None
      }
    }
    None
  }

  private def unescapeJson(s: String, start: Int, end: Int): String = {
    val firstSlash = s.indexOf('\\', start)
    if (firstSlash < 0 || firstSlash >= end) return s.substring(start, end)

    val builder = new java.lang.StringBuilder(end - start)
    builder.append(s, start, firstSlash)
    var i = firstSlash
    while (i < end) {
      val c = s.charAt(i)
      if (c != '\\' || i + 1 >= end) {
        builder.append(c)
        i += 1
      } else if (s.charAt(i + 1) == 'u' && i + 6 <= end && isHex4(s, i + 2)) {
        builder.append(Integer.parseInt(s.substring(i + 2, i + 6), 16).toChar)
        i += 6
      } else {
        val escaped = s.charAt(i + 1) match {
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

  private def isHex4(s: String, start: Int): Boolean =
    isHexDigit(s.charAt(start)) &&
      isHexDigit(s.charAt(start + 1)) &&
      isHexDigit(s.charAt(start + 2)) &&
      isHexDigit(s.charAt(start + 3))

  private def isHexDigit(ch: Char): Boolean =
    (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')

  private def extractString(json: String, key: String): Option[String] =
    parseObject(json).flatMap(_.find(_.key == key)).collect {
      case m if json.charAt(m.valueStart) == '"' =>
        unescapeJson(json, m.valueStart + 1, m.valueEnd - 1)
    }

  private def extractLong(json: String, key: String): Option[Long] =
    parseObject(json).flatMap(_.find(_.key == key)).flatMap { m =>
      json.substring(m.valueStart, m.valueEnd).toLongOption
    }

  private def isExtractedClaim(json: String, m: JsonMember): Boolean = m.key match {
    case "iss" | "sub" | "jti" => json.charAt(m.valueStart) == '"'
    case "exp" | "nbf" | "iat" => json.substring(m.valueStart, m.valueEnd).toLongOption.isDefined
    case _                     => false
  }
}

class Jwt(override val clock: Clock) extends JwtCore[JwtHeader, JwtClaim] {
  protected def extractAlgorithm(header: String): Option[JwtAlgorithm] =
    Jwt.extractString(header, "alg").flatMap {
      case "" | "none"  => None
      case name: String => Some(JwtAlgorithm.fromString(name))
    }

  protected def extractIssuer(claim: String): Option[String] =
    Jwt.extractString(claim, "iss")

  protected def extractSubject(claim: String): Option[String] =
    Jwt.extractString(claim, "sub")

  protected def extractExpiration(claim: String): Option[Long] =
    Jwt.extractLong(claim, "exp")

  protected def extractNotBefore(claim: String): Option[Long] =
    Jwt.extractLong(claim, "nbf")

  protected def extractIssuedAt(claim: String): Option[Long] =
    Jwt.extractLong(claim, "iat")

  protected def extractJwtId(claim: String): Option[String] =
    Jwt.extractString(claim, "jti")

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
    Jwt.parseObject(json) match {
      case Some(members) =>
        members
          .filterNot(m => Jwt.isExtractedClaim(json, m))
          .map(m => json.substring(m.memberStart, m.memberEnd))
          .mkString("{", ",", "}")
      case None => json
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
