package pdi.jwt

/** Minimal, zero-dependency iterative scanner for top-level members of a JSON object.
  *
  * Extracts string and integer values from top-level keys and reconstructs objects with selected
  * members removed, without parsing nested values into a JSON AST.
  */
private[jwt] object JwtJsonScanner {

  final case class Member(
      key: String,
      memberStart: Int,
      memberEnd: Int,
      valueStart: Int,
      valueEnd: Int
  ) {
    def isString(json: String): Boolean =
      json.charAt(valueStart) == '"'

    def isLong(json: String): Boolean =
      json.substring(valueStart, valueEnd).toLongOption.isDefined
  }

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

  def parseObject(s: String): Option[List[Member]] = {
    var i = skipWs(s, 0)
    if (i >= s.length || s.charAt(i) != '{') return None
    i = skipWs(s, i + 1)
    if (i >= s.length) return None
    if (s.charAt(i) == '}') return if (skipWs(s, i + 1) == s.length) Some(Nil) else None

    val members = List.newBuilder[Member]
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

      members += Member(key, memberStart, valueEnd, valueStart, valueEnd)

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

  def extractString(json: String, key: String): Option[String] =
    parseObject(json).flatMap(_.find(_.key == key)).collect {
      case m if m.isString(json) =>
        unescapeJson(json, m.valueStart + 1, m.valueEnd - 1)
    }

  def extractLong(json: String, key: String): Option[Long] =
    parseObject(json).flatMap(_.find(_.key == key)).flatMap { m =>
      json.substring(m.valueStart, m.valueEnd).toLongOption
    }

  def filterObject(json: String)(drop: Member => Boolean): String =
    parseObject(json) match {
      case Some(members) =>
        members
          .filterNot(drop)
          .map(m => json.substring(m.memberStart, m.memberEnd))
          .mkString("{", ",", "}")
      case None => json
    }
}
