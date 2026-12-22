package pdi.jwt

/** Minimal, zero-dependency scanner for top-level fields of a JSON object.
  *
  * Parses top-level members into a shallow [[JwtJsonScanner.JsonObject]] where string and integer
  * values are typed and nested objects/arrays are kept as opaque raw slices, avoiding recursion and
  * full AST allocation.
  */
private[jwt] object JwtJsonScanner {

  sealed trait JsonValue {
    def raw: String
  }
  final case class JsonString(value: String, raw: String) extends JsonValue
  final case class JsonLong(value: Long, raw: String) extends JsonValue
  final case class JsonOther(raw: String) extends JsonValue

  final case class JsonField(key: String, rawMember: String, value: JsonValue)

  final case class JsonObject(fields: List[JsonField]) {
    def string(key: String): Option[String] =
      fields.collectFirst { case JsonField(`key`, _, JsonString(v, _)) => v }

    def long(key: String): Option[Long] =
      fields.collectFirst { case JsonField(`key`, _, JsonLong(v, _)) => v }

    def without(drop: JsonField => Boolean): String =
      fields.filterNot(drop).map(_.rawMember).mkString("{", ",", "}")
  }

  def parseObject(json: String): Option[JsonObject] =
    new Cursor(json).readObject()

  def extractString(json: String, key: String): Option[String] =
    parseObject(json).flatMap(_.string(key))

  def extractLong(json: String, key: String): Option[Long] =
    parseObject(json).flatMap(_.long(key))

  def filterObject(json: String)(drop: JsonField => Boolean): String =
    parseObject(json).fold(json)(_.without(drop))

  final private class Cursor(s: String) {
    private var pos: Int = 0

    private def hasNext: Boolean = pos < s.length
    private def peek: Char = s.charAt(pos)

    private def skipWs(): Unit =
      while (pos < s.length && isWs(s.charAt(pos))) pos += 1

    private def consume(expected: Char): Boolean =
      if (pos < s.length && s.charAt(pos) == expected) {
        pos += 1
        true
      } else false

    private def readString(): Option[String] = {
      if (!consume('"')) return None
      val start = pos
      while (pos < s.length) {
        val c = s.charAt(pos)
        if (c == '"') {
          val end = pos
          pos += 1
          return Some(unescapeJson(s, start, end))
        }
        pos += (if (c == '\\') 2 else 1)
      }
      None
    }

    private def skipString(): Boolean = {
      if (!consume('"')) return false
      while (pos < s.length) {
        val c = s.charAt(pos)
        if (c == '"') {
          pos += 1
          return true
        }
        pos += (if (c == '\\') 2 else 1)
      }
      false
    }

    private def skipNested(): Boolean = {
      var depth = 0
      while (pos < s.length) {
        s.charAt(pos) match {
          case '"' =>
            if (!skipString()) return false
          case '{' | '[' =>
            depth += 1
            pos += 1
          case '}' | ']' =>
            depth -= 1
            pos += 1
            if (depth == 0) return true
          case _ =>
            pos += 1
        }
      }
      false
    }

    private def readValue(): Option[JsonValue] = {
      if (!hasNext) return None
      val start = pos
      peek match {
        case '"' =>
          readString().map(decoded => JsonString(decoded, s.substring(start, pos)))
        case '{' | '[' =>
          if (skipNested()) Some(JsonOther(s.substring(start, pos))) else None
        case _ =>
          while (pos < s.length && !isDelimiter(s.charAt(pos))) pos += 1
          if (pos == start) None
          else {
            val raw = s.substring(start, pos)
            Some(raw.toLongOption.fold[JsonValue](JsonOther(raw))(JsonLong(_, raw)))
          }
      }
    }

    private def readField(): Option[JsonField] = {
      val memberStart = pos
      readString().flatMap { key =>
        skipWs()
        if (!consume(':')) None
        else {
          skipWs()
          readValue().map(JsonField(key, s.substring(memberStart, pos), _))
        }
      }
    }

    def readObject(): Option[JsonObject] = {
      skipWs()
      if (!consume('{')) return None
      skipWs()
      if (!hasNext) return None
      if (consume('}')) {
        skipWs()
        return if (!hasNext) Some(JsonObject(Nil)) else None
      }

      val fields = List.newBuilder[JsonField]
      while (hasNext) {
        readField() match {
          case Some(field) => fields += field
          case None        => return None
        }
        skipWs()
        if (!hasNext) return Some(JsonObject(fields.result()))
        if (consume('}')) {
          skipWs()
          return if (!hasNext) Some(JsonObject(fields.result())) else None
        } else if (consume(',')) {
          skipWs()
        } else {
          return None
        }
      }
      None
    }
  }

  private def isWs(c: Char): Boolean =
    c == ' ' || c == '\t' || c == '\r' || c == '\n'

  private def isDelimiter(c: Char): Boolean =
    isWs(c) || c == ',' || c == '}' || c == ']'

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
}
