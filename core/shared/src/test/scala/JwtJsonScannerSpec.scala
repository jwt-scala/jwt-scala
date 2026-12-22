package pdi.jwt

class JwtJsonScannerSpec extends munit.FunSuite {

  test("should parse empty and whitespace-padded objects") {
    assertEquals(JwtJsonScanner.parseObject("{}"), Some(JwtJsonScanner.JsonObject(Nil)))
    assertEquals(
      JwtJsonScanner.parseObject(" \n\t { \r\n } \t "),
      Some(JwtJsonScanner.JsonObject(Nil))
    )
    assertEquals(JwtJsonScanner.extractString("{}", "iss"), None)
    assertEquals(JwtJsonScanner.filterObject("{}")(_ => true), "{}")
  }

  test("should parse typed JsonValue variants") {
    val json = """{"s":"hi","n":42,"f":3.14,"b":true,"o":{"k":1}}"""
    val obj = JwtJsonScanner.parseObject(json).get
    assertEquals(
      obj.fields.map(f => f.key -> f.value),
      List(
        "s" -> JwtJsonScanner.JsonString("hi", "\"hi\""),
        "n" -> JwtJsonScanner.JsonLong(42L, "42"),
        "f" -> JwtJsonScanner.JsonOther("3.14"),
        "b" -> JwtJsonScanner.JsonOther("true"),
        "o" -> JwtJsonScanner.JsonOther("""{"k":1}""")
      )
    )
  }

  test("should extract strings and longs from top-level members") {
    val json = """{"iss":"https://issuer.example.com","exp":1300819380,"neg":-42,"flag":true}"""
    assertEquals(JwtJsonScanner.extractString(json, "iss"), Some("https://issuer.example.com"))
    assertEquals(JwtJsonScanner.extractLong(json, "exp"), Some(1300819380L))
    assertEquals(JwtJsonScanner.extractLong(json, "neg"), Some(-42L))
    assertEquals(JwtJsonScanner.extractString(json, "exp"), None)
    assertEquals(JwtJsonScanner.extractLong(json, "iss"), None)
    assertEquals(JwtJsonScanner.extractLong(json, "flag"), None)
  }

  test("should unescape all JSON escape sequences including surrogate pairs") {
    val json =
      """{"slashes":"https:\/\/a.b","quotes":"say \"hi\"","trail":"a\\","ctrl":"a\b\f\n\r\tb","uni":"caf\u00e9 \uD83D\uDE00","bad":"x\u12z"}"""
    assertEquals(JwtJsonScanner.extractString(json, "slashes"), Some("https://a.b"))
    assertEquals(JwtJsonScanner.extractString(json, "quotes"), Some("say \"hi\""))
    assertEquals(JwtJsonScanner.extractString(json, "trail"), Some("a\\"))
    assertEquals(JwtJsonScanner.extractString(json, "ctrl"), Some("a\b\f\n\r\tb"))
    assertEquals(JwtJsonScanner.extractString(json, "uni"), Some("caf\u00e9 \uD83D\uDE00"))
    assertEquals(JwtJsonScanner.extractString(json, "bad"), Some("xu12z"))
  }

  test("should handle nested objects, arrays, and deep nesting iteratively") {
    val nested =
      """{"user":{"exp":1,"arr":[1,"]not-end",{"iss":"inner"}]},"exp":99,"iss":"top"}"""
    assertEquals(JwtJsonScanner.extractLong(nested, "exp"), Some(99L))
    assertEquals(JwtJsonScanner.extractString(nested, "iss"), Some("top"))
    assertEquals(
      JwtJsonScanner.filterObject(nested)(m => m.key == "exp" || m.key == "iss"),
      """{"user":{"exp":1,"arr":[1,"]not-end",{"iss":"inner"}]}}"""
    )

    val depth = 5000
    val deep = "{\"a\":" + ("[" * depth) + "1" + ("]" * depth) + ",\"iss\":\"ok\"}"
    assertEquals(JwtJsonScanner.extractString(deep, "iss"), Some("ok"))
  }

  test("should handle pretty-printed JSON and preserve commas/braces in custom values") {
    val json = "{\n\t\"iss\": \"a\",\n\t\"msg\": \"x, ,y,}\",\n\t\"sub\": \"b\"\n}"
    assertEquals(JwtJsonScanner.extractString(json, "iss"), Some("a"))
    assertEquals(JwtJsonScanner.extractString(json, "sub"), Some("b"))
    assertEquals(
      JwtJsonScanner.filterObject(json)(m => m.key == "iss" || m.key == "sub"),
      """{"msg": "x, ,y,}"}"""
    )
  }

  test("should handle legacy missing closing brace and malformed inputs safely") {
    assertEquals(JwtJsonScanner.extractString("""{"sub":"das-hed"""", "sub"), Some("das-hed"))
    assertEquals(JwtJsonScanner.extractString("""{"iss":"abc\""", "iss"), None)
    assertEquals(JwtJsonScanner.parseObject("not-json"), None)
    assertEquals(JwtJsonScanner.parseObject("""{"a":1} trailing"""), None)
    assertEquals(JwtJsonScanner.parseObject("""{"a":1,}"""), None)
    assertEquals(JwtJsonScanner.filterObject("""{"iss":"abc\""")(_ => true), """{"iss":"abc\""")
  }
}
