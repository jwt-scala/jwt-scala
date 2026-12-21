package pdi.jwt

import java.math.BigInteger
import java.security.spec.InvalidKeySpecException

import io.circe.ParsingFailure
import pdi.jwt.exceptions.*

class JwtCirceJwkSpec extends munit.FunSuite {
  import JwkTestKeys.*

  private val encoder = java.util.Base64.getUrlEncoder.withoutPadding

  private def b64(bytes: Array[Byte]): String = encoder.encodeToString(bytes)

  private def rsaJson(kid: String, n: String, extra: String = ""): String =
    "{\"kty\":\"RSA\",\"kid\":\"" + kid + "\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\"" + n +
      "\",\"e\":\"AQAB\"" + extra + "}"

  private def ecJson(curve: EcCurve, x: BigInteger, y: BigInteger): String =
    "{\"kty\":\"EC\",\"crv\":\"" + curve.name + "\",\"x\":\"" +
      JwtUtils.encodeFixed(x, curve.coordinateLength) + "\",\"y\":\"" +
      JwtUtils.encodeFixed(y, curve.coordinateLength) + "\"}"

  private def parseJwk(json: String): Jwk = JwtCirce.parseJwk(json)

  private val lenient =
    JwkParseOptions.lenient

  test("parseJwk should round trip every supported key type") {
    val keys: Seq[java.security.PublicKey] =
      Seq(rsaPublic(rsa())) ++ EcCurve.all().map(c => ecPublic(ec(c))) ++
        OkpCurve.all().map(c => okp(c).getPublic)
    keys.foreach { key =>
      val jwk = Jwk.fromPublicKey(key, Some("k"), Some(JwkUse.Signature), Some("ALG"))
      val parsed = parseJwk(jwk.toJson)
      assertEquals(parsed, jwk)
      assertEquals(parsed.asInstanceOf[AsymmetricJwk].publicKey, key)
      assertEquals(parsed.toJson, jwk.toJson)
      assertEquals(parsed.thumbprint, jwk.thumbprint)
    }
  }

  test("parseJwk should round trip an EC key with a short coordinate") {
    val key = ShortP521Key
    assert(unsignedBytes(key.getW.getAffineY).length < 66)
    val jwk = Jwk.fromPublicKey(key)
    assertEquals(parseJwk(jwk.toJson).asInstanceOf[AsymmetricJwk].publicKey, key)
  }

  test("parseJwk should read the use member") {
    def use(value: String) = parseJwk(rsaJson("k", Rfc7638Modulus).replace("\"sig\"", value)).use
    assertEquals(use("\"sig\""), Some(JwkUse.Signature))
    assertEquals(use("\"enc\""), Some(JwkUse.Encryption))
    assertEquals(use("\"other\""), Some(JwkUse.Other("other")))
  }

  test("parseJwk should read the key_ops member") {
    def ops(value: String) =
      parseJwk(rsaJson("k", Rfc7638Modulus, ",\"key_ops\":" + value)).keyOperations
    assertEquals(ops("[\"verify\"]"), Some(Set("verify")))
    assertEquals(ops("[\"verify\",\"encrypt\",\"verify\"]"), Some(Set("verify", "encrypt")))
    assertEquals(ops("[]"), Some(Set.empty[String]))
    assertEquals(parseJwk(rsaJson("k", Rfc7638Modulus)).keyOperations, None)
  }

  test("parseJwk should read key_ops on every key type and write it back") {
    val keys: Seq[java.security.PublicKey] =
      Seq(rsaPublic(rsa()), ecPublic(ec(EcCurve.P384)), okp(OkpCurve.Ed448).getPublic)
    keys.foreach { key =>
      val jwk = Jwk.fromPublicKey(key, Some("k"), keyOperations = Some(Set("verify", "sign")))
      val parsed = parseJwk(jwk.toJson)
      assertEquals(parsed, jwk)
      assertEquals(parsed.keyOperations, Some(Set("verify", "sign")))
      assertEquals(parsed.toJson, jwk.toJson)
    }
  }

  private def invalid(json: String): InvalidJwk = JwtCirce.parseJwk(json, lenient) match {
    case jwk: InvalidJwk => jwk
    case other           => fail(s"Expected an InvalidJwk, got $other")
  }

  private def unsupported(json: String): UnsupportedJwk = JwtCirce.parseJwk(json, lenient) match {
    case jwk: UnsupportedJwk => jwk
    case other               => fail(s"Expected an UnsupportedJwk, got $other")
  }

  test("parseJwk should throw for a key_ops that is not an array of strings") {
    Seq("\"verify\"", "{}", "null", "1", "[1]", "[\"verify\",2]", "[null]", "[[\"verify\"]]")
      .foreach { value =>
        assertEquals(
          intercept[JwtNonStringException](
            JwtCirce.parseJwk(rsaJson("k", Rfc7638Modulus, ",\"key_ops\":" + value))
          ).key,
          "key_ops",
          value
        )
      }
  }

  test("parseJwk should accept a key without kid, use and alg") {
    val jwk = parseJwk("{\"kty\":\"RSA\",\"n\":\"" + Rfc7638Modulus + "\",\"e\":\"AQAB\"}")
    assertEquals((jwk.keyId, jwk.use, jwk.algorithm), (None, None, None))
    assertEquals(jwk.thumbprint.base64Url, Rfc7638Thumbprint)
  }

  test("parseJwk should read private members but never write them with toJson") {
    val jwk = parseJwk(JwtCirce.formatJwk(privateRsa("k"), compactWithPrivate))
    assert(jwk.asInstanceOf[AsymmetricJwk].privateKey.isDefined)
    assert(!jwk.toJson.contains("\"d\""), jwk.toJson)
    assert(!jwk.toJson.contains("\"p\""), jwk.toJson)
    val pair = ec(EcCurve.P256)
    val ecKey = Jwk.fromPublicKey(ecPublic(pair))
    val d = JwtUtils.encodeFixed(
      pair.getPrivate.asInstanceOf[java.security.interfaces.ECPrivateKey].getS,
      EcCurve.P256.coordinateLength
    )
    val parsed = parseJwk(ecKey.toJson.dropRight(1) + ",\"d\":\"" + d + "\"}")
    assert(parsed.asInstanceOf[AsymmetricJwk].privateKey.isDefined)
    assertEquals(parsed.toJson, ecKey.toJson)
  }

  test("parseJwk should let the parsing failure of a document that is not JSON propagate") {
    Seq("not json", "").foreach { json => intercept[ParsingFailure](parseJwk(json)) }
  }

  test("parseJwk should reject a document that is not a JSON object") {
    Seq("[]", "\"RSA\"").foreach { json => intercept[JwtValidationException](parseJwk(json)) }
  }

  test("parseJwk should throw by default for keys that are unsupported or invalid") {
    val _ = intercept[JwtNonSupportedAlgorithm](parseJwk("{\"kty\":\"not-a-key-type\"}"))
    val _ = intercept[JwtValidationException](parseJwk(rsaJson("k", "")))
    val _ = intercept[IllegalArgumentException](parseJwk(rsaJson("k", "!!!")))
    val _ = intercept[InvalidKeySpecException](parseJwk(rsaJson("k", "AQAB")))
    intercept[JwtNonSupportedCurve](
      parseJwk("{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"" + b64(new Array[Byte](32)) + "\"}")
    )
  }

  test("parseJwkSet should keep keys that are unsupported or invalid by default") {
    val json = "{\"keys\":[" + Seq(
      rsaJson("ok", Rfc7638Modulus),
      "{\"kty\":\"not-a-key-type\",\"kid\":\"foo\"}",
      rsaJson("empty", "")
    ).mkString(",") + "]}"
    assertEquals(
      JwtCirce.parseJwkSet(json).keys.map(_.getClass.getSimpleName),
      Seq("RsaJwk", "UnsupportedJwk", "InvalidJwk")
    )
    // But not when asked to be strict
    intercept[JwtNonSupportedAlgorithm](JwtCirce.parseJwkSet(json, JwkParseOptions.strict))
  }

  test("parseJwk should give an UnsupportedJwk for a key type that is not supported") {
    val jwk = unsupported("{\"kty\":\"not-a-key-type\",\"pub\":\"AAAA\"}")
    assert(jwk.errorMessage.contains("not-a-key-type"), jwk.errorMessage)
  }

  test("parseJwk should throw for a missing or non string key parameter") {
    def key(json: String): String =
      intercept[JwtNonStringException](JwtCirce.parseJwk(json)).key
    assertEquals(key("{\"kty\":\"RSA\",\"e\":\"AQAB\"}"), "n")
    assertEquals(key("{\"kty\":\"RSA\",\"n\":12345,\"e\":\"AQAB\"}"), "n")
    assertEquals(
      key("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + b64(new Array[Byte](32)) + "\"}"),
      "y"
    )
    assertEquals(key("{\"kty\":\"EC\",\"x\":\"AA\",\"y\":\"AA\"}"), "crv")
    assertEquals(key(rsaJson("k", Rfc7638Modulus).replace("\"k\"", "7")), "kid")
  }

  test("parseJwk should give an UnsupportedJwk for a curve that is not supported") {
    val coordinate = b64(new Array[Byte](32))
    Seq(
      "{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"" + coordinate + "\",\"y\":\"" + coordinate + "\"}",
      "{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"" + coordinate + "\"}"
    ).foreach { json => unsupported(json) }
  }

  test("parseJwk should give an InvalidJwk for coordinates that are not of the fixed length") {
    val key = Jwk.fromPublicKey(ecPublic(ec(EcCurve.P256))).asInstanceOf[EcJwk]
    def json(x: String, y: String) =
      "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}"
    val short = b64(new Array[Byte](31))
    val long = b64(new Array[Byte](33))
    Seq(
      json(short, key.y),
      json(key.x, long),
      "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + b64(new Array[Byte](31)) + "\"}",
      "{\"kty\":\"OKP\",\"crv\":\"Ed448\",\"x\":\"" + b64(new Array[Byte](32)) + "\"}"
    ).foreach { json => invalid(json) }
  }

  test("parseJwk should give an InvalidJwk for a point that is not on the curve") {
    val key = ecPublic(ec(EcCurve.P384))
    Seq(
      ecJson(EcCurve.P384, key.getW.getAffineX, key.getW.getAffineY.add(BigInteger.ONE)),
      ecJson(EcCurve.P256, BigInteger.ONE, BigInteger.ONE)
    ).foreach { json => invalid(json) }
  }

  test("parseJwk should give an InvalidJwk for a malformed base64url parameter") {
    Seq("!!!", "a+b/").foreach { n => invalid(rsaJson("k", n)) }
  }

  test("parseJwk should give an InvalidJwk for empty parameters") {
    val _ = invalid(rsaJson("k", ""))
  }

  test("parseJwk should give equal OKP keys for two spellings of the same key") {
    def okpJson(x: String): String = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}"
    val nonCanonical = Rfc8037Ed25519X.dropRight(1) + "p"
    assertNotEquals(nonCanonical, Rfc8037Ed25519X)
    assertEquals(JwtBase64.decode(nonCanonical).toList, JwtBase64.decode(Rfc8037Ed25519X).toList)
    val parsed = parseJwk(okpJson(nonCanonical))
    assertEquals(parsed, parseJwk(okpJson(Rfc8037Ed25519X)))
    assertEquals(parsed.asInstanceOf[OkpJwk].x, Rfc8037Ed25519X)
    assertEquals(parsed.thumbprint.base64Url, Rfc8037Ed25519Thumbprint)
  }

  test("parseJwk should give an InvalidJwk for an RSA key the JDK refuses") {
    val _ = invalid(rsaJson("k", "AQAB"))
  }

  test("parseJwkSet should keep an RSA key the JDK refuses as an InvalidJwk") {
    val json =
      "{\"keys\":[" + rsaJson("refused", "AQAB") + "," + rsaJson("ok", Rfc7638Modulus) + "]}"
    val keys = JwtCirce.parseJwkSet(json, lenient).keys
    assertEquals(keys.map(_.keyId), Seq(Some("refused"), Some("ok")))
    assert(keys.head.isInstanceOf[InvalidJwk])
    assert(keys(1).isInstanceOf[RsaJwk])
  }

  private val compactWithPrivate =
    JwkFormatOptions.default.withPrettyPrint(false).withIncludePrivate(true)

  private def privateRsa(kid: String): Jwk = {
    val pair = rsa()
    Jwk
      .fromPublicKey(rsaPublic(pair), Some(kid))
      .asInstanceOf[RsaJwk]
      .withPrivateKey(Some(pair.getPrivate.asInstanceOf[java.security.interfaces.RSAPrivateKey]))
  }

  private val jwksFixture: String = {
    val ec256 = Jwk.fromPublicKey(ecPublic(ec(EcCurve.P256)), Some("ec-1"), Some(JwkUse.Signature))
    val coordinate = b64(new Array[Byte](32))
    val short = b64(new Array[Byte](31))
    val offCurve = ecJson(EcCurve.P256, BigInteger.ONE, BigInteger.ONE)
    "{\"keys\":[" + Seq(
      rsaJson("rsa-1", Rfc7638Modulus),
      JwtCirce.formatJwk(privateRsa("rsa-2"), compactWithPrivate),
      ec256.toJson,
      "{\"kty\":\"not-a-key-type\",\"kid\":\"hmac\",\"pub\":\"c2VjcmV0\"}",
      "{\"kty\":\"OKP\",\"crv\":\"X25519\",\"kid\":\"x25519\",\"x\":\"" + coordinate + "\"}",
      "{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"kid\":\"k1\",\"x\":\"" + coordinate + "\",\"y\":\"" + coordinate + "\"}",
      "{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"short\",\"x\":\"" + short + "\",\"y\":\"" + short + "\"}",
      offCurve.replace("{", "{\"kid\":\"off-curve\","),
      rsaJson("bad-n", "!!!"),
      "\"a string\"",
      "42",
      "null"
    ).mkString(",") + "]}"
  }

  test("parseJwkSet should keep the keys that are not usable as such, and what is not an object") {
    val set = JwtCirce.parseJwkSet(jwksFixture, lenient)
    assertEquals(
      set.keys.map(_.getClass.getSimpleName),
      Seq(
        "RsaJwk",
        "RsaJwk",
        "EcJwk",
        "UnsupportedJwk",
        "UnsupportedJwk",
        "UnsupportedJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk"
      )
    )
    assertEquals(
      set.keys.take(3).map(_.keyId) ++ set.keys.drop(3).map(_.keyId),
      Seq(Some("rsa-1"), Some("rsa-2"), Some("ec-1")) ++ Seq(
        Some("hmac"),
        Some("x25519"),
        Some("k1"),
        Some("short"),
        Some("off-curve"),
        Some("bad-n"),
        None,
        None,
        None
      )
    )
    assertEquals(set.find("rsa-1").map(_.algorithm), Some(Some("RS256")))
    assertEquals(set.find("rsa-1").map(_.use), Some(Some(JwkUse.Signature)))
    assertEquals(set.find("rsa-1").map(_.thumbprint.base64Url), Some(Rfc7638Thumbprint))
    assert(set.find("hmac").exists(_.isInstanceOf[UnsupportedJwk]))
    assert(set.find("x25519").exists(_.isInstanceOf[UnsupportedJwk]))
  }

  test("parseJwkSet should not throw for keys that fail with any exception") {
    val good = Jwk.fromPublicKey(rsaPublic(rsa()), Some("good"))
    val json = "{\"keys\":[" + Seq(
      rsaJson("bad-base64", "!!!"),
      rsaJson("bad-empty", ""),
      good.toJson
    ).mkString(",") + "]}"
    val keys = JwtCirce.parseJwkSet(json, lenient).keys
    assertEquals(keys.map(_.keyId), Seq(Some("bad-base64"), Some("bad-empty"), Some("good")))
    assertEquals(keys.last, good)
    assertEquals(keys.count(_.isInstanceOf[InvalidJwk]), 2)
  }

  test("parseJwkSet should keep a key that is not well formed as invalid, and throw when strict") {
    Seq(
      "{\"kid\":\"no-kty\"}",
      "{\"kty\":\"RSA\",\"kid\":\"no-n\",\"e\":\"AQAB\"}",
      rsaJson("bad-string", Rfc7638Modulus, ",\"key_ops\":\"verify\""),
      rsaJson("bad-item", Rfc7638Modulus, ",\"key_ops\":[\"verify\",1]")
    ).foreach { bad =>
      val json = "{\"keys\":[" + rsaJson("ok", Rfc7638Modulus) + "," + bad + "]}"
      val keys = JwtCirce.parseJwkSet(json).keys
      assertEquals(keys.map(_.getClass.getSimpleName), Seq("RsaJwk", "InvalidJwk"))
      intercept[JwtNonStringException](JwtCirce.parseJwkSet(json, JwkParseOptions.strict))
    }
  }

  test("parseJwkSet should read private members but never write them with toJson") {
    val set = JwtCirce.parseJwkSet(jwksFixture, lenient)
    assert(set.find("rsa-2").exists(_.asInstanceOf[AsymmetricJwk].privateKey.isDefined))
    val json = set.toJson
    assert(!json.contains("\"d\""), json)
    assert(!json.contains("\"p\""), json)
  }

  test("parseJwkSet should round trip through toJson") {
    // The JSON of a key that is unusable has none of its parameters, so it is not read back
    val set = JwkSet(
      JwtCirce.parseJwkSet(jwksFixture, lenient).keys.filterNot(_.isInstanceOf[UnusableJwk])
    )
    assertEquals(JwtCirce.parseJwkSet(set.toJson).keys.map(_.toJson), set.keys.map(_.toJson))
    val all = JwkSet(
      Seq(
        Jwk.fromPublicKey(rsaPublic(rsa()), Some("a")),
        Jwk.fromPublicKey(ecPublic(ec(EcCurve.P521)), Some("b")),
        Jwk.fromPublicKey(okp(OkpCurve.Ed25519).getPublic, Some("c")),
        Jwk.fromPublicKey(okp(OkpCurve.Ed448).getPublic, Some("d"))
      )
    )
    assertEquals(JwtCirce.parseJwkSet(all.toJson), all)
  }

  test("parseJwkSet should round trip a kid with a backslash, a quote and a control character") {
    val kid = "a\\b\"c\u0001d\ne\tf/g"
    val jwk = Jwk.fromPublicKey(rsaPublic(rsa()), Some(kid), Some(JwkUse.Signature))
    val set = JwtCirce.parseJwkSet(JwkSet(Seq(jwk)).toJson)
    assertEquals(set.keys.map(_.keyId), Seq(Some(kid)))
    assertEquals(set, JwkSet(Seq(jwk)))
    assertEquals(JwtCirce.parseJwk(jwk.toJson).keyId, Some(kid))
  }

  test("parseJwkSet should accept an empty set") {
    assertEquals(JwtCirce.parseJwkSet("{\"keys\":[]}"), JwkSet(Seq.empty))
  }

  test("parseJwkSet should let the parsing failure of a document that is not JSON propagate") {
    intercept[ParsingFailure](JwtCirce.parseJwkSet("not json"))
  }
}
