package pdi.jwt

import java.security.interfaces.{ECPrivateKey, RSAPrivateCrtKey, RSAPrivateKey}
import java.security.spec.ECGenParameterSpec
import java.security.{KeyPair, KeyPairGenerator}
import java.time.Clock
import scala.util.{Failure, Success}

import pdi.jwt.exceptions.*

abstract class JwtJsonCommonSpec[J] extends munit.FunSuite with JsonCommonFixture[J] {
  import JwtJsonCommonSpec.*

  private def asymmetric(jwk: Jwk): AsymmetricJwk = jwk.asInstanceOf[AsymmetricJwk]

  protected def jwtJsonCommon(clock: Clock): JwtJsonUnderTest[J]

  protected def testEncoding: Boolean = true

  lazy val defaultJwt: JwtJsonUnderTest[J] = jwtJsonCommon(Clock.systemUTC)
  lazy val afterExpirationJwt: JwtJsonUnderTest[J] = jwtJsonCommon(afterExpirationClock)
  lazy val validTimeJwt: JwtJsonUnderTest[J] = jwtJsonCommon(validTimeClock)

  def battleTestEncode(d: JsonDataEntryTrait[J], key: String, jwt: JwtJsonUnderTest[J]) = {
    assertEquals(d.token, jwt.encode(d.headerJson, claimJson, key), s"${d.algo.fullName} key")
    assertEquals(
      d.tokenEmpty,
      jwt.encode(claimJson),
      s"${d.algo.fullName} No header, no key, no algo"
    )
    assertEquals(
      d.token,
      jwt.encode(claimJson, key, d.algo),
      s"${d.algo.fullName} No header, key, algo"
    )
  }

  if (testEncoding) {
    test("should encode with no algorithm") {
      assertEquals(tokenEmpty, { defaultJwt.encode(headerEmptyJson, claimJson) }, "Unsigned key")
    }

    test("should encode HMAC") {
      dataJson.foreach { d => battleTestEncode(d, secretKey, defaultJwt) }
    }

    test("should encode RSA") {
      dataRSAJson.foreach { d => battleTestEncode(d, privateKeyRSA, defaultJwt) }
    }
  }

  test("should decodeJsonAll") {
    dataJson.foreach { d =>
      val success = Success((d.headerJson, claimJson, d.signature))
      assertEquals(
        validTimeJwt.decodeJsonAll(d.token, secretKey, JwtAlgorithm.allHmac()),
        success,
        d.algo.fullName
      )
      assertEquals(
        validTimeJwt.decodeJsonAll(d.token, secretKeyOf(d.algo)),
        success,
        d.algo.fullName
      )
    }

    dataRSAJson.foreach { d =>
      val success = Success((d.headerJson, claimJson, d.signature))
      assertEquals(
        validTimeJwt.decodeJsonAll(d.token, publicKeyRSA, JwtAlgorithm.allRSA()),
        success,
        d.algo.fullName
      )
    }
  }

  test("should decodeJson") {
    val success = Success(claimJson)

    dataJson.foreach { d =>
      assertEquals(
        validTimeJwt.decodeJson(d.token, secretKey, JwtAlgorithm.allHmac()),
        success,
        d.algo.fullName
      )
      assertEquals(validTimeJwt.decodeJson(d.token, secretKeyOf(d.algo)), success, d.algo.fullName)
    }

    dataRSAJson.foreach { d =>
      assertEquals(
        validTimeJwt.decodeJson(d.token, publicKeyRSA, JwtAlgorithm.allRSA()),
        success,
        d.algo.fullName
      )
    }
  }

  test("should decodeWithJwks with the key of the set that has the kid of the token") {
    val keys = JwkSet(
      Seq(
        Jwk.fromPublicKey(JwtUtils.parsePublicKey(publicKeyRSA, JwtUtils.RSA), Some("rsa-1"))
      )
    )
    def tokenWith(kid: String): String = validTimeJwt.encode(
      s"""{"typ":"JWT","alg":"RS256","kid":"$kid"}""",
      claim,
      privateKeyRSA,
      JwtAlgorithm.RS256
    )

    val algorithms = JwtAlgorithm.allRSA()

    assertEquals(
      validTimeJwt.decodeWithJwks(tokenWith("rsa-1"), keys, algorithms),
      Success(claimClass)
    )
    validTimeJwt.decodeWithJwks(tokenWith("other"), keys, algorithms) match {
      case Failure(e: JwtUnknownKeyIdException) => assertEquals(e.keyId, "other")
      case other                                => fail(s"Unexpected result: $other")
    }
  }

  test("should decodeAll") {
    dataJson.foreach { d =>
      val success = Success((d.headerClass, claimClass, d.signature))
      assertEquals(
        validTimeJwt.decodeAll(d.token, secretKey, JwtAlgorithm.allHmac()),
        success,
        d.algo.fullName
      )
      assertEquals(validTimeJwt.decodeAll(d.token, secretKeyOf(d.algo)), success, d.algo.fullName)
    }

    dataRSAJson.foreach { d =>
      val success = Success((d.headerClass, claimClass, d.signature))
      assertEquals(
        validTimeJwt.decodeAll(d.token, publicKeyRSA, JwtAlgorithm.allRSA()),
        success,
        d.algo.fullName
      )
    }
  }

  test("should fail to decodeJsonAll and decodeJson when now is after expiration date") {
    dataJson.foreach { d =>
      assert(afterExpirationJwt.decodeJsonAll(d.token, secretKey, JwtAlgorithm.allHmac()).isFailure)

      assert(afterExpirationJwt.decodeJson(d.token, secretKey, JwtAlgorithm.allHmac()).isFailure)

      assert(afterExpirationJwt.decodeAll(d.token, secretKey, JwtAlgorithm.allHmac()).isFailure)
    }

    dataRSAJson.foreach { d =>
      assert(
        afterExpirationJwt.decodeJsonAll(d.token, publicKeyRSA, JwtAlgorithm.allRSA()).isFailure
      )

      assert(afterExpirationJwt.decodeJson(d.token, publicKeyRSA, JwtAlgorithm.allRSA()).isFailure)

      assert(afterExpirationJwt.decodeAll(d.token, publicKeyRSA, JwtAlgorithm.allRSA()).isFailure)
    }
  }

  test(
    "should success to decodeJsonAll and decodeJson when now is after expiration date with options"
  ) {
    val options = JwtOptions(expiration = false)

    dataJson.foreach { d =>
      assert(
        afterExpirationJwt
          .decodeJsonAll(d.token, secretKey, JwtAlgorithm.allHmac(), options)
          .isSuccess
      )

      assert(
        afterExpirationJwt
          .decodeJson(d.token, secretKey, JwtAlgorithm.allHmac(), options)
          .isSuccess
      )

      assert(
        afterExpirationJwt
          .decodeAll(d.token, secretKey, JwtAlgorithm.allHmac(), options)
          .isSuccess
      )
    }

    dataRSAJson.foreach { d =>
      assert(
        afterExpirationJwt
          .decodeJsonAll(d.token, publicKeyRSA, JwtAlgorithm.allRSA(), options)
          .isSuccess
      )

      assert(
        afterExpirationJwt
          .decodeJson(d.token, publicKeyRSA, JwtAlgorithm.allRSA(), options)
          .isSuccess
      )

      assert(
        afterExpirationJwt
          .decodeAll(d.token, publicKeyRSA, JwtAlgorithm.allRSA(), options)
          .isSuccess
      )
    }
  }

  private val lenient = JwkParseOptions.lenient

  private def invalidJwk(json: String): InvalidJwk = defaultJwt.parseJwk(json, lenient) match {
    case jwk: InvalidJwk => jwk
    case other           => fail(s"Expected an InvalidJwk, got $other")
  }

  private def unsupportedJwk(json: String): UnsupportedJwk =
    defaultJwt.parseJwk(json, lenient) match {
      case jwk: UnsupportedJwk => jwk
      case other               => fail(s"Expected an UnsupportedJwk, got $other")
    }

  /** The member that the document of a key is missing or has of the wrong type, which throws when
    * parsing strictly.
    */
  private def badMember(json: String): String =
    intercept[JwtNonStringException](defaultJwt.parseJwk(json)).key

  private def assertInvalid(jwk: => Jwk, messagePart: String): Unit = jwk match {
    case invalid: InvalidJwk =>
      assert(invalid.errorMessage.contains(messagePart), invalid.errorMessage)
    case other => fail(s"Expected an InvalidJwk, got $other")
  }

  test("should parseJwk an RSA key with its private members") {
    val pair = rsaPair()
    val crt = pair.getPrivate.asInstanceOf[RSAPrivateCrtKey]
    val public = Jwk.fromPublicKey(pair.getPublic, Some("rsa-1")).asInstanceOf[RsaJwk]
    val full = public.withPrivateKey(Some(crt))
    val jwk = defaultJwt.formatJwk(full, JwkFormatOptions.default.withIncludePrivate(true))
    defaultJwt.parseJwk(jwk) match {
      case rsa: RsaJwk =>
        assertEquals(rsa.privateKey.map(_.getPrivateExponent), Some(crt.getPrivateExponent))
        assertEquals(
          rsa.privateKey.collect { case k: RSAPrivateCrtKey => k.getPrimeP },
          Some(crt.getPrimeP)
        )
        assertEquals(rsa, full)
        assertEquals(rsa.thumbprint, public.thumbprint)
        assertEquals(rsa.toJson, public.toJson)
      case other => fail(s"Unexpected key: $other")
    }
  }

  test("should parseJwk an RSA key with only a private exponent") {
    val pair = rsaPair()
    val crt = pair.getPrivate.asInstanceOf[RSAPrivateCrtKey]
    val json = Jwk.fromPublicKey(pair.getPublic).toJson.dropRight(1) +
      s""","d":"${JwtUtils.encodeUInt(crt.getPrivateExponent)}"}"""
    val jwk = defaultJwt.parseJwk(json).asInstanceOf[RsaJwk]
    assert(jwk.privateKey.exists(!_.isInstanceOf[RSAPrivateCrtKey]))
    assertEquals(jwk.privateKey.map(_.getPrivateExponent), Some(crt.getPrivateExponent))
  }

  test("should not parseJwk an RSA key with partial private members") {
    val pair = rsaPair()
    val crt = pair.getPrivate.asInstanceOf[RSAPrivateCrtKey]
    val members = Seq(
      "d" -> crt.getPrivateExponent,
      "p" -> crt.getPrimeP,
      "q" -> crt.getPrimeQ,
      "dp" -> crt.getPrimeExponentP,
      "dq" -> crt.getPrimeExponentQ,
      "qi" -> crt.getCrtCoefficient
    ).map { case (name, value) => name -> s""","$name":"${JwtUtils.encodeUInt(value)}"""" }.toMap
    val public = Jwk.fromPublicKey(pair.getPublic).toJson.dropRight(1)
    def parse(names: String*): Jwk =
      defaultJwt.parseJwk(public + names.map(members).mkString + "}")

    // Complete: with and without the CRT members
    assert(asymmetric(parse("d", "p", "q", "dp", "dq", "qi")).privateKey.isDefined)
    assert(asymmetric(parse("d")).privateKey.isDefined)
    // The first missing member is the one reported
    assertEquals(intercept[JwtNonStringException](parse("d", "p")).key, "q")
    assertEquals(intercept[JwtNonStringException](parse("d", "q", "dp", "dq", "qi")).key, "p")
    assertEquals(intercept[JwtNonStringException](parse("d", "p", "q", "dp", "dq")).key, "qi")
    // CRT members without the private exponent
    assertEquals(intercept[JwtNonStringException](parse("p", "q", "dp", "dq", "qi")).key, "d")
    assertEquals(intercept[JwtNonStringException](parse("qi")).key, "d")
  }

  test("should parseJwk a key without a private member as having no private key") {
    val jwk = defaultJwt.parseJwk(s"""{"kty":"RSA","n":"$RsaModulus","e":"AQAB"}""")
    assertEquals(asymmetric(jwk).privateKey, None)
  }

  test("should not parseJwk a private member that is not a string") {
    val json = s"""{"kty":"RSA","n":"$RsaModulus","e":"AQAB","d":1}"""
    assertEquals(badMember(json), "d")
  }

  test("should parseJwk an EC key with its private member") {
    val pair = ecPair()
    val priv = pair.getPrivate.asInstanceOf[ECPrivateKey]
    val public = Jwk.fromPublicKey(pair.getPublic).asInstanceOf[EcJwk]
    val json = public.toJson.dropRight(1) +
      s""","d":"${JwtUtils.encodeFixed(priv.getS, EcCurve.P256.coordinateLength)}"}"""
    val jwk = defaultJwt.parseJwk(json).asInstanceOf[EcJwk]
    assertEquals(jwk.privateKey.map(_.getS), Some(priv.getS))
    assertEquals(jwk, public.withPrivateKey(Some(priv)))
    assertEquals(jwk.toJson, public.toJson)
  }

  test("should not parseJwk a private member that is not the one of the public key") {
    val rsaPublic = Jwk.fromPublicKey(rsaPair().getPublic).toJson.dropRight(1)
    val rsaD =
      JwtUtils.encodeUInt(rsaPair().getPrivate.asInstanceOf[RSAPrivateCrtKey].getPrivateExponent)
    assertInvalid(defaultJwt.parseJwk(rsaPublic + s""","d":"$rsaD"}""", lenient), "does not match")

    val ecPublic = Jwk.fromPublicKey(ecPair().getPublic).toJson.dropRight(1)
    val ecD = JwtUtils.encodeFixed(
      ecPair().getPrivate.asInstanceOf[ECPrivateKey].getS,
      EcCurve.P256.coordinateLength
    )
    assertInvalid(defaultJwt.parseJwk(ecPublic + s""","d":"$ecD"}""", lenient), "does not match")

    assertInvalid(
      defaultJwt.parseJwk(
        s"""{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X","d":"${JwtBase64.encodeString(
            new Array[Byte](32)
          )}"}""",
        lenient
      ),
      "does not match"
    )
  }

  test("should parseJwk an OKP key with its private member") {
    val jwk = defaultJwt.parseJwk(
      s"""{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X","d":"$Ed25519D"}"""
    )
    assertEquals(jwk.toJson, s"""{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X"}""")
    assertEquals(jwk.thumbprint.base64Url, Ed25519Thumbprint)
    assertEquals(
      defaultJwt.formatJwk(jwk, compact.withIncludePrivate(true)),
      s"""{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X","d":"$Ed25519D"}"""
    )
  }

  test("should not parseJwk an OKP private member of the wrong length") {
    val _ = invalidJwk(
      s"""{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X","d":"$Ed25519X$Ed25519X"}"""
    )
  }

  test("should parseJwk an EC key") {
    val jwk = defaultJwt.parseJwk(
      s"""{"kty":"EC","crv":"P-256","kid":"ec-1","x":"$EcX","y":"$EcY"}"""
    )
    jwk match {
      case ec: EcJwk =>
        assertEquals(ec.keyId, Some("ec-1"))
        assertEquals(ec.curve, EcCurve.P256)
        assertEquals(ec.x, EcX)
        assertEquals(ec.y, EcY)
      case other => fail(s"Unexpected key: $other")
    }
  }

  test("should parseJwk an OKP key") {
    val jwk = defaultJwt.parseJwk(s"""{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X"}""")
    jwk match {
      case okp: OkpJwk =>
        assertEquals(okp.curve, OkpCurve.Ed25519)
        assertEquals(okp.x, Ed25519X)
      case other => fail(s"Unexpected key: $other")
    }
    assertEquals(jwk.thumbprint.base64Url, Ed25519Thumbprint)
  }

  test("should parseJwk an AKP key without a private member") {
    val jwk = defaultJwt.parseJwk(s"""{"kty":"AKP","alg":"ML-DSA-44","kid":"k","pub":"$AkpPub"}""")
    jwk match {
      case akp: AkpJwk =>
        assertEquals(akp.signatureAlgorithm, JwtAlgorithm.MLDSA44)
        assertEquals(akp.pub, AkpPub)
        assertEquals(akp.keyId, Some("k"))
        assertEquals(defaultJwt.parseJwk(akp.toJson), akp)
      case other => fail(s"Unexpected key: $other")
    }
    assertEquals(jwk.thumbprint.base64Url, AkpThumbprint)
  }

  /** An ML-DSA-44 pair of the JDK, with the `pub` and `priv` members of its AKP key. */
  private def akpPair(): (KeyPair, String, String) = {
    val pair = scala.util.Try(KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair()).toOption
    assume(pair.exists(_.getPrivate.getEncoded.length == 22 + 32), "ML-DSA seed keys unsupported")
    val keyPair = pair.get
    val pub = JwtBase64.encodeString(keyPair.getPublic.getEncoded.takeRight(1312))
    (keyPair, pub, JwtBase64.encodeString(keyPair.getPrivate.getEncoded.takeRight(32)))
  }

  test("should parseJwk an AKP key with its private member") {
    val (pair, pub, priv) = akpPair()
    val jwk =
      defaultJwt.parseJwk(s"""{"kty":"AKP","alg":"ML-DSA-44","pub":"$pub","priv":"$priv"}""")
    jwk match {
      case akp: AkpJwk =>
        assertEquals(akp.privateKey, Some(pair.getPrivate))
        assert(!akp.toJson.contains("priv"))
        assertEquals(
          defaultJwt.parseJwk(
            defaultJwt.formatJwk(akp, JwkFormatOptions.default.withIncludePrivate(true))
          ),
          akp
        )
        assert(
          defaultJwt
            .formatJwk(akp, JwkFormatOptions.default.withIncludePrivate(true))
            .contains(priv)
        )
        assert(!defaultJwt.formatJwk(akp).contains(priv))
      case other => fail(s"Unexpected key: $other")
    }
  }

  test("should not parseJwk an AKP private member that is not the one of the public key") {
    val (_, pub, _) = akpPair()
    val _ = invalidJwk(s"""{"kty":"AKP","alg":"ML-DSA-44","pub":"$pub","priv":"$AkpPriv"}""")
    val _ = invalidJwk(s"""{"kty":"AKP","alg":"ML-DSA-44","pub":"$pub","priv":"AAAA"}""")
  }

  test("should not parseJwk an AKP key that is not usable") {
    Seq(
      s"""{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}""",
      s"""{"kty":"AKP","alg":"ML-DSA-65","pub":"$AkpPub"}"""
    ).foreach(json => invalidJwk(json))
    val _ = unsupportedJwk(s"""{"kty":"AKP","alg":"RS256","pub":"$AkpPub"}""")
    assertEquals(badMember(s"""{"kty":"AKP","pub":"$AkpPub"}"""), "alg")
    assertEquals(badMember("""{"kty":"AKP","alg":"ML-DSA-44"}"""), "pub")
  }

  test("should parseJwk a key that was written by toJson") {
    val jwk = Jwk.fromPublicKey(
      JwtUtils.parsePublicKey(publicKeyRSA, JwtUtils.RSA),
      Some("rsa-1"),
      Some(JwkUse.Signature),
      Some("RS256"),
      Some(Set("verify"))
    )
    assertEquals(defaultJwt.parseJwk(jwk.toJson), jwk)
  }

  test("should not parseJwk a document that is not a JSON object") {
    Seq("[]", """[{"kty":"RSA"}]""").foreach { json =>
      intercept[JwtValidationException](defaultJwt.parseJwk(json))
    }
  }

  test("should throw for a missing or non string member, unless the options accept it") {
    def rsa(extra: String): String = s"""{"kty":"RSA","n":"$RsaModulus","e":"AQAB"$extra}"""

    assertEquals(badMember("{}"), "kty")
    assertEquals(badMember("""{"kty":1}"""), "kty")
    assertEquals(badMember("""{"kty":"RSA","e":"AQAB"}"""), "n")
    assertEquals(badMember(rsa(""","kid":7""")), "kid")
    assertEquals(badMember(rsa(""","kid":null""")), "kid")
    assertEquals(badMember(rsa(""","kid":["a"]""")), "kid")
    Seq("\"verify\"", "{}", "null", "1", "[1]", "[\"verify\",2]", "[null]", "[[\"verify\"]]")
      .foreach { value => assertEquals(badMember(rsa(s""","key_ops":$value""")), "key_ops", value) }
    // When the options accept it, the key is an InvalidJwk that keeps the members that are valid
    val jwk = invalidJwk(rsa(""","kid":"a","key_ops":1"""))
    assertEquals(jwk.keyId, Some("a"))
    assertEquals(jwk.keyOperations, None)
    assertEquals(jwk.kty, Some("RSA"))
    assert(jwk.errorMessage.contains("[key_ops]"), jwk.errorMessage)
    assertEquals(invalidJwk("{}").kty, None)
    assertEquals(invalidJwk("""{"kid":"b"}""").toJson, """{"kid":"b"}""")
    assertEquals(invalidJwk("""{"kty":"RSA","kid":7}""").keyId, None)
  }

  test("should parseJwkSet and ignore the keys that are missing a member, as RFC 7517 says to") {
    val json = s"""{"keys":[
      {"kid":"no-kty"},
      {"kty":"RSA","kid":"no-n","e":"AQAB"},
      {"kty":"RSA","kid":7,"n":"$RsaModulus","e":"AQAB"},
      {"kty":"OKP","crv":"Ed25519","kid":"ok","x":"$Ed25519X"}
    ]}"""
    // By default, and when lenient, the keys are kept as invalid, with the reason
    Seq(defaultJwt.parseJwkSet(json), defaultJwt.parseJwkSet(json, lenient)).foreach { set =>
      assertEquals(
        set.keys.map(_.getClass.getSimpleName),
        Seq("InvalidJwk", "InvalidJwk", "InvalidJwk", "OkpJwk")
      )
      assertEquals(set.keys.map(_.keyId), Seq(Some("no-kty"), Some("no-n"), None, Some("ok")))
      assert(set.find("no-n").exists(_.asInstanceOf[InvalidJwk].errorMessage.contains("[n]")))
    }
    // When strict, the first throws
    assertEquals(
      intercept[JwtNonStringException](defaultJwt.parseJwkSet(json, JwkParseOptions.strict)).key,
      "kty"
    )
  }

  test("should parseJwkSet and read what is not an object as an invalid key") {
    val json = s"""{"keys":["a string",42,null,[],{"kty":"OKP","crv":"Ed25519","x":"$Ed25519X"}]}"""
    val set = defaultJwt.parseJwkSet(json)
    assertEquals(
      set.keys.map(_.getClass.getSimpleName),
      Seq("InvalidJwk", "InvalidJwk", "InvalidJwk", "InvalidJwk", "OkpJwk")
    )
    set.keys.take(4).foreach { jwk =>
      assertEquals(jwk.keyId, None)
      assertEquals(jwk.asInstanceOf[InvalidJwk].errorMessage, "A JWK must be a JSON object.")
    }
    val _ = intercept[JwtValidationException](defaultJwt.parseJwkSet(json, JwkParseOptions.strict))
  }

  test("should parseJwk the last of the duplicate members of a JWK, or reject them") {
    // RFC 7517 section 4 has a parser reject duplicate member names, or keep the lexically last
    def kid(json: String): Option[String] =
      try defaultJwt.parseJwk(json).keyId
      catch { case _: JwtException => Some("rejected") }
    val last = kid(
      s"""{"kty":"OKP","crv":"Ed25519","kid":"first","kid":"last","x":"$Ed25519X"}"""
    )
    assert(last == Some("last") || last == Some("rejected"), last)
    // The same for the keys member of a set
    val set = defaultJwt.parseJwkSet(
      s"""{"keys":[],"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k","x":"$Ed25519X"}]}"""
    )
    assertEquals(set.keys.map(_.keyId), Seq(Some("k")))
  }

  test("should keep the metadata that can be read of a key that is invalid") {
    val jwk = invalidJwk(
      s"""{"kty":"RSA","kid":"a","use":"sig","alg":"RS256","key_ops":["verify"],"n":"","e":"AQAB"}"""
    )
    assertEquals(jwk.keyId, Some("a"))
    assertEquals(jwk.use, Some(JwkUse.Signature))
    assertEquals(jwk.algorithm, Some("RS256"))
    assertEquals(jwk.keyOperations, Some(Set("verify")))
    assertEquals(jwk.kty, Some("RSA"))
    // Only the metadata is written, nothing else of the document
    assertEquals(
      defaultJwt.formatJwk(jwk, compact.withIncludePrivate(true)),
      """{"kty":"RSA","kid":"a","use":"sig","alg":"RS256","key_ops":["verify"]}"""
    )
    assertEquals(
      jwk.toJson,
      """{"kty":"RSA","kid":"a","use":"sig","alg":"RS256","key_ops":["verify"]}"""
    )
  }

  test("should parseJwk a key type that is not supported as an UnsupportedJwk") {
    val jwk = unsupportedJwk(
      """{"kty":"not-a-key-type","kid":"x","alg":"A","pub":"AAAA","k":"c2VjcmV0"}"""
    )
    assertEquals(jwk.keyId, Some("x"))
    assertEquals(jwk.kty, Some("not-a-key-type"))
    assert(jwk.errorMessage.contains("not-a-key-type"), jwk.errorMessage)
    assertEquals(jwk.toJson, """{"kty":"not-a-key-type","kid":"x","alg":"A"}""")
    assertEquals(
      defaultJwt.formatJwk(jwk, compact.withIncludePrivate(true)),
      """{"kty":"not-a-key-type","kid":"x","alg":"A"}"""
    )
    intercept[UnsupportedOperationException](jwk.thumbprint)
  }

  test("should throw from parseJwk and parseJwkSet for the keys that the options reject") {
    val invalid = """{"kty":"RSA","kid":"a","n":"","e":"AQAB"}"""
    val unsupported = """{"kty":"foo","kid":"b"}"""
    val curve = s"""{"kty":"OKP","crv":"X25519","kid":"c","x":"$Ed25519X"}"""
    val valid = s"""{"kty":"OKP","crv":"Ed25519","kid":"d","x":"$Ed25519X"}"""
    def set(keys: String*): String = keys.mkString("""{"keys":[""", ",", "]}")
    val none = lenient
    val rejectInvalid = none.withRejectInvalid(true)
    val rejectUnsupported = none.withRejectUnsupported(true)
    val rejectAll = rejectInvalid.withRejectUnsupported(true)
    assertEquals((none.rejectInvalid, none.rejectUnsupported), (false, false))
    assertEquals((rejectAll.rejectInvalid, rejectAll.rejectUnsupported), (true, true))
    assertEquals(JwkParseOptions.strict, rejectAll)
    assertEquals(JwkParseOptions.lenient, none)

    // Without options, a key is parsed strictly and a set leniently
    val _ = intercept[JwtValidationException](defaultJwt.parseJwk(invalid))
    val _ = intercept[JwtNonSupportedAlgorithm](defaultJwt.parseJwk(unsupported))
    assertEquals(
      defaultJwt.parseJwkSet(set(valid, unsupported, invalid)).keys.map(_.getClass.getSimpleName),
      Seq("OkpJwk", "UnsupportedJwk", "InvalidJwk")
    )
    assertEquals(defaultJwt.parseJwk(valid, rejectAll), defaultJwt.parseJwk(valid))

    val _ = intercept[JwtValidationException](defaultJwt.parseJwk(invalid, rejectInvalid))
    val _ = intercept[JwtNonSupportedAlgorithm](defaultJwt.parseJwk(unsupported, rejectUnsupported))
    val _ = intercept[JwtNonSupportedCurve](defaultJwt.parseJwk(curve, rejectUnsupported))
    // Each flag only rejects its own kind
    assert(defaultJwt.parseJwk(invalid, rejectUnsupported).isInstanceOf[InvalidJwk])
    assert(defaultJwt.parseJwk(unsupported, rejectInvalid).isInstanceOf[UnsupportedJwk])

    val mixed = set(valid, unsupported, invalid)
    assertEquals(defaultJwt.parseJwkSet(mixed, none).keys.size, 3)
    assertEquals(defaultJwt.parseJwkSet(set(valid), rejectAll).keys.size, 1)
    val _ = intercept[JwtValidationException](defaultJwt.parseJwkSet(mixed, rejectInvalid))
    val _ = intercept[JwtNonSupportedAlgorithm](defaultJwt.parseJwkSet(mixed, rejectUnsupported))
    // The first rejected key is the one that is thrown
    val _ = intercept[JwtNonSupportedAlgorithm](defaultJwt.parseJwkSet(mixed, rejectAll))
    assertEquals(defaultJwt.parseJwkSet(set(valid, invalid), rejectUnsupported).keys.size, 2)
  }

  test("should parseJwk a curve that is not supported as an UnsupportedJwk") {
    val jwk = unsupportedJwk(s"""{"kty":"OKP","crv":"X25519","x":"$Ed25519X"}""")
    assert(jwk.errorMessage.contains("X25519"), jwk.errorMessage)
    assertEquals(jwk.toJson, """{"kty":"OKP"}""")
  }

  test("should let the parse error of the JSON library through when parsing a JWK") {
    intercept[Exception](defaultJwt.parseJwk("not json"))
  }

  test("should let the parse error of the JSON library through when parsing a JWK Set") {
    intercept[Exception](defaultJwt.parseJwkSet("not json"))
  }

  test("should parseJwkSet and keep the keys that are not usable as such") {
    val set = defaultJwt.parseJwkSet(
      s"""{"keys":[
      {"kty":"RSA","kid":"rsa-1","n":"$RsaModulus","e":"AQAB"},
      {"kty":"not-a-key-type","kid":"hmac","pub":"c2VjcmV0"},
      "a string",
      42,
      null,
      [],
      {"kty":"RSA","kid":"bad-n","n":"!!!","e":"AQAB"},
      {"kty":"RSA","kid":"empty-n","n":"","e":"AQAB"},
      {"kty":"EC","crv":"P-256","kid":"ec-1","x":"$EcX","y":"$EcY"},
      {"kty":"OKP","crv":"Ed25519","kid":"okp-1","x":"$Ed25519X"}
    ]}""",
      lenient
    )
    // Entries that are not JSON objects are invalid keys, without any member
    assertEquals(
      set.keys.map(_.keyId),
      Seq(
        Some("rsa-1"),
        Some("hmac"),
        None,
        None,
        None,
        None,
        Some("bad-n"),
        Some("empty-n"),
        Some("ec-1"),
        Some("okp-1")
      )
    )
    assertEquals(
      set.keys.map(_.getClass.getSimpleName),
      Seq(
        "RsaJwk",
        "UnsupportedJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "InvalidJwk",
        "EcJwk",
        "OkpJwk"
      )
    )
    assertEquals(set.find("rsa-1").map(_.thumbprint.base64Url), Some(RsaThumbprint))
    assertEquals(set.find("okp-1").map(_.thumbprint.base64Url), Some(Ed25519Thumbprint))
    assert(set.find("hmac").exists(_.isInstanceOf[UnsupportedJwk]))
  }

  test("should parseJwkSet with no usable keys") {
    assertEquals(defaultJwt.parseJwkSet("""{"keys":[]}"""), JwkSet(Seq.empty))
    assertEquals(
      defaultJwt
        .parseJwkSet("""{"keys":[{"kty":"not-a-key-type","pub":"c2VjcmV0"}]}""", lenient)
        .keys
        .map(_.getClass.getSimpleName),
      Seq("UnsupportedJwk")
    )
  }

  test("should read JWK set candidates once and preserve their order") {
    var attempted = Vector.empty[Int]
    val set = JwtJsonCommon.readJwkSetKeys(Iterator(0, 1, 2)) { index =>
      attempted :+= index
      defaultJwt.parseJwk(s"""{"kty":"RSA","kid":"$index","n":"$RsaModulus","e":"AQAB"}""")
    }
    assertEquals(attempted, Vector(0, 1, 2))
    assertEquals(set.keys.map(_.keyId), List(Some("0"), Some("1"), Some("2")))
  }

  test("should parseJwkSet that round trips through toJson") {
    val set = defaultJwt.parseJwkSet(
      s"""{"keys":[{"kty":"RSA","kid":"rsa-1","use":"sig","n":"$RsaModulus","e":"AQAB"},{"kty":"OKP","crv":"Ed25519","kid":"okp-1","x":"$Ed25519X"}]}"""
    )
    assertEquals(set.keys.size, 2)
    assertEquals(defaultJwt.parseJwkSet(set.toJson), set)
  }

  private val compact = JwkFormatOptions.default.withPrettyPrint(false)

  private def privateJwks(): Seq[Jwk] = {
    val rsa = rsaPair()
    val ec = ecPair()
    Seq(
      Jwk
        .fromPublicKey(
          rsa.getPublic,
          Some("rsa-1"),
          Some(JwkUse.Signature),
          Some("RS256"),
          Some(Set("sign", "verify"))
        )
        .asInstanceOf[RsaJwk]
        .withPrivateKey(Some(rsa.getPrivate.asInstanceOf[RSAPrivateKey])),
      Jwk
        .fromPublicKey(ec.getPublic, Some("ec-1"))
        .asInstanceOf[EcJwk]
        .withPrivateKey(Some(ec.getPrivate.asInstanceOf[ECPrivateKey])),
      defaultJwt.parseJwk(
        s"""{"kty":"OKP","crv":"Ed25519","kid":"okp-1","x":"$Ed25519X","d":"$Ed25519D"}"""
      )
    )
  }

  test("should formatJwk with the public parameters only by default") {
    privateJwks().foreach { jwk =>
      val json = defaultJwt.formatJwk(jwk)
      assert(json.contains("\n"), json)
      assert(!json.contains("\"d\""), json)
      assert(!json.contains("\"p\""), json)
      assertEquals(defaultJwt.parseJwk(json), defaultJwt.parseJwk(jwk.toJson))
      assertEquals(asymmetric(defaultJwt.parseJwk(json)).privateKey, None)
    }
  }

  test("should formatJwk without whitespace when not pretty printing") {
    privateJwks().foreach { jwk =>
      val json = defaultJwt.formatJwk(jwk, compact)
      assert(!json.exists(_.isWhitespace), json)
      assertEquals(json, jwk.toJson)
    }
  }

  test("should formatJwk with the private key when asked to") {
    privateJwks().foreach { jwk =>
      Seq(compact, JwkFormatOptions.default).foreach { base =>
        val json = defaultJwt.formatJwk(jwk, base.withIncludePrivate(true))
        assert(json.contains("\"d\""), json)
        assertEquals(defaultJwt.parseJwk(json), jwk)
        assertEquals(defaultJwt.parseJwk(json).thumbprint, jwk.thumbprint)
      }
    }
  }

  test("should formatJwk the members of a key in order, with key_ops as an array") {
    val rsa = privateJwks().head
    val json = defaultJwt.formatJwk(rsa, compact.withIncludePrivate(true))
    assert(
      json.startsWith(
        "{\"kty\":\"RSA\",\"kid\":\"rsa-1\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"sign\",\"verify\"],\"n\":"
      ),
      json
    )
    assert(json.endsWith("\"}") && json.contains(",\"d\":"), json)
    assert(
      json.indexOf("\"d\":") < json.indexOf("\"p\":") &&
        json.indexOf("\"p\":") < json.indexOf("\"q\":") &&
        json.indexOf("\"q\":") < json.indexOf("\"dp\":") &&
        json.indexOf("\"dp\":") < json.indexOf("\"dq\":") &&
        json.indexOf("\"dq\":") < json.indexOf("\"qi\":"),
      json
    )
  }

  test("should formatJwkSet with the public parameters only by default") {
    val set = JwkSet(privateJwks())
    val json = defaultJwt.formatJwkSet(set)
    assert(json.contains("\n"), json)
    assert(!json.contains("\"d\""), json)
    assertEquals(defaultJwt.parseJwkSet(json), defaultJwt.parseJwkSet(set.toJson))
  }

  test("should formatJwkSet with the private keys when asked to") {
    val set = JwkSet(privateJwks())
    Seq(compact, JwkFormatOptions.default).foreach { base =>
      val json = defaultJwt.formatJwkSet(set, base.withIncludePrivate(true))
      assertEquals(defaultJwt.parseJwkSet(json), set)
      assertEquals(json.contains("\n"), base.prettyPrint)
    }
    assertEquals(defaultJwt.formatJwkSet(set, compact), set.toJson)
  }

  test("should formatJwkSet an empty set") {
    assertEquals(defaultJwt.parseJwkSet(defaultJwt.formatJwkSet(JwkSet(Nil))), JwkSet(Nil))
    assertEquals(defaultJwt.formatJwkSet(JwkSet(Nil), compact), """{"keys":[]}""")
  }

  private val OctSecret = "an-hmac-secret-0123456789"
  private val OctK = JwtBase64.encodeString(OctSecret.getBytes("UTF-8"))

  private def octetJwk(json: String): OctetJwk = defaultJwt.parseJwk(json).asInstanceOf[OctetJwk]

  test("should parseJwk an oct key, whose secret key algorithm is the one of its alg") {
    def keyAlgorithm(extra: String): String =
      octetJwk(s"""{"kty":"oct","k":"$OctK"$extra}""").key.getAlgorithm
    assertEquals(keyAlgorithm(""), "RAW")
    assertEquals(keyAlgorithm(",\"alg\":\"\""), "RAW")
    assertEquals(keyAlgorithm(""","alg":"HS256""""), "HmacSHA256")
    assertEquals(keyAlgorithm(""","alg":"HS384""""), "HmacSHA384")
    assertEquals(keyAlgorithm(""","alg":"HS512""""), "HmacSHA512")
    assertEquals(keyAlgorithm(""","alg":"A128KW""""), "A128KW")
    assertEquals(keyAlgorithm(""","alg":"RS256""""), "RS256")
    val jwk = octetJwk(s"""{"kty":"oct","kid":"hmac-1","use":"sig","alg":"HS256","k":"$OctK"}""")
    assertEquals(jwk.key.getEncoded.toSeq, OctSecret.getBytes("UTF-8").toSeq)
    assertEquals(jwk.keyId, Some("hmac-1"))
    assertEquals(jwk.use, Some(JwkUse.Signature))
  }

  test("should not parseJwk an oct key without a usable k") {
    assertEquals(badMember("""{"kty":"oct"}"""), "k")
    assertEquals(badMember("""{"kty":"oct","k":1}"""), "k")
    val _ = invalidJwk("""{"kty":"oct","k":""}""")
  }

  test("should formatJwk an oct key without its secret unless asked to") {
    val jwk = octetJwk(s"""{"kty":"oct","kid":"hmac-1","alg":"HS256","k":"$OctK"}""")
    assertEquals(
      defaultJwt.formatJwk(jwk, compact),
      """{"kty":"oct","kid":"hmac-1","alg":"HS256"}"""
    )
    assert(!defaultJwt.formatJwk(jwk).contains(OctK))
    assertEquals(
      defaultJwt.formatJwk(jwk, compact.withIncludePrivate(true)),
      s"""{"kty":"oct","kid":"hmac-1","alg":"HS256","k":"$OctK"}"""
    )
    val pretty = defaultJwt.formatJwk(jwk, JwkFormatOptions.default.withIncludePrivate(true))
    assert(pretty.contains("\n") && pretty.contains(OctK), pretty)
    assertEquals(defaultJwt.parseJwk(pretty), jwk)
    assertEquals(jwk.toJson, """{"kty":"oct","kid":"hmac-1","alg":"HS256"}""")
  }

  test("should formatJwkSet oct keys along with the other keys") {
    val set = JwkSet(
      privateJwks() :+ octetJwk(s"""{"kty":"oct","kid":"hmac-1","alg":"HS256","k":"$OctK"}""")
    )
    val withPrivate = defaultJwt.formatJwkSet(set, compact.withIncludePrivate(true))
    assertEquals(defaultJwt.parseJwkSet(withPrivate), set)
    val publicOnly = defaultJwt.formatJwkSet(set)
    assert(!publicOnly.contains(OctK), publicOnly)
    // Without its secret, an oct key cannot be read back, as it has no k, so it is an invalid key
    val readBack = defaultJwt.parseJwkSet(publicOnly).keys
    assertEquals(readBack.size, 4)
    assert(readBack.last.isInstanceOf[InvalidJwk])
    assertEquals(readBack.last.keyId, Some("hmac-1"))
    val _ =
      intercept[JwtNonStringException](defaultJwt.parseJwkSet(publicOnly, JwkParseOptions.strict))
  }

  test("should not parseJwkSet a document that has no keys array") {
    Seq("{}", """{"keys":{}}""", """{"keys":"x"}""", """{"keys":null}""", "[]")
      .foreach { json => intercept[JwtValidationException](defaultJwt.parseJwkSet(json)) }
  }
}

object JwtJsonCommonSpec {
  type JwtJsonUnderTest[J] = JwtJsonCommon[J, JwtHeader, JwtClaim]

  val RsaModulus =
    "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPeb" +
      "WKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgn" +
      "Yb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44" +
      "-csFCur-kEgU8awapJzKnqDKgw"
  val RsaThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

  val EcX = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"
  val EcY = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"

  // A placeholder key of the right size (1312 bytes) and a seed (32 bytes): only parsing is tested.
  val AkpPub = "A" * 1750
  val AkpPriv = "A" * 43
  val AkpThumbprint = "2CJAHa1baogysYbpTDvpCwkYgjufJNrkcgQy0gi_2fU"

  private def rsaPair(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair()
  }

  private def ecPair(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(new ECGenParameterSpec(EcCurve.P256.jdkName))
    generator.generateKeyPair()
  }

  val Ed25519D = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
  val Ed25519X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
  val Ed25519Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
}
