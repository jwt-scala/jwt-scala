package pdi.jwt

import java.security.spec.X509EncodedKeySpec
import java.security.{InvalidKeyException, KeyFactory, KeyPair, KeyPairGenerator, Signature}
import java.util.Base64
import scala.util.Try

import pdi.jwt.algorithms.JwtMLDSAAlgorithm

/** Tests for the ML-DSA algorithms of RFC 9964. ML-DSA is only provided by JDK 24 and later (and
  * some backports), so every test that needs the JCA implementation is skipped when the running JDK
  * lacks it.
  */
class JwtMlDsaSpec extends munit.FunSuite {

  private val signatureSizes: Map[JwtAlgorithm, Int] = Map(
    JwtAlgorithm.MLDSA44 -> 2420,
    JwtAlgorithm.MLDSA65 -> 3309,
    JwtAlgorithm.MLDSA87 -> 4627
  )

  private def supported(algorithm: JwtMLDSAAlgorithm): Boolean =
    Try(Signature.getInstance(algorithm.fullName)).isSuccess &&
      Try(KeyPairGenerator.getInstance(algorithm.fullName)).isSuccess

  private def assumeSupported(algorithm: JwtMLDSAAlgorithm): Unit =
    assume(supported(algorithm), s"${algorithm.name} is not supported by this JDK")

  private def generate(algorithm: JwtMLDSAAlgorithm): KeyPair =
    KeyPairGenerator.getInstance(algorithm.fullName).generateKeyPair()

  private def pem(label: String, der: Array[Byte]): String =
    s"-----BEGIN $label-----\n${Base64.getMimeEncoder(64, "\n".getBytes).encodeToString(der)}\n-----END $label-----\n"

  test("the algorithms are named as registered by RFC 9964") {
    assertEquals(
      JwtAlgorithm.allMLDSA().map(_.name).toSet,
      Set("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
    )
    JwtAlgorithm.allMLDSA().foreach { algo =>
      assertEquals(JwtAlgorithm.fromString(algo.name), algo)
      assertEquals(JwtAlgorithm.optionFromString(algo.name), Some(algo))
    }
  }

  test("the ML-DSA algorithms are asymmetric algorithms") {
    JwtAlgorithm.allMLDSA().foreach(algo => assert(JwtAlgorithm.allAsymmetric().contains(algo)))
  }

  JwtAlgorithm.allMLDSA().foreach { algo =>
    test(s"${algo.name} should sign and verify with the JCA keys") {
      assumeSupported(algo)
      val keys = generate(algo)
      val data = JwtUtils.bytify("some data")
      val signature = JwtUtils.sign(data, keys.getPrivate, algo)
      assertEquals(signature.length, signatureSizes(algo))
      assert(JwtUtils.verify(data, signature, keys.getPublic, algo))
      assert(!JwtUtils.verify(JwtUtils.bytify("other data"), signature, keys.getPublic, algo))
      val tampered = signature.clone()
      tampered(0) = (tampered(0) ^ 1).toByte
      assert(!JwtUtils.verify(data, tampered, keys.getPublic, algo))
    }

    test(s"${algo.name} should sign and verify with PEM keys") {
      assumeSupported(algo)
      val keys = generate(algo)
      val privatePem = pem("PRIVATE KEY", keys.getPrivate.getEncoded)
      val publicPem = pem("PUBLIC KEY", keys.getPublic.getEncoded)
      val signature = JwtUtils.sign("some data", privatePem, algo)
      assert(JwtUtils.verify(JwtUtils.bytify("some data"), signature, publicPem, algo))
    }

    test(s"${algo.name} should encode and decode a token") {
      assumeSupported(algo)
      val keys = generate(algo)
      val claim = JwtClaim(subject = Some("alice"))
      val privatePem = pem("PRIVATE KEY", keys.getPrivate.getEncoded)
      val publicPem = pem("PUBLIC KEY", keys.getPublic.getEncoded)

      val token = Jwt.encode(claim, keys.getPrivate, algo)
      assertEquals(Jwt.encode(claim, privatePem, algo).split('.').length, 3)

      val header = JwtBase64.decodeString(token.split('.')(0))
      assert(header.contains(s""""alg":"${algo.name}""""), header)

      assertEquals(Jwt.decode(token, publicPem, Seq(algo)).get.subject, Some("alice"))
      // The default asymmetric algorithms accept ML-DSA tokens too.
      assertEquals(Jwt.decode(token, keys.getPublic).get.subject, Some("alice"))
      assert(Jwt.isValid(token, publicPem, Seq(algo)))
    }

    test(s"${algo.name} should reject a token with a tampered payload or another key") {
      assumeSupported(algo)
      val keys = generate(algo)
      val other = generate(algo)
      val publicPem = pem("PUBLIC KEY", keys.getPublic.getEncoded)
      val token = Jwt.encode(JwtClaim(subject = Some("alice")), keys.getPrivate, algo)

      val Array(h, _, s) = token.split('.')
      val forgedPayload = JwtBase64.encodeString("""{"sub":"mallory"}""")
      assert(!Jwt.isValid(s"$h.$forgedPayload.$s", publicPem, Seq(algo)))
      assert(
        !Jwt.isValid(token, pem("PUBLIC KEY", other.getPublic.getEncoded), Seq(algo))
      )
    }
  }

  JwtAlgorithm.allMLDSA().foreach { algo =>
    test(s"${algo.name} should not verify a signature of the wrong length") {
      assumeSupported(algo)
      val keys = generate(algo)
      val data = JwtUtils.bytify("some data")
      val signature = JwtUtils.sign(data, keys.getPrivate, algo)
      Seq(Array.emptyByteArray, signature.take(1), signature.dropRight(1), signature :+ 0.toByte)
        .foreach(wrong => assert(!JwtUtils.verify(data, wrong, keys.getPublic, algo)))

      val Array(header, payload, _) =
        Jwt.encode(JwtClaim(), keys.getPrivate, algo).split('.')
      val shortSignature = JwtBase64.encodeString(signature.take(1))
      assert(!Jwt.isValid(s"$header.$payload.$shortSignature", keys.getPublic, Seq(algo)))
    }
  }

  test("a key of one parameter set cannot be used with another ML-DSA algorithm") {
    assumeSupported(JwtAlgorithm.MLDSA44)
    assumeSupported(JwtAlgorithm.MLDSA65)
    val keys = generate(JwtAlgorithm.MLDSA65)
    intercept[InvalidKeyException] {
      JwtUtils.sign(JwtUtils.bytify("data"), keys.getPrivate, JwtAlgorithm.MLDSA44)
    }
  }

  test("an ML-DSA token is not valid for an algorithm that is not allowed") {
    assumeSupported(JwtAlgorithm.MLDSA44)
    val keys = generate(JwtAlgorithm.MLDSA44)
    val publicPem = pem("PUBLIC KEY", keys.getPublic.getEncoded)
    val token = Jwt.encode(JwtClaim(), keys.getPrivate, JwtAlgorithm.MLDSA44)
    assert(!Jwt.isValid(token, publicPem, Seq(JwtAlgorithm.MLDSA65, JwtAlgorithm.MLDSA87)))
  }

  // OIDs from https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
  private val oidLastByte = Map("ML-DSA-44" -> 0x11, "ML-DSA-65" -> 0x12, "ML-DSA-87" -> 0x13)

  /** Wraps a raw ML-DSA public key (as in an AKP JWK `pub`) in an X.509 SubjectPublicKeyInfo. */
  private def spki(algorithm: String, raw: Array[Byte]): Array[Byte] = {
    def len(n: Int): Array[Byte] =
      Array(0x82.toByte, (n >> 8).toByte, n.toByte)
    val algId = Array[Byte](
      0x30,
      0x0b,
      0x06,
      0x09,
      0x60,
      0x86.toByte,
      0x48,
      0x01,
      0x65,
      0x03,
      0x04,
      0x03,
      oidLastByte(algorithm).toByte
    )
    val bitString = Array[Byte](0x03) ++ len(raw.length + 1) ++ Array[Byte](0) ++ raw
    Array[Byte](0x30) ++ len(algId.length + bitString.length) ++ algId ++ bitString
  }

  MlDsaRfcVectors.vectors.foreach { vector =>
    test(s"${vector.algorithm} should verify the RFC 9964 appendix A example") {
      val algo = JwtAlgorithm.fromString(vector.algorithm).asInstanceOf[JwtMLDSAAlgorithm]
      assumeSupported(algo)
      val publicKey = KeyFactory
        .getInstance(algo.fullName)
        .generatePublic(
          new X509EncodedKeySpec(spki(vector.algorithm, JwtBase64.decode(vector.pub)))
        )

      val Array(header, payload, signature) = vector.jws.split('.')
      assert(JwtBase64.decodeString(header).contains(vector.algorithm))
      assert(
        JwtUtils.verify(
          JwtUtils.bytify(s"$header.$payload"),
          JwtBase64.decode(signature),
          publicKey,
          algo
        )
      )
      // The payload of the RFC example is not a JSON claim, so only the signature is checked.
      assertEquals(
        Jwt.decodeRaw(vector.jws, pem("PUBLIC KEY", publicKey.getEncoded), Seq(algo)).get,
        JwtBase64.decodeString(payload)
      )
    }
  }
}
