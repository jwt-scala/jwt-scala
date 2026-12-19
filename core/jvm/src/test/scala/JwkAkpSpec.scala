package pdi.jwt

import java.security.spec.PKCS8EncodedKeySpec
import java.security.{KeyFactory, KeyPair, KeyPairGenerator, PrivateKey, Signature}
import scala.util.Try

import pdi.jwt.algorithms.JwtMLDSAAlgorithm
import pdi.jwt.exceptions.JwtValidationException

/** Tests for the AKP keys and thumbprints of RFC 9964. Tests that need the JDK to provide ML-DSA
  * are skipped when it does not.
  */
class JwkAkpSpec extends munit.FunSuite {

  private def assumeSupported(algorithm: JwtMLDSAAlgorithm): Unit =
    assume(
      Try(Signature.getInstance(algorithm.fullName)).isSuccess &&
        Try(KeyPairGenerator.getInstance(algorithm.fullName)).isSuccess,
      s"${algorithm.name} is not supported by this JDK"
    )

  /** Skips the test unless the JDK writes ML-DSA private keys as their seed, and reads them so. */
  private def assumeSeedKeys(algorithm: JwtMLDSAAlgorithm): Unit = {
    assumeSupported(algorithm)
    val pair = KeyPairGenerator.getInstance(algorithm.fullName).generateKeyPair()
    assume(
      pair.getPrivate.getEncoded.length == 22 + 32 &&
        Try(privateKey(algorithm, priv(pair))).toOption.contains(pair.getPrivate),
      s"${algorithm.name} private keys do not use the seed encoding in this JDK"
    )
  }

  private def rejects(body: => Any): Unit = {
    val _ = intercept[JwtValidationException](body)
  }

  /** PKCS#8 PrivateKeyInfo, seed form (RFC 9881), of the `priv` seed of an AKP key. */
  private def privateKey(algorithm: JwtMLDSAAlgorithm, priv: String): PrivateKey = {
    val seed = JwtBase64.decode(priv)
    assertEquals(seed.length, 32, "priv must be a 32 bytes seed")
    // the AlgorithmIdentifier is the one of the SubjectPublicKeyInfo, after its 4 bytes header
    val algorithmIdentifier =
      MlDsaKeyEncoding.spki(algorithm, new Array[Byte](algorithm.publicKeyLength)).slice(4, 17)
    val body = Array[Byte](0x02, 0x01, 0x00) ++ algorithmIdentifier ++
      Array[Byte](0x04, 0x22, 0x80.toByte, 0x20) ++ seed
    val encoded = Array[Byte](0x30, body.length.toByte) ++ body
    KeyFactory.getInstance(algorithm.fullName).generatePrivate(new PKCS8EncodedKeySpec(encoded))
  }

  /** The `priv` member of a key pair made by the JDK, which encodes private keys as their seed. */
  private def priv(pair: KeyPair): String =
    JwtBase64.encodeString(pair.getPrivate.getEncoded.takeRight(32))

  private def algorithmOf(vector: MlDsaRfcVectors.Vector): JwtMLDSAAlgorithm =
    JwtAlgorithm.fromString(vector.algorithm).asInstanceOf[JwtMLDSAAlgorithm]

  MlDsaRfcVectors.vectors.foreach { vector =>
    test(s"${vector.algorithm} thumbprint should be the kid of the RFC 9964 example") {
      val jwk = AkpJwk(Some(vector.kid), None, algorithmOf(vector), vector.pub)
      assertEquals(jwk.thumbprint.base64Url, vector.kid)
    }

    test(s"${vector.algorithm} thumbprint should not depend on the other members") {
      val plain = AkpJwk(None, None, algorithmOf(vector), vector.pub)
      val decorated = AkpJwk(
        Some("other"),
        Some(JwkUse.Signature),
        algorithmOf(vector),
        vector.pub,
        Some(Set("verify"))
      )
      assertEquals(decorated.thumbprint, plain.thumbprint)
    }

    test(s"${vector.algorithm} should validate the RFC 9964 example key pair") {
      val algo = algorithmOf(vector)
      assumeSeedKeys(algo)
      val jwk = AkpJwk(Some(vector.kid), None, algo, vector.pub)

      // The example signature verifies with the public key of the JWK
      val Array(header, payload, signature) = vector.jws.split('.')
      assert(
        JwtUtils.verify(
          JwtUtils.bytify(s"$header.$payload"),
          JwtBase64.decode(signature),
          jwk.publicKey,
          algo
        )
      )
      // and the private key made from the `priv` seed is the pair of that public key
      val data = JwtUtils.bytify("some data")
      val signed = JwtUtils.sign(data, privateKey(algo, vector.priv), algo)
      assert(JwtUtils.verify(data, signed, jwk.publicKey, algo))
    }
  }

  JwtAlgorithm.allMLDSA().foreach { algo =>
    test(s"${algo.name} should make an AKP JWK of a JDK public key") {
      assumeSeedKeys(algo)
      val pair = KeyPairGenerator.getInstance(algo.fullName).generateKeyPair()
      Jwk.fromPublicKey(pair.getPublic, Some("kid")) match {
        case akp: AkpJwk =>
          assertEquals(akp.signatureAlgorithm, algo)
          assertEquals(akp.algorithm, Some(algo.name))
          assertEquals(akp.keyId, Some("kid"))
          assertEquals(akp.keyBytes.length, algo.publicKeyLength)
          assertEquals(akp.publicKey, pair.getPublic)
          // the encoding of the library is the one of the JDK
          assertEquals(
            MlDsaKeyEncoding.spki(algo, akp.keyBytes).toSeq,
            pair.getPublic.getEncoded.toSeq
          )
          assert(akp.isCompatibleWith(algo))
          JwtAlgorithm.allMLDSA().filterNot(_ == algo).foreach { other =>
            assert(!akp.isCompatibleWith(other))
          }
          assert(!akp.isCompatibleWith(JwtAlgorithm.EdDSA))

          // the seed of the JDK private key makes the same private key
          assertEquals(privateKey(algo, priv(pair)), pair.getPrivate)
          val token =
            Jwt.encode(JwtClaim(subject = Some("alice")), privateKey(algo, priv(pair)), algo)
          assertEquals(Jwt.decode(token, akp.publicKey, Seq(algo)).get.subject, Some("alice"))
        case other => fail(s"Unexpected key: $other")
      }
    }
  }

  test("an AKP JWK should have the exact key length") {
    val vector = MlDsaRfcVectors.vectors.head
    rejects(AkpJwk(None, None, algorithmOf(vector), "AAAA"))
    rejects(AkpJwk(None, None, JwtAlgorithm.MLDSA65, vector.pub))
  }

  test("an AKP JWK should never write a private member") {
    val vector = MlDsaRfcVectors.vectors.head
    val json = AkpJwk(Some(vector.kid), None, algorithmOf(vector), vector.pub).toJson
    assert(json.startsWith("""{"kty":"AKP","kid":""""))
    assert(!json.contains("priv"))
  }

  test("an AKP JWK should hold the private key of its pair, and reject another one") {
    val algo = JwtAlgorithm.MLDSA44
    assumeSeedKeys(algo)
    val pair = KeyPairGenerator.getInstance(algo.fullName).generateKeyPair()
    val other = KeyPairGenerator.getInstance(algo.fullName).generateKeyPair()
    val jwk = Jwk.fromPublicKey(pair.getPublic) match {
      case akp: AkpJwk => akp
      case unexpected  => fail(s"Unexpected key: $unexpected")
    }
    assertEquals(jwk.privateKey, None)
    val full = jwk.withPrivateKey(Some(pair.getPrivate))
    assertEquals(full.privateKey, Some(pair.getPrivate))
    assertNotEquals(full, jwk)
    assert(full.toString.endsWith(",<private>)"))
    assert(!full.toString.contains(priv(pair)))
    assertEquals(full.withPrivateKey(None), jwk)
    rejects(jwk.withPrivateKey(Some(other.getPrivate)))
  }
}
