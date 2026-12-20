package pdi.jwt

import pdi.jwt.algorithms.*
import pdi.jwt.exceptions.*

/** Encodings of ML-DSA public keys: the raw key of an AKP JWK, and the X.509 structure the JDK
  * reads and writes.
  */
private[jwt] object MlDsaKeyEncoding {
  // NIST CSOR OIDs 2.16.840.1.101.3.4.3.{17,18,19}
  private def algorithmIdentifier(algorithm: JwtMLDSAAlgorithm): Array[Byte] = {
    val last = algorithm match {
      case JwtAlgorithm.MLDSA44 => 0x11
      case JwtAlgorithm.MLDSA65 => 0x12
      case JwtAlgorithm.MLDSA87 => 0x13
    }
    Array[Byte](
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
      last.toByte
    )
  }

  private def longLength(n: Int): Array[Byte] = Array(0x82.toByte, (n >> 8).toByte, n.toByte)

  /** X.509 SubjectPublicKeyInfo of a raw public key. */
  def spki(algorithm: JwtMLDSAAlgorithm, raw: Array[Byte]): Array[Byte] = {
    val algId = algorithmIdentifier(algorithm)
    val bitString = Array[Byte](0x03) ++ longLength(raw.length + 1) ++ Array[Byte](0) ++ raw
    Array[Byte](0x30) ++ longLength(algId.length + bitString.length) ++ algId ++ bitString
  }

  /** The start of the PKCS#8 PrivateKeyInfo of a private key in seed form (RFC 9881), which the 32
    * bytes of the seed follow.
    */
  def pkcs8Header(algorithm: JwtMLDSAAlgorithm): Array[Byte] =
    Array[Byte](0x30, 0x34, 0x02, 0x01, 0x00) ++ algorithmIdentifier(algorithm) ++
      Array[Byte](0x04, 0x22, 0x80.toByte, 0x20)

  /** The raw public key of an encoded SubjectPublicKeyInfo. */
  def rawPublicKey(algorithm: JwtMLDSAAlgorithm, encoded: Array[Byte]): Array[Byte] = {
    val expected = spki(algorithm, new Array[Byte](algorithm.publicKeyLength))
    if (encoded == null || encoded.length != expected.length)
      throw new JwtValidationException(s"Not an ${algorithm.name} public key.")
    encoded.takeRight(algorithm.publicKeyLength)
  }

  /** The ML-DSA algorithm of a JDK public key, if it is one. Keys made by a generic `ML-DSA`
    * factory report that name, so the parameter set is read from the OID of the encoded key, which
    * follows the 4 bytes header of the SubjectPublicKeyInfo.
    */
  def unapply(key: java.security.PublicKey): Option[JwtMLDSAAlgorithm] =
    if (!key.getAlgorithm.startsWith("ML-DSA")) None
    else
      JwtAlgorithm.allMLDSA().find(_.fullName == key.getAlgorithm).orElse {
        Option(key.getEncoded).flatMap { encoded =>
          JwtAlgorithm
            .allMLDSA()
            .find(algorithm => encoded.slice(4, 17).sameElements(algorithmIdentifier(algorithm)))
        }
      }
}
