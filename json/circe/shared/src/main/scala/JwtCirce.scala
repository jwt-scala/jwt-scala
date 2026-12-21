package pdi.jwt

import java.time.Clock

import io.circe.*
import io.circe.jawn.{parse => jawnParse}
import io.circe.syntax.*
import pdi.jwt.exceptions.{JwtNonStringException, JwtValidationException}

/** Implementation of `JwtCore` using `Json` from Circe.
  */
trait JwtCirceParser[H, C] extends JwtJsonCommon[Json, H, C] {
  protected def parse(value: String): Json = jawnParse(value).fold(throw _, identity)
  protected def stringify(value: Json): String = value.asJson.noSpaces
  protected def getAlgorithm(header: Json): Option[JwtAlgorithm] = getAlg(header.hcursor)

  protected def getAlg(cursor: HCursor): Option[JwtAlgorithm] = cursor
    .get[String]("alg")
    .toOption
    .filterNot(_ == "none")
    .map(JwtAlgorithm.fromString)

  protected def parseJwkLenient(json: String): Jwk = readJwk(parse(json))

  protected def parseJwkSetLenient(json: String): JwkSet = {
    val keys = parse(json).asObject
      .flatMap(_("keys"))
      .flatMap(_.asArray)
      .getOrElse(throw new JwtValidationException("A JWK Set must have a [keys] array."))
    JwtJsonCommon.readJwkSetKeys(keys)(readJwk)
  }

  private def jwkJson(jwk: Jwk, options: JwkFormatOptions): Json = Json.obj(
    jwk.jsonMembers(options.includePrivate).map {
      case (name, JwkValue.Str(value))   => name -> Json.fromString(value)
      case (name, JwkValue.Strs(values)) => name -> Json.arr(values.map(Json.fromString)*)
    }*
  )

  private def render(json: Json, options: JwkFormatOptions): String =
    if (options.prettyPrint) json.spaces2 else json.noSpaces

  def formatJwk(jwk: Jwk, options: JwkFormatOptions): String =
    render(jwkJson(jwk, options), options)

  def formatJwkSet(keys: JwkSet, options: JwkFormatOptions): String =
    render(Json.obj("keys" -> Json.arr(keys.keys.map(jwkJson(_, options))*)), options)

  private def readJwk(json: Json): Jwk = json.asObject.fold(Jwk.notAnObject)(readJwkObject)

  private def readJwkObject(json: JsonObject): Jwk = Jwk.fromMembers(
    name => json(name).map(_.asString.getOrElse(throw new JwtNonStringException(name))),
    name =>
      json(name).map { value =>
        value.asArray
          .map(array => array.flatMap(_.asString).toList -> array.length)
          .collect { case (strings, length) if strings.length == length => strings }
          .getOrElse(throw new JwtNonStringException(name))
      }
  )
}

object JwtCirce extends JwtCirce(Clock.systemUTC) {
  def apply(clock: Clock): JwtCirce = new JwtCirce(clock)

}

class JwtCirce(override val clock: Clock) extends JwtCirceParser[JwtHeader, JwtClaim] {
  def parseHeader(header: String): JwtHeader = parseHeaderHelp(header)

  def parseClaim(claim: String): JwtClaim = parseClaimHelp(claim)

  private def parseHeaderHelp(header: String): JwtHeader = {
    val cursor = parse(header).hcursor
    JwtHeader(
      algorithm = getAlg(cursor),
      typ = cursor.get[String]("typ").toOption,
      contentType = cursor.get[String]("cty").toOption,
      keyId = cursor.get[String]("kid").toOption
    )
  }

  private def parseClaimHelp(claim: String): JwtClaim = {
    val cursor = parse(claim).hcursor
    val contentCursor = List("iss", "sub", "aud", "exp", "nbf", "iat", "jti").foldLeft(cursor) {
      (cursor, field) =>
        cursor.downField(field).delete.success match {
          case Some(newCursor) => newCursor
          case None            => cursor
        }
    }
    JwtClaim(
      content = contentCursor.top.asJson.noSpaces,
      issuer = cursor.get[String]("iss").toOption,
      subject = cursor.get[String]("sub").toOption,
      audience = cursor
        .get[Set[String]]("aud")
        .toOption
        .orElse(cursor.get[String]("aud").map(s => Set(s)).toOption),
      expiration = cursor.get[Long]("exp").toOption,
      notBefore = cursor.get[Long]("nbf").toOption,
      issuedAt = cursor.get[Long]("iat").toOption,
      jwtId = cursor.get[String]("jti").toOption
    )
  }

}
