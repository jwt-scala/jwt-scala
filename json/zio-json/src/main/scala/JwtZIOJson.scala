package pdi.jwt

import java.time.Clock

import pdi.jwt.exceptions.{JwtNonStringException, JwtValidationException}
import zio.Chunk
import zio.json.*
import zio.json.ast.*
import zio.json.ast.JsonCursor.*

trait JwtZIOJsonParser[H, C] extends JwtJsonCommon[Json, H, C] {
  override protected def parse(value: String): Json =
    value.fromJson[Json].fold(err => throw new Exception(err), Predef.identity)

  override protected def stringify(value: Json): String = value.toJson

  override protected def getAlgorithm(header: Json): Option[JwtAlgorithm] =
    header
      .get(field("alg").isString)
      .toOption
      .map(_.value)
      .filterNot(_ == "none")
      .map(JwtAlgorithm.fromString)

  protected def parseJwkLenient(json: String): Jwk = readJwk(parse(json))

  protected def parseJwkSetLenient(json: String): JwkSet = {
    val keys = parse(json).asObject
      .flatMap(lastMember(_, "keys"))
      .flatMap(_.asArray)
      .getOrElse(throw new JwtValidationException("A JWK Set must have a [keys] array."))
    JwtJsonCommon.readJwkSetKeys(keys)(readJwk)
  }

  private def jwkJson(jwk: Jwk, options: JwkFormatOptions): Json.Obj = Json.Obj(
    Chunk.fromIterable(jwk.jsonMembers(options.includePrivate).map {
      case (name, JwkValue.Str(value))   => name -> (Json.Str(value): Json)
      case (name, JwkValue.Strs(values)) =>
        name -> (Json.Arr(Chunk.fromIterable(values.map(Json.Str(_)))): Json)
    })
  )

  private def render(json: Json, options: JwkFormatOptions): String =
    if (options.prettyPrint) json.toJsonPretty else json.toJson

  def formatJwk(jwk: Jwk, options: JwkFormatOptions): String =
    render(jwkJson(jwk, options), options)

  def formatJwkSet(keys: JwkSet, options: JwkFormatOptions): String =
    render(
      Json.Obj(
        Chunk("keys" -> (Json.Arr(Chunk.fromIterable(keys.keys.map(jwkJson(_, options)))): Json))
      ),
      options
    )

  private def readJwk(json: Json): Jwk = json match {
    case obj: Json.Obj => readJwkObject(obj)
    case _             => Jwk.notAnObject
  }

  // RFC 7517 has the last of the duplicate members of an object be the one that counts
  private def lastMember(json: Json.Obj, name: String): Option[Json] =
    json.fields.reverseIterator.collectFirst { case (`name`, value) => value }

  private def readJwkObject(json: Json.Obj): Jwk = Jwk.fromMembers(
    name =>
      lastMember(json, name).map {
        case Json.Str(value) => value
        case _               => throw new JwtNonStringException(name)
      },
    name =>
      lastMember(json, name).map {
        case Json.Arr(elements) =>
          val strings = elements.collect { case Json.Str(value) => value }
          if (strings.length == elements.length) strings.toList
          else throw new JwtNonStringException(name)
        case _ => throw new JwtNonStringException(name)
      }
  )
}

object JwtZIOJson extends JwtZIOJson(Clock.systemUTC) {
  def apply(clock: Clock): JwtZIOJson = new JwtZIOJson(clock)

}

class JwtZIOJson(override val clock: Clock) extends JwtZIOJsonParser[JwtHeader, JwtClaim] {
  def parseHeader(header: String): JwtHeader = parseHeaderHelp(header)

  def parseClaim(claim: String): JwtClaim = parseClaimHelp(claim)

  private def parseHeaderHelp(header: String): JwtHeader = {
    val json = parse(header)
    JwtHeader(
      algorithm = getAlgorithm(json),
      typ = json.get(field("typ").isString).toOption.map(_.value),
      contentType = json.get(field("cty").isString).toOption.map(_.value),
      keyId = json.get(field("kid").isString).toOption.map(_.value)
    )
  }

  private def parseClaimHelp(claim: String): JwtClaim = {
    val json = parse(claim)
    val keys = Set("iss", "sub", "aud", "exp", "nbf", "iat", "jti")
    val content =
      json
        .as[Json.Obj]
        .map(obj => obj.fields.filterNot { case (key, _) => keys.contains(key) })
        .map(tuples => Json.Obj(tuples))
        .getOrElse(Json.Obj())

    val audience =
      json
        .get(field("aud"))
        .flatMap(_.as[Set[String]])
        .toOption
        .orElse(json.get(field("aud")).flatMap(_.as[String]).map(s => Set(s)).toOption)

    JwtClaim(
      content = content.toJson,
      issuer = json.get(field("iss").isString).toOption.map(_.value),
      subject = json.get(field("sub").isString).toOption.map(_.value),
      audience = audience,
      expiration = json.get(field("exp").isNumber).toOption.map(_.value.longValue()),
      notBefore = json.get(field("nbf").isNumber).toOption.map(_.value.longValue()),
      issuedAt = json.get(field("iat").isNumber).toOption.map(_.value.longValue()),
      jwtId = json.get(field("jti").isString).toOption.map(_.value)
    )
  }

}
