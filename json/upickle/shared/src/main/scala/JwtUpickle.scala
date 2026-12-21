package pdi.jwt

import java.time.Clock

import pdi.jwt.exceptions.{JwtNonStringException, JwtValidationException}
import upickle.default.*

/** Implementation of `JwtCore` using `Js.Value` from uPickle.
  *
  * To see a full list of samples, check the
  * [[https://jwt-scala.github.io/jwt-scala/jwt-upickle.html online documentation]].
  */
trait JwtUpickleParser[H, C] extends JwtJsonCommon[ujson.Value, H, C] with JwtUpickleImplicits {
  protected def parse(value: String): ujson.Value = ujson.read(value)

  protected def stringify(value: ujson.Value): String = ujson.write(value)

  protected def getAlgorithm(header: ujson.Value): Option[JwtAlgorithm] = header match {
    case obj: ujson.Obj =>
      obj.value.get("alg").flatMap(alg => JwtAlgorithm.optionFromString(alg.str))

    case _ => None
  }

  protected def parseJwkLenient(json: String): Jwk = readJwk(parse(json))

  protected def parseJwkSetLenient(json: String): JwkSet = {
    val keys = parse(json).objOpt
      .flatMap(_.get("keys"))
      .flatMap(_.arrOpt)
      .getOrElse(throw new JwtValidationException("A JWK Set must have a [keys] array."))
    JwtJsonCommon.readJwkSetKeys(keys)(readJwk)
  }

  private def jwkJson(jwk: Jwk, options: JwkFormatOptions): ujson.Obj = ujson.Obj.from(
    jwk.jsonMembers(options.includePrivate).map {
      case (name, JwkValue.Str(value))   => name -> (ujson.Str(value): ujson.Value)
      case (name, JwkValue.Strs(values)) =>
        name -> (ujson.Arr.from(values.map(ujson.Str(_))): ujson.Value)
    }
  )

  private def render(json: ujson.Value, options: JwkFormatOptions): String =
    if (options.prettyPrint) ujson.write(json, indent = 2) else ujson.write(json)

  def formatJwk(jwk: Jwk, options: JwkFormatOptions): String =
    render(jwkJson(jwk, options), options)

  def formatJwkSet(keys: JwkSet, options: JwkFormatOptions): String =
    render(ujson.Obj("keys" -> ujson.Arr.from(keys.keys.map(jwkJson(_, options)))), options)

  private def readJwk(json: ujson.Value): Jwk = json match {
    case obj: ujson.Obj => readJwkObject(obj)
    case _              => Jwk.notAnObject
  }

  private def readJwkObject(json: ujson.Obj): Jwk = Jwk.fromMembers(
    name =>
      json.value.get(name).map {
        case ujson.Str(value) => value
        case _                => throw new JwtNonStringException(name)
      },
    name =>
      json.value.get(name).map {
        case ujson.Arr(elements) =>
          val strings = elements.collect { case ujson.Str(value) => value }
          if (strings.length == elements.length) strings.toList
          else throw new JwtNonStringException(name)
        case _ => throw new JwtNonStringException(name)
      }
  )
}

object JwtUpickle extends JwtUpickle(Clock.systemUTC) {
  def apply(clock: Clock): JwtUpickle = new JwtUpickle(clock)
}

class JwtUpickle(override val clock: Clock) extends JwtUpickleParser[JwtHeader, JwtClaim] {
  def parseHeader(header: String): JwtHeader = read[JwtHeader](header)
  def parseClaim(claim: String): JwtClaim = read[JwtClaim](claim)
}
