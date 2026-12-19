package pdi.jwt

/** Options for writing a [[Jwk]] or a [[JwkSet]] as JSON, see `formatJwk` and `formatJwkSet` in the
  * JSON modules.
  *
  * Get [[JwkFormatOptions.default]] and change it with the `with` methods, each of which returns a
  * modified copy. There is deliberately no constructor and no `apply`, so that options can be added
  * in the future without breaking existing code.
  */
final class JwkFormatOptions private (val includePrivate: Boolean, val prettyPrint: Boolean) {

  /** Whether to write the private key of the keys that have one, which is `false` by default.
    *
    * '''When `true`, the output contains private key material, which must be kept secret.'''
    */
  def withIncludePrivate(includePrivate: Boolean): JwkFormatOptions =
    new JwkFormatOptions(includePrivate, prettyPrint)

  /** Whether to indent the output, which is `true` by default. The layout is the one of the JSON
    * library of the module, and it may differ between libraries. When `false`, the output is
    * compact.
    */
  def withPrettyPrint(prettyPrint: Boolean): JwkFormatOptions =
    new JwkFormatOptions(includePrivate, prettyPrint)

  override def equals(other: Any): Boolean = other match {
    case that: JwkFormatOptions =>
      includePrivate == that.includePrivate && prettyPrint == that.prettyPrint
    case _ => false
  }

  override def hashCode(): Int = (includePrivate, prettyPrint).hashCode()

  override def toString: String =
    s"JwkFormatOptions(includePrivate=$includePrivate, prettyPrint=$prettyPrint)"
}

object JwkFormatOptions {

  /** Pretty printed, public parameters only. */
  val default: JwkFormatOptions = new JwkFormatOptions(includePrivate = false, prettyPrint = true)
}
