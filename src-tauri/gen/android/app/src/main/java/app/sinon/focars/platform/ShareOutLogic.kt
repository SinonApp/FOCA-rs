package app.sinon.focars.platform

/**
 * Outgoing Share of a report or export: which files travel together. The core writes detached
 * Chain of Custody sidecars next to a report (`<file>.sha256` always, `<file>.sig.json` when signed);
 * they are sent with the report so the recipient can verify it. Pure JVM code, unit-tested; copying
 * and the intent are in [FocaPlugin.share_file].
 */
object ShareOutLogic {
  val SIDECAR_SUFFIXES = listOf(".sha256", ".sig.json")

  /** One file of the share: its name in the source directory, the shared name and its MIME type. */
  data class Part(val srcName: String, val outName: String, val mime: String)

  /**
   * The main file first, then every sidecar that [exists] next to it. Sidecars keep the shared name
   * of the main file as their prefix. A sidecar shared on its own gets no sidecars of its own.
   */
  fun parts(srcName: String, outName: String, mime: String, exists: (String) -> Boolean): List<Part> {
    val main = Part(srcName, outName, mime)
    if (SIDECAR_SUFFIXES.any { srcName.endsWith(it, ignoreCase = true) }) return listOf(main)
    return listOf(main) + SIDECAR_SUFFIXES
      .filter { exists(srcName + it) }
      .map { Part(srcName + it, outName + it, sidecarMime(it)) }
  }

  fun sidecarMime(suffix: String): String = if (suffix == ".sig.json") "application/json" else "text/plain"

  /** MIME of a multi-file share: the common type, else the common `family/` + `*`, else any type. */
  fun commonMime(mimes: List<String>): String {
    val types = mimes.map { it.substringBefore(';').trim().lowercase() }.filter { it.contains('/') }.distinct()
    if (types.isEmpty()) return "*/*"
    if (types.size == 1) return types[0]
    val families = types.map { it.substringBefore('/') }.distinct()
    return if (families.size == 1) families[0] + "/*" else "*/*"
  }
}
