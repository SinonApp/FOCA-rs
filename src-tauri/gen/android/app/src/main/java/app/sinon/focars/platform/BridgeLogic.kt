package app.sinon.focars.platform

import java.net.URI

/**
 * Rules for the `FocaNative` bridge of the app WebView. Only the app's own page (the Tauri asset
 * origin, main frame) may call it: a foreign page that ends up in the WebView (a followed link, an
 * injected frame) gets no access. The bridge is a WebMessageListener restricted to [APP_ORIGINS]
 * where the WebView supports it; on older WebViews the JavascriptInterface fallback checks the main
 * frame URL with [originAllowed] before acting. Calls travel as `name|arg|arg` strings. Pure JVM code.
 */
object BridgeLogic {
  /** Tauri serves the UI from this origin on Android (http by default, https with useHttpsScheme). */
  val APP_ORIGINS = setOf("http://tauri.localhost", "https://tauri.localhost")

  data class Call(val name: String, val args: List<String>)

  private val ARITY = mapOf("setBars" to 2, "setLang" to 1, "ready" to 0)

  /** True when [url] belongs to the app origin (scheme, host and default port). */
  fun originAllowed(url: String?): Boolean {
    if (url.isNullOrBlank()) return false
    val u = try { URI(url.trim()) } catch (_: Throwable) { return false }
    val scheme = u.scheme?.lowercase() ?: return false
    if (u.port != -1 || u.rawUserInfo != null) return false
    val origin = "$scheme://${u.host?.lowercase() ?: return false}"
    return origin in APP_ORIGINS
  }

  /** Parses a bridge message; unknown names or a wrong argument count give null. */
  fun parse(msg: String?): Call? {
    if (msg.isNullOrEmpty() || msg.length > 512) return null
    val parts = msg.split('|')
    val name = parts[0]
    val n = ARITY[name] ?: return null
    val args = parts.drop(1)
    return if (args.size == n) Call(name, args) else null
  }
}
