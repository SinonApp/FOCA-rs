package app.sinon.focars.platform

import android.webkit.WebView
import java.lang.ref.WeakReference

/**
 * Native notices for the app page (`FOCA.emit(name, {})`) that must reach the user even when Rust
 * has nothing to report, e.g. a refused scan foreground service. Main WebView only; dropped when
 * no page is shown.
 */
object UiEvents {
  @Volatile private var web: WeakReference<WebView>? = null

  fun bind(w: WebView?) { web = w?.let { WeakReference(it) } }

  /** [name] must be a plain identifier (it is inlined into the script). */
  fun emit(name: String) {
    if (!name.all { it.isLetterOrDigit() || it == '_' }) return
    val w = web?.get() ?: return
    w.post { try { w.evaluateJavascript("window.FOCA&&FOCA.emit&&FOCA.emit('$name',{})", null) } catch (_: Throwable) {} }
  }
}
