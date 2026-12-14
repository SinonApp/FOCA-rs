package app.sinon.focars.platform

import java.util.concurrent.atomic.AtomicLong

/**
 * Pending permission and activity-result callbacks, one slot per request. A single shared slot lets
 * a second request (a camera prompt while a file chooser is open) overwrite the first listener, so
 * the first caller never gets an answer. Each request here gets its own key; a result is delivered
 * once to the listener of that key, and [cancelAll] answers every open request with null (the
 * Activity is going away). Pure JVM code.
 */
class ResultSlots<T>(private val prefix: String) {
  private val seq = AtomicLong()
  private val open = LinkedHashMap<String, (T?) -> Unit>()

  /** Registers [listener] and returns the key of its slot. */
  fun open(listener: (T?) -> Unit): String {
    val key = "$prefix-${seq.incrementAndGet()}"
    synchronized(open) { open[key] = listener }
    return key
  }

  /** Delivers [value] to the slot [key] once; false when the slot is unknown or already answered. */
  fun deliver(key: String, value: T?): Boolean {
    val l = synchronized(open) { open.remove(key) } ?: return false
    l(value)
    return true
  }

  fun pending(): Int = synchronized(open) { open.size }

  /** Answers every open slot with null. */
  fun cancelAll() {
    val all = synchronized(open) { val c = open.values.toList(); open.clear(); c }
    all.forEach { try { it(null) } catch (_: Throwable) {} }
  }
}

/** Decisions of the app WebView chrome client that do not need Android types. */
object ChromeLogic {
  const val RES_VIDEO = "android.webkit.resource.VIDEO_CAPTURE"
  const val RES_AUDIO = "android.webkit.resource.AUDIO_CAPTURE"
  const val RES_MEDIA_ID = "android.webkit.resource.PROTECTED_MEDIA_ID"
  const val RES_MIDI = "android.webkit.resource.MIDI_SYSEX"

  /** Android permissions a WebView resource needs (empty for resources without a runtime permission). */
  fun permissionsFor(resources: List<String>): List<String> {
    val out = ArrayList<String>()
    if (RES_VIDEO in resources) out += "android.permission.CAMERA"
    if (RES_AUDIO in resources) {
      out += "android.permission.RECORD_AUDIO"
      out += "android.permission.MODIFY_AUDIO_SETTINGS"
    }
    return out
  }

  /** Resources the app page may get: known ones only, and only those whose permissions the app declares. */
  fun grantable(resources: List<String>, declared: Set<String>): List<String> =
    resources.filter { it == RES_VIDEO || it == RES_AUDIO || it == RES_MEDIA_ID || it == RES_MIDI }
      .filter { r -> permissionsFor(listOf(r)).all { it in declared } }

  /** File chooser result: every non-null URI of the clip, else the single data URI, else null. */
  fun <U> chooserResult(ok: Boolean, clip: List<U?>?, data: U?): List<U>? {
    if (!ok) return null
    val fromClip = clip?.filterNotNull().orEmpty()
    if (fromClip.isNotEmpty()) return fromClip
    return data?.let { listOf(it) }
  }

  /** MIME types for the chooser intent; extensions (".pdf") are mapped by [byExt], unknown ones dropped. */
  fun mimeTypes(accept: List<String?>, byExt: (String) -> String?): List<String> {
    val out = LinkedHashSet<String>()
    for (raw in accept) {
      for (t in (raw ?: "").split(',')) {
        val a = t.trim()
        if (a.isEmpty()) continue
        val m = if (a.startsWith(".")) byExt(a.substring(1).lowercase()) else a
        if (m != null) out += m
      }
    }
    return out.toList()
  }
}
