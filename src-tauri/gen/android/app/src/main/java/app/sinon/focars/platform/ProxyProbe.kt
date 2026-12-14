package app.sinon.focars.platform

import java.net.URI

/**
 * Liveness of the user's proxy (Orbot, v2rayNG and the like) for the kill switch: the VPN can stay
 * up while the local proxy process dies, and then no network event fires. [DeviceMonitor] opens a
 * TCP connection to the proxy port at an interval and reports `{ kind: "proxy", alive }` on changes.
 * Pure JVM code: address parsing and the debounced state.
 */
object ProxyProbe {
  /** Probe interval while a scan runs, and otherwise. */
  const val SCAN_INTERVAL_MS = 5_000L
  const val IDLE_INTERVAL_MS = 30_000L
  const val CONNECT_TIMEOUT_MS = 1_500

  /** Consecutive failed probes before the proxy counts as dead (one slow accept is not a death). */
  const val FAILS_TO_DEAD = 2

  data class Target(val host: String, val port: Int)

  /**
   * Host and port of a proxy URL (`socks5h://127.0.0.1:9050`, `http://[::1]:8118`, or a bare
   * `127.0.0.1:9050`); null when empty or unusable. Without a port the scheme's default is used.
   */
  fun target(proxy: String?): Target? {
    val p = proxy?.trim().orEmpty()
    if (p.isEmpty()) return null
    val withScheme = if (p.contains("://")) p else "socks5://$p"
    val u = try { URI(withScheme) } catch (_: Throwable) { return null }
    val host = u.host?.removePrefix("[")?.removeSuffix("]")?.ifEmpty { null } ?: return null
    val port = when {
      u.port in 1..65535 -> u.port
      u.port != -1 -> return null
      else -> when (u.scheme?.lowercase()) {
        "http" -> 80
        "https" -> 443
        "socks4", "socks4a", "socks5", "socks5h" -> 1080
        else -> return null
      }
    }
    return Target(host, port)
  }

  /** Debounced alive/dead state; [record] returns the new value when it changed, else null. */
  class State {
    var alive = true
      private set
    private var fails = 0

    fun record(ok: Boolean): Boolean? {
      if (ok) {
        fails = 0
        if (alive) return null
        alive = true
        return true
      }
      fails++
      if (!alive || fails < FAILS_TO_DEAD) return null
      alive = false
      return false
    }

    /** Forgets the history (proxy changed or removed); returns true when a dead state was cleared. */
    fun reset(): Boolean {
      val wasDead = !alive
      alive = true
      fails = 0
      return wasDead
    }
  }
}
