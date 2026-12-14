package app.sinon.focars.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyProbeTest {
  @Test fun targetsParseFromProxyUrls() {
    assertEquals(ProxyProbe.Target("127.0.0.1", 9050), ProxyProbe.target("socks5h://127.0.0.1:9050"))
    assertEquals(ProxyProbe.Target("::1", 8118), ProxyProbe.target("http://[::1]:8118"))
    assertEquals(ProxyProbe.Target("127.0.0.1", 10808), ProxyProbe.target(" 127.0.0.1:10808 "))
    assertEquals(ProxyProbe.Target("proxy.lan", 80), ProxyProbe.target("http://proxy.lan"))
    assertEquals(ProxyProbe.Target("127.0.0.1", 1080), ProxyProbe.target("socks5://127.0.0.1"))
    assertNull(ProxyProbe.target(""))
    assertNull(ProxyProbe.target(null))
    assertNull(ProxyProbe.target("ftp://127.0.0.1"))
    assertNull(ProxyProbe.target("socks5://:9050"))
  }

  @Test fun deathNeedsTwoFailedProbesAndRecoveryOne() {
    val s = ProxyProbe.State()
    assertNull(s.record(true))
    assertNull(s.record(false))
    assertTrue(s.alive)
    assertEquals(false, s.record(false))
    assertFalse(s.alive)
    assertNull(s.record(false))
    assertEquals(true, s.record(true))
    assertTrue(s.alive)
    // A single failure between successes never reports a death.
    assertNull(s.record(false))
    assertNull(s.record(true))
    assertNull(s.record(false))
    assertTrue(s.alive)
  }

  @Test fun resetClearsADeadState() {
    val s = ProxyProbe.State()
    s.record(false); s.record(false)
    assertTrue(s.reset())
    assertTrue(s.alive)
    assertFalse(s.reset())
  }
}
