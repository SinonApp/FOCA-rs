package app.sinon.focars.platform

import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URI
import java.util.concurrent.atomic.AtomicInteger

class PinnedHttpTest {
  companion object {
    private lateinit var server: ServerSocket
    private val hosts = java.util.Collections.synchronizedList(ArrayList<String>())
    private var port = 0

    /** Minimal HTTP/1.1 server (one request per connection): `/hop` redirects, anything else answers. */
    @BeforeClass @JvmStatic fun start() {
      // The JDK refuses a custom Host header unless allowed; Android's stack sends it as set.
      System.setProperty("sun.net.http.allowRestrictedHeaders", "true")
      server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
      port = server.localPort
      Thread {
        while (!server.isClosed) {
          val c = try { server.accept() } catch (_: Exception) { break }
          c.use { sock ->
            val r = sock.getInputStream().bufferedReader()
            val path = (r.readLine() ?: "").split(' ').getOrElse(1) { "/" }
            while (true) {
              val l = r.readLine() ?: break
              if (l.isEmpty()) break
              if (l.startsWith("Host:", true)) hosts += l.substringAfter(':').trim()
            }
            val out = sock.getOutputStream()
            if (path == "/hop") {
              out.write("HTTP/1.1 302 Found\r\nLocation: http://second.example:$port/page\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
            } else {
              val body = "pinned:$path".toByteArray()
              out.write("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n".toByteArray())
              out.write(body)
            }
            out.flush()
          }
        }
      }.apply { isDaemon = true; start() }
    }

    @AfterClass @JvmStatic fun stop() { server.close() }
  }

  private val loopback = byteArrayOf(127, 0, 0, 1)
  private val pub = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)

  @Test fun pinRefusesAnyNonPublicAnswer() {
    val calls = AtomicInteger()
    val rebinding: (String) -> List<ByteArray> = { calls.incrementAndGet(); listOf(pub, loopback) }
    try { PinnedHttp.pin("rebind.example", rebinding); fail("mixed answer must be refused") } catch (_: PinnedHttp.Blocked) {}
    assertEquals(1, calls.get())
    try { PinnedHttp.pin("127.0.0.1", rebinding); fail("loopback literal must be refused") } catch (_: PinnedHttp.Blocked) {}
    try { PinnedHttp.pin("empty.example") { emptyList() }; fail("empty answer must be refused") } catch (_: PinnedHttp.Blocked) {}
  }

  @Test fun pinKeepsTheCheckedAddress() {
    val a = PinnedHttp.pin("site.example") { listOf(pub) }
    assertEquals("93.184.216.34", a.hostAddress)
    assertEquals("site.example", a.hostName)
  }

  @Test fun urlAndHostHeaderKeepNameAndPort() {
    val u = URI("https://site.example:8443/a/b?x=1")
    val url = PinnedHttp.addressUrl(u, InetAddress.getByAddress(pub))
    assertEquals("https://93.184.216.34:8443/a/b?x=1", url.toString())
    assertEquals("site.example:8443", PinnedHttp.hostHeader(u, "site.example"))
    assertEquals("site.example", PinnedHttp.hostHeader(URI("http://site.example/"), "site.example"))
  }

  /**
   * The connection must go to the address the pinner returned. The names below do not resolve at all,
   * so a second lookup by the network stack would fail; the loopback test server stands in for the
   * pinned public address.
   */
  @Test fun connectsToThePinnedAddressWithTheOriginalHostHeader() {
    hosts.clear()
    val pinned = ArrayList<String>()
    val r = PinnedHttp.get("http://first.example:$port/hop", mapOf("Cookie" to "x=1", "Accept" to "*/*"), { emptyList() }, 3000) { h ->
      pinned += h
      InetAddress.getByAddress(h, loopback)
    }
    assertEquals(200, r.status)
    assertEquals("text/html", r.mime)
    assertEquals("utf-8", r.charset)
    assertEquals("pinned:/page", r.body.readBytes().decodeToString())
    assertEquals("http://second.example:$port/page", r.url)
    assertEquals(listOf("first.example", "second.example"), pinned)
    assertEquals(listOf("first.example:$port", "second.example:$port"), hosts.toList())
  }

  @Test fun cappedStreamStopsAtTheLimit() {
    val s = PinnedHttp.CappedInputStream("0123456789".byteInputStream(), 4)
    assertEquals("0123", s.readBytes().decodeToString())
  }

  @Test fun redirectToPrivateHostIsBlocked() {
    try {
      PinnedHttp.get("http://127.0.0.1:$port/hop", emptyMap(), { listOf(loopback) }, 2000)
      fail("loopback must be refused before connecting")
    } catch (e: PinnedHttp.Blocked) {
      assertTrue(e.message!!.isNotEmpty())
    }
  }
}
