package app.sinon.focars.platform

import java.io.FilterInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * HTTP(S) fetch that connects to an address checked by [SsrfGuard] instead of letting the network
 * stack resolve the name again. A name is resolved once, every answer must be public, and the
 * connection goes to that exact address: a DNS rebinding answer that changes between the check and
 * the connection cannot redirect the request to a private host.
 *
 * TLS still verifies the certificate against the original host name (SNI and hostname check use the
 * name, the socket uses the pinned address). Redirects are followed here hop by hop, each hop checked
 * and pinned again. Plain JVM code (no Android types), unit-tested.
 */
object PinnedHttp {
  const val MAX_REDIRECTS = 5
  /** Upper bound for one response body handed to the WebView. */
  const val MAX_BODY = 16L * 1024 * 1024

  /** Request headers that are set here or must not leave the app. */
  private val DROP_REQUEST = setOf("host", "cookie", "accept-encoding", "connection", "proxy-authorization")
  /** Response headers that describe the transfer, not the content handed on. */
  private val DROP_RESPONSE = setOf("content-encoding", "content-length", "transfer-encoding", "connection", "set-cookie")

  class Response(
    val url: String,
    val status: Int,
    val reason: String,
    val mime: String,
    val charset: String?,
    val headers: Map<String, String>,
    val body: InputStream,
  )

  class Blocked(msg: String) : Exception(msg)

  /**
   * The address to connect to for [host]: IP literals are judged directly, names are resolved once
   * through [resolve] and refused when the answer is empty or any address is not public.
   */
  fun pin(host: String, resolve: (String) -> List<ByteArray>): InetAddress {
    when (SsrfGuard.literalVerdict(host)) {
      SsrfGuard.Verdict.BLOCKED -> throw Blocked("blocked host")
      SsrfGuard.Verdict.ALLOWED -> return InetAddress.getByName(host.removePrefix("[").removeSuffix("]").substringBefore('%'))
      SsrfGuard.Verdict.NEEDS_DNS -> {}
    }
    val addrs = try { resolve(host) } catch (e: Throwable) { throw Blocked("lookup failed") }
    if (addrs.isEmpty() || addrs.any { SsrfGuard.isBlockedAddress(it) }) throw Blocked("non-public address")
    return InetAddress.getByAddress(host, addrs[0])
  }

  /** `http(s)://<literal>:<port>/<path>` pointing at [addr], keeping path and query of [u]. */
  fun addressUrl(u: URI, addr: InetAddress): URL {
    val ip = addr.hostAddress ?: throw Blocked("no address")
    val lit = if (ip.contains(':')) "[${ip.substringBefore('%')}]" else ip
    val port = if (u.port > 0) u.port else if (u.scheme.equals("https", true)) 443 else 80
    val file = (u.rawPath?.ifEmpty { "/" } ?: "/") + (u.rawQuery?.let { "?$it" } ?: "")
    return URL(u.scheme.lowercase(), lit, port, file)
  }

  /** The Host header value for [u]: the name plus a non-default port. */
  fun hostHeader(u: URI, host: String): String {
    val def = if (u.scheme.equals("https", true)) 443 else 80
    val h = if (host.contains(':')) "[$host]" else host
    return if (u.port > 0 && u.port != def) "$h:${u.port}" else h
  }

  /**
   * GET [url] with [headers], following redirects up to [MAX_REDIRECTS]; every hop is checked and
   * pinned by [pinner] (the [pin] policy by default). Throws [Blocked] for a refused host and
   * IOException for network errors.
   */
  fun get(
    url: String,
    headers: Map<String, String>,
    resolve: (String) -> List<ByteArray>,
    timeoutMs: Int,
    pinner: (String) -> InetAddress = { pin(it, resolve) },
  ): Response {
    var cur = url
    var hops = 0
    while (true) {
      val conn = open(cur, headers, pinner, timeoutMs)
      val code = conn.responseCode
      if (code in 300..399 && code != 304) {
        val loc = conn.getHeaderField("Location")
        conn.disconnect()
        if (loc.isNullOrBlank()) throw Blocked("redirect without location")
        if (++hops > MAX_REDIRECTS) throw Blocked("too many redirects")
        cur = URI(cur).resolve(loc.trim()).toString()
        continue
      }
      return toResponse(cur, conn)
    }
  }

  /** Final URL after redirects (body not read): lets a page start at its real address. */
  fun finalUrl(url: String, resolve: (String) -> List<ByteArray>, timeoutMs: Int): String {
    val r = get(url, emptyMap(), resolve, timeoutMs)
    try { r.body.close() } catch (_: Throwable) {}
    return r.url
  }

  private fun open(url: String, headers: Map<String, String>, pinner: (String) -> InetAddress, timeoutMs: Int): HttpURLConnection {
    val u = URI(url)
    val host = SsrfGuard.hostOf(url) ?: throw Blocked("bad url")
    val addr = pinner(host)
    val conn = addressUrl(u, addr).openConnection() as HttpURLConnection
    conn.instanceFollowRedirects = false
    conn.connectTimeout = timeoutMs
    conn.readTimeout = timeoutMs
    conn.useCaches = false
    for ((k, v) in headers) if (k.lowercase() !in DROP_REQUEST) conn.setRequestProperty(k, v)
    conn.setRequestProperty("Host", hostHeader(u, host))
    conn.setRequestProperty("Accept-Encoding", "identity")
    if (conn is HttpsURLConnection) {
      conn.sslSocketFactory = SniSocketFactory(HttpsURLConnection.getDefaultSSLSocketFactory(), host)
      val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
      conn.hostnameVerifier = HostnameVerifier { _, session -> verifier.verify(host, session) }
    }
    return conn
  }

  private fun toResponse(url: String, conn: HttpURLConnection): Response {
    val code = conn.responseCode
    val ct = conn.contentType ?: ""
    val mime = ct.substringBefore(';').trim().ifEmpty { "application/octet-stream" }
    val charset = ct.split(';').map { it.trim() }.firstOrNull { it.startsWith("charset=", true) }
      ?.substringAfter('=')?.trim('"', ' ')?.ifEmpty { null }
    val hdrs = LinkedHashMap<String, String>()
    for ((k, v) in conn.headerFields) {
      if (k == null || k.lowercase() in DROP_RESPONSE) continue
      hdrs[k] = v.joinToString(", ")
    }
    val raw = (if (code >= 400) conn.errorStream else conn.inputStream) ?: java.io.ByteArrayInputStream(ByteArray(0))
    // WebResourceResponse accepts only 100-299 and 400-599 with a non-empty reason.
    val status = if (code in 100..299 || code in 400..599) code else 502
    val reason = conn.responseMessage?.trim()?.ifEmpty { null } ?: if (status < 400) "OK" else "Error"
    return Response(url, status, reason, mime, charset, hdrs, CappedInputStream(raw, MAX_BODY))
  }

  /** Stops reading after [limit] bytes (the rest of an oversized body is dropped). */
  class CappedInputStream(inp: InputStream, private val limit: Long) : FilterInputStream(inp) {
    private var read = 0L
    override fun read(): Int {
      if (read >= limit) return -1
      val b = super.read()
      if (b >= 0) read++
      return b
    }
    override fun read(b: ByteArray, off: Int, len: Int): Int {
      if (read >= limit) return -1
      val n = super.read(b, off, minOf(len.toLong(), limit - read).toInt())
      if (n > 0) read += n
      return n
    }
  }

  /** Sets SNI to the original host name on sockets that connect to a pinned address. */
  class SniSocketFactory(private val d: SSLSocketFactory, private val host: String) : SSLSocketFactory() {
    private fun sni(s: Socket): Socket {
      if (s is SSLSocket) {
        val p = s.sslParameters
        p.serverNames = listOf(SNIHostName(host))
        s.sslParameters = p
      }
      return s
    }
    override fun getDefaultCipherSuites(): Array<String> = d.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = d.supportedCipherSuites
    override fun createSocket(s: Socket?, h: String?, port: Int, autoClose: Boolean): Socket = sni(d.createSocket(s, host, port, autoClose))
    override fun createSocket(h: String?, port: Int): Socket = sni(d.createSocket(h, port))
    override fun createSocket(h: String?, port: Int, lh: InetAddress?, lp: Int): Socket = sni(d.createSocket(h, port, lh, lp))
    override fun createSocket(a: InetAddress?, port: Int): Socket = sni(d.createSocket(a, port))
    override fun createSocket(a: InetAddress?, port: Int, la: InetAddress?, lp: Int): Socket = sni(d.createSocket(a, port, la, lp))
    override fun createSocket(): Socket = sni(d.createSocket())
  }
}
