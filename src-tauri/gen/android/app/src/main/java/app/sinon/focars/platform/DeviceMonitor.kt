package app.sinon.focars.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import androidx.core.content.ContextCompat
import app.tauri.plugin.JSObject

/**
 * Device monitor for the Rust pause policy: default network (up/down, Wi-Fi/cellular, VPN,
 * metered), liveness of the user's proxy port ([ProxyProbe]), battery level and charging,
 * overheating (API 29+). Sends only changes to [FocaBus].
 * Registered once per process; system failures are swallowed so the monitor never crashes the UI.
 */
object DeviceMonitor {
  private var started = false
  private val main = Handler(Looper.getMainLooper())
  private var lastNet: String? = null
  private var lastPower: String? = null
  private var loggedPower: String? = null
  private var battery: Int? = null
  private var charging = false
  private var thermal = 0
  private var pendingOffline: Runnable? = null
  /** Active networks tracked asynchronously by networkHandle (ADR-0013). */
  private val networks = LinkedHashMap<Long, MonitorLogic.NetSnapshot>()

  @Synchronized
  fun start(ctx: Context) {
    if (started) return
    started = true
    val app = ctx.applicationContext
    try { startNetwork(app) } catch (e: Throwable) { FLog.w("net monitor", e) }
    try { startBattery(app) } catch (e: Throwable) { FLog.w("battery monitor", e) }
    try { startThermal(app) } catch (e: Throwable) { FLog.w("thermal monitor", e) }
  }

  /** Re-sends the current state (for a new subscriber). */
  fun resend() {
    lastNet?.let { FocaBus.send(JSObject(it)) }
    lastPower?.let { FocaBus.send(JSObject(it)) }
    synchronized(proxyLock) { if (proxyTarget != null) proxySend(proxyState.alive) }
  }

  // Proxy liveness (kill switch while the VPN stays up).
  private val proxyLock = Any()
  private var proxyTarget: ProxyProbe.Target? = null
  private val proxyState = ProxyProbe.State()
  private var proxyThread: Thread? = null

  /**
   * The user's proxy changed ([proxy] empty = none): probes its port at an interval and reports
   * `{ kind: "proxy", alive }` when it stops or starts accepting connections.
   */
  fun setProxy(proxy: String?) {
    val t = ProxyProbe.target(proxy)
    synchronized(proxyLock) {
      if (t == proxyTarget) return
      proxyTarget = t
      // A cleared or replaced proxy is not dead: lift an earlier death report.
      if (proxyState.reset()) proxySend(true)
      if (t != null) FLog.i("proxy: проверка доступности ${t.host}:${t.port}")
      if (t != null && proxyThread?.isAlive != true) {
        proxyThread = Thread({ proxyLoop() }, "foca-proxy-probe").apply { isDaemon = true; start() }
      }
    }
  }

  private fun proxyLoop() {
    while (true) {
      val t = synchronized(proxyLock) { proxyTarget } ?: return
      val ok = try {
        java.net.Socket().use { it.connect(java.net.InetSocketAddress(t.host, t.port), ProxyProbe.CONNECT_TIMEOUT_MS) }
        true
      } catch (_: Exception) { false }
      synchronized(proxyLock) {
        if (proxyTarget == t) proxyState.record(ok)?.let { alive ->
          FLog.w("proxy ${t.host}:${t.port}: ${if (alive) "снова доступен" else "не принимает соединения"}")
          proxySend(alive)
        }
      }
      try {
        Thread.sleep(if (ScanService.running) ProxyProbe.SCAN_INTERVAL_MS else ProxyProbe.IDLE_INTERVAL_MS)
      } catch (_: InterruptedException) { return }
    }
  }

  private fun proxySend(alive: Boolean) {
    FocaBus.send(JSObject().put("kind", "proxy").put("alive", alive))
  }

  // Network (VPN-aware, ADR-0013).
  private fun snapshotOf(network: Network, caps: NetworkCapabilities): MonitorLogic.NetSnapshot {
    val id = if (Build.VERSION.SDK_INT >= 23) network.networkHandle else network.hashCode().toLong()
    val hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    val vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    val cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    val ethernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
    return MonitorLogic.NetSnapshot(id, hasInternet, validated, vpn, wifi, cellular, ethernet, metered)
  }

  private fun startNetwork(ctx: Context) {
    val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
    cm.activeNetwork?.let { net ->
      cm.getNetworkCapabilities(net)?.let { caps ->
        val snap = snapshotOf(net, caps)
        networks[snap.id] = snap
      }
    }
    publishSummary()
    // Remove NET_CAPABILITY_NOT_VPN so VPN connect/disconnect and interface changes are delivered.
    val req = NetworkRequest.Builder()
      .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
      .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
      .build()
    cm.registerNetworkCallback(req, object : ConnectivityManager.NetworkCallback() {
      override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
        main.post {
          val snap = snapshotOf(network, caps)
          networks[snap.id] = snap
          publishSummary()
        }
      }
      override fun onLost(network: Network) {
        val id = if (Build.VERSION.SDK_INT >= 23) network.networkHandle else network.hashCode().toLong()
        main.post {
          val removed = networks.remove(id)
          if (removed?.vpn == true) {
            // VPN drop must be reported immediately for Kill-Switch (ADR-0013).
            publishSummary()
          } else if (networks.isEmpty()) {
            // Brief grace window for Wi-Fi <-> cellular handoff when no VPN dropped.
            pendingOffline?.let { main.removeCallbacks(it) }
            val r = Runnable { publishSummary() }
            pendingOffline = r
            main.postDelayed(r, 2000)
          } else {
            publishSummary()
          }
        }
      }
    })
  }

  private fun publishSummary() {
    val summary = MonitorLogic.summarizeNetworks(networks)
    if (summary.online) pendingOffline?.let { main.removeCallbacks(it); pendingOffline = null }
    val ev = JSObject()
      .put("kind", "net")
      .put("online", summary.online)
      .put("transport", summary.transport)
      .put("vpn", summary.vpn)
      .put("metered", summary.metered)
    summary.vpnNetId?.let { ev.put("vpn_net_id", it) }
    val s = ev.toString()
    if (s == lastNet) return
    lastNet = s
    FLog.i("net: online=${summary.online} ${summary.transport} vpn=${summary.vpn} vpnId=${summary.vpnNetId} metered=${summary.metered}")
    FocaBus.send(ev)
  }

  // Power.
  private fun startBattery(ctx: Context) {
    val r = object : BroadcastReceiver() {
      override fun onReceive(c: Context?, i: Intent?) { if (i != null) onBattery(i) }
    }
    val sticky = ContextCompat.registerReceiver(ctx, r, IntentFilter(Intent.ACTION_BATTERY_CHANGED),
      ContextCompat.RECEIVER_NOT_EXPORTED)
    if (sticky != null) onBattery(sticky)
  }

  private fun onBattery(i: Intent) {
    val level = i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
    val scale = i.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
    battery = if (level >= 0 && scale > 0) (level * 100 / scale) else null
    val status = i.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
    val plugged = i.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0)
    charging = plugged != 0 || status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
    publishPower()
  }

  private fun startThermal(ctx: Context) {
    if (Build.VERSION.SDK_INT < 29) return
    val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
    thermal = pm.currentThermalStatus
    pm.addThermalStatusListener(ContextCompat.getMainExecutor(ctx)) { st ->
      thermal = st
      publishPower()
    }
    publishPower()
  }

  private fun publishPower() {
    val ev = JSObject().put("kind", "power").put("charging", charging).put("thermal", thermal)
    battery?.let { ev.put("battery", it) }
    val s = ev.toString()
    if (s == lastPower) return
    lastPower = s
    // The level changes in 1% steps; log only charging/thermal changes and 5% steps.
    val key = "$charging/$thermal/${(battery ?: -5) / 5}"
    if (key != loggedPower) { loggedPower = key; FLog.d("питание: заряд=$battery% зарядка=$charging перегрев=$thermal") }
    FocaBus.send(ev)
  }
}
