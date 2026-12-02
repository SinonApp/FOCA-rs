---
trigger: glob
globs: "src-tauri/gen/android/**, src-tauri/src/**, crates/foca-net/**, crates/foca-engine/src/services/selfupdate.rs, qa/android-build.sh, .github/workflows/**"
---

# Android, Proxy/VPN & Release Channel Rules

- **Single FOSS APK:** `foss` is the sole Android distribution flavor (`FOCA-rs-<ver>-foss-arm64.apk`). Never re-introduce the `play` product flavor in Gradle, manifests, or CI.
- **Self-update compatibility:** `crates/foca-engine/src/services/selfupdate.rs` must transparently map legacy `"play"` channel requests to `"foss"` so older Play installs migrate seamlessly to `*-foss-arm64.apk`.
- **Unified `TcpConnector` (`crates/foca-net`):**
  - All outbound TCP/HTTP/TLS/WHOIS/RDAP/DoH/TCP-DNS/port-probe connections must flow through `TcpConnector`. Never open raw `TcpStream::connect` or unmanaged sockets bypassing proxy/kill-switch policy.
  - SOCKS5 must use `socks5h://` semantics (RFC 1928 `ATYP = 0x03`, domain name resolved by the proxy) — never resolve locally and send `ATYP = 0x01` when proxy is active.
- **Android WebView + VPN routing (ADR-0013):**
  - WebView uses `androidx.webkit.ProxyController` pointed at the local Rust HTTP->SOCKS5 loopback bridge (`127.0.0.1:<ephemeral>`), NEVER with `.addDirect()`.
  - Call `clearProxyOverride` before re-applying `setProxyOverride` on Android API 34+ so rule updates take effect reliably.
- **VPN-aware `DeviceMonitor.kt` & Kill-Switch (`policy.rs`):**
  - `NetworkRequest.Builder()` MUST call `.removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)` so `NetworkCallback` receives VPN connect/disconnect events.
  - Never use `hasTransport(TRANSPORT_WIFI)` as the sole internet check over VPN; rely on `NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_VALIDATED` and async `onCapabilitiesChanged()`/`onLost()` network ID tracking.
  - On proxy drop or unapproved VPN interface change, `policy.rs` kill-switch must block outbound scan jobs immediately.
