//! Pause policy inputs read from JSON: `settings.power`/`settings.net` and the Kotlin device
//! monitor events (`net`, `power`). Shared by the UI bridge and the headless resume runner.

use serde_json::Value;

use crate::policy::{Env, PolicySettings, Transport};

/// Builds the policy settings from the full settings object (`settings_get`).
pub fn policy_settings(s: &Value) -> PolicySettings {
    let net = s.get("net").cloned().unwrap_or(Value::Null);
    let pw = s.get("power").cloned().unwrap_or(Value::Null);
    let b = |o: &Value, k: &str| o.get(k).and_then(Value::as_bool).unwrap_or(false);
    let st = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    PolicySettings {
        wifi_only: b(&pw, "wifi_only"),
        batt_on: b(&pw, "batt_on"),
        batt: pw
            .get("batt")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(15)
            .min(100) as u8,
        batt_stop: st(&pw, "batt_action") == "stop",
        charge_only: b(&pw, "charge_only"),
        heat: b(&pw, "heat"),
        kill_switch: b(&net, "kill_switch"),
        kill_stop: st(&net, "kill_action") != "pause",
    }
}

/// Tells the engine's monthly mobile data counter whether the device is on mobile data and reads
/// back whether this month's limit is reached (`env.mobile_cap`).
pub fn sync_mobile(env: &mut Env, engine: &foca_engine::Engine) {
    env.mobile_cap = engine.mobile_network(env.on_mobile());
}

/// Applies a `net`, `proxy` or `power` device event to `env`; returns `false` for other kinds.
pub fn apply_device(env: &mut Env, ev: &Value) -> bool {
    let b = |k: &str, d: bool| ev.get(k).and_then(Value::as_bool).unwrap_or(d);
    match ev.get("kind").and_then(Value::as_str).unwrap_or("") {
        "net" => {
            env.net_native = true;
            env.online = b("online", true);
            env.vpn = b("vpn", false);
            env.vpn_net_id = ev.get("vpn_net_id").and_then(Value::as_u64);
            if let Some(pa) = ev.get("proxy_alive").and_then(Value::as_bool) {
                env.proxy_alive = pa;
            }
            env.metered = b("metered", false);
            env.transport = Transport::parse(
                ev.get("transport")
                    .and_then(Value::as_str)
                    .unwrap_or("other"),
            );
            if !env.online {
                env.transport = Transport::None;
            }
            true
        }
        // Liveness of the user's local proxy (Orbot, v2rayNG) on its own, without a network
        // change: `{ kind: "proxy", alive: bool }`. With the kill switch on, a dead proxy pauses
        // or stops the scan (`kill_action`) even while the VPN stays up.
        "proxy" => {
            env.proxy_alive = b("alive", true);
            true
        }
        "power" => {
            env.battery = ev
                .get("battery")
                .and_then(Value::as_u64)
                .map(|v| v.min(100) as u8);
            env.charging = b("charging", false);
            env.thermal = ev
                .get("thermal")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(6) as u8;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_power_and_net_settings() {
        let s = policy_settings(&json!({
            "power": { "batt_on": true, "batt": "20", "batt_action": "stop", "wifi_only": true },
            "net": { "kill_switch": true, "kill_action": "pause" }
        }));
        assert!(s.batt_on && s.batt_stop && s.wifi_only && s.kill_switch);
        assert_eq!(s.batt, 20);
        assert!(!s.kill_stop);
        assert_eq!(policy_settings(&json!({})), PolicySettings::default());
    }

    #[test]
    fn device_events_update_env() {
        let mut e = Env::default();
        assert!(apply_device(
            &mut e,
            &json!({ "kind": "power", "battery": 9, "charging": false })
        ));
        assert_eq!(e.battery, Some(9));
        assert!(
            !e.net_native,
            "a power event says nothing about the network monitor"
        );
        assert!(apply_device(
            &mut e,
            &json!({ "kind": "net", "online": false, "transport": "wifi" })
        ));
        assert_eq!(e.transport, Transport::None);
        assert!(e.net_native, "the native monitor has reported");
        assert!(!apply_device(&mut e, &json!({ "kind": "service" })));
    }

    #[test]
    fn proxy_event_toggles_liveness_without_touching_the_network() {
        let mut env = Env::default();
        assert!(apply_device(
            &mut env,
            &serde_json::json!({ "kind": "net", "online": true, "vpn": true, "transport": "wifi" })
        ));
        assert!(apply_device(
            &mut env,
            &serde_json::json!({ "kind": "proxy", "alive": false })
        ));
        assert!(!env.proxy_alive);
        assert!(env.online && env.vpn, "network state stays");
        assert!(apply_device(
            &mut env,
            &serde_json::json!({ "kind": "proxy", "alive": true })
        ));
        assert!(env.proxy_alive);
    }
}
