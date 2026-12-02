//! Host role classification and HTTP canary verification before raising `host_role_exposed`.
//!
//! Live web hosts whose subdomain names carry role tokens (`cms.*`, `files.*`, `auth.*`,
//! `helpdesk.*`, `dspace-api.*`, ...) are first probed with `/foca-nonexistent-<rand>` (plus
//! trailing `/` for directory comparisons) to record soft-404 status, body length, word/line
//! counts and structural DOM hash (`skeleton`). A confirmed `Medium+` finding is emitted only when
//! HTTP differs from the canary baseline and reveals real interface markers (`<input
//! type="password">` login form, `<title>Index of /` + `Parent Directory`, or a distinct
//! non-generic `<title>`). Catch-all SPA shells matching the canary are suppressed, and unverified
//! or marker-free web responses are downgraded to `Info` (`Heuristic`).

use foca_analysis::infra::{self as rules_infra, InfraFinding};
use foca_analysis::roles::{classify_host, detect_interface_marker, HostRoles, InterfaceMarker};
use foca_core::Severity;
use foca_fuzz::calibrate::{canary_word, Baseline, Sample};
use foca_net::NetError;
use serde_json::{json, Value};

use crate::analysis::facts::NetFacts;

use super::super::{Ctx, Stop};
use super::helpers::{add_finding, open_ports, put};

const ROLE_BODY_LIMIT: usize = 64 * 1024;
const MAX_ROLE_HTTP_HOSTS: usize = 25;

#[derive(Debug)]
struct RolePage {
    url: String,
    status: u16,
    location: Option<String>,
    ctype: Option<String>,
    body: String,
}

#[derive(Debug)]
enum RoleHttpVerdict {
    Confirmed {
        url: String,
        status: u16,
        marker: InterfaceMarker,
        title: Option<String>,
        canary: String,
        dom_hash: u64,
    },
    CanaryMatched {
        url: String,
        status: u16,
        canary: String,
        dom_hash: u64,
    },
    NoMarkers {
        url: String,
        status: u16,
        canary: String,
        dom_hash: u64,
    },
    Unreachable,
}

fn is_https_role_port(port: u16, svc: &str) -> bool {
    svc.eq_ignore_ascii_case("https") || matches!(port, 443 | 8443 | 4443 | 9443 | 10443)
}

fn is_web_role_port(port: u16, svc: &str) -> bool {
    let s = svc.to_ascii_lowercase();
    s.starts_with("http")
        || matches!(
            port,
            80 | 443 | 8000 | 8080 | 8443 | 4443 | 9443 | 10443 | 8888 | 3000 | 5000
        )
}

fn role_web_origins(host: &str, ports: &[(u16, String)]) -> Vec<String> {
    let mut https = Vec::new();
    let mut http = Vec::new();
    for (port, svc) in ports {
        if !is_web_role_port(*port, svc) {
            continue;
        }
        let origin = if is_https_role_port(*port, svc) {
            if *port == 443 {
                format!("https://{host}")
            } else {
                format!("https://{host}:{port}")
            }
        } else if *port == 80 {
            format!("http://{host}")
        } else {
            format!("http://{host}:{port}")
        };
        if origin.starts_with("https://") {
            if !https.contains(&origin) {
                https.push(origin);
            }
        } else if !http.contains(&origin) {
            http.push(origin);
        }
    }
    https.extend(http);
    https
}

async fn fetch_role_page(net: &foca_net::NetClient, url: &str) -> Result<RolePage, NetError> {
    let req = foca_net::NetRequest::get(url, "roles", foca_net::Access::TouchesTarget)?;
    let mut resp = net.send(req).await?;
    let status = resp.status();
    let final_url = resp.url().to_string();
    let location = resp.header("location").map(str::to_string);
    let ctype = resp.content_type().map(str::to_string);
    let mut raw = Vec::new();
    while raw.len() < ROLE_BODY_LIMIT {
        match resp.chunk().await? {
            Some(c) => {
                let take = c.len().min(ROLE_BODY_LIMIT - raw.len());
                raw.extend_from_slice(&c[..take]);
            }
            None => break,
        }
    }
    Ok(RolePage {
        url: final_url,
        status,
        location,
        ctype,
        body: String::from_utf8_lossy(&raw).into_owned(),
    })
}

fn canary_suffix(seed: usize) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{nanos:x}{seed:x}")
}

async fn probe_role_origins(
    net: &foca_net::NetClient,
    origins: &[String],
    seed: usize,
) -> Result<RoleHttpVerdict, Stop> {
    for origin in origins {
        let tok = canary_suffix(seed);
        let file_word = canary_word(&tok, false);
        let dir_word = canary_word(&tok, true);
        let mut samples = Vec::new();
        let mut canary_title = None;
        for word in [&file_word, &dir_word] {
            let probe_url = format!("{origin}/{word}");
            match fetch_role_page(net, &probe_url).await {
                Ok(p) => {
                    let s = Sample::with_type(
                        p.status,
                        p.body.len() as u64,
                        &p.body,
                        p.location.as_deref(),
                        word,
                        p.ctype.as_deref(),
                    );
                    if canary_title.is_none() {
                        canary_title = s.title.clone();
                    }
                    samples.push(s);
                }
                Err(NetError::Cancelled) => return Err(Stop::Cancelled),
                Err(_) => {}
            }
        }
        if samples.is_empty() {
            continue;
        }
        let baseline = Baseline::new(samples);
        let root_url = format!("{origin}/");
        let root = match fetch_role_page(net, &root_url).await {
            Ok(p) => p,
            Err(NetError::Cancelled) => return Err(Stop::Cancelled),
            Err(_) => continue,
        };
        let root_sample = Sample::with_type(
            root.status,
            root.body.len() as u64,
            &root.body,
            root.location.as_deref(),
            "",
            root.ctype.as_deref(),
        );
        let canary_matched = baseline.matches(&root_sample)
            || baseline
                .samples
                .iter()
                .any(|s| s.same_catch_all(&root_sample) || s.same_page_as(&root_sample));
        if canary_matched {
            return Ok(RoleHttpVerdict::CanaryMatched {
                url: root.url,
                status: root.status,
                canary: baseline.summary(),
                dom_hash: root_sample.structural_dom_hash(),
            });
        }
        if let Some((marker, title)) =
            detect_interface_marker(root.status, &root.body, canary_title.as_deref())
        {
            return Ok(RoleHttpVerdict::Confirmed {
                url: root.url,
                status: root.status,
                marker,
                title,
                canary: baseline.summary(),
                dom_hash: root_sample.structural_dom_hash(),
            });
        }
        return Ok(RoleHttpVerdict::NoMarkers {
            url: root.url,
            status: root.status,
            canary: baseline.summary(),
            dom_hash: root_sample.structural_dom_hash(),
        });
    }
    Ok(RoleHttpVerdict::Unreachable)
}

/// Evaluates classified host roles and verifies web-facing hosts with a soft-404 canary probe
/// before emitting confirmed `Medium+` `host_role_exposed` findings.
pub(crate) async fn evaluate_roles(
    net: Option<&foca_net::NetClient>,
    zone: Option<&str>,
    f: &mut NetFacts,
    now: &str,
    sid: &str,
) -> Result<Vec<(String, Value)>, Stop> {
    let mut records = Vec::new();
    let mut names: Vec<String> = f.hosts.keys().cloned().collect();
    names.sort();
    let mut http_budget = MAX_ROLE_HTTP_HOSTS;

    for (idx, n) in names.into_iter().enumerate() {
        let r: HostRoles = classify_host(&n, zone);
        if r.tags.is_empty() {
            continue;
        }
        let ports = f.hosts.get(&n).map(open_ports).unwrap_or_default();
        let alive = !ports.is_empty();
        let base_sev = r.exposure_severity(alive);
        let origins = role_web_origins(&n, &ports);
        let mut final_sev = base_sev;
        let mut active = false;
        let mut verified = false;
        let mut suppressed: Option<&'static str> = None;
        let mut found_url: Option<String> = None;
        let mut extra_evidence: Option<String> = None;

        if alive && !origins.is_empty() {
            if let Some(client) = net.filter(|c| http_budget > 0 && c.host_in_scope(&n)) {
                http_budget -= 1;
                match probe_role_origins(client, &origins, idx).await? {
                    RoleHttpVerdict::Confirmed {
                        url,
                        status,
                        marker,
                        title,
                        canary,
                        dom_hash,
                    } => {
                        verified = true;
                        active = true;
                        final_sev = if base_sev.rank() >= Severity::Medium.rank() {
                            base_sev
                        } else {
                            Severity::Medium
                        };
                        found_url = Some(url.clone());
                        let title_part = title.map(|t| format!(" title={t}")).unwrap_or_default();
                        extra_evidence = Some(format!(
                            "http={status} marker={}{title_part} dom={dom_hash:016x} canary=[{canary}]",
                            marker.label()
                        ));
                    }
                    RoleHttpVerdict::CanaryMatched {
                        url,
                        status,
                        canary,
                        dom_hash,
                    } => {
                        final_sev = Severity::Info;
                        suppressed = Some("canary_match");
                        found_url = Some(url);
                        extra_evidence = Some(format!(
                            "http={status} suppressed=canary_match dom={dom_hash:016x} canary=[{canary}]"
                        ));
                    }
                    RoleHttpVerdict::NoMarkers {
                        url,
                        status,
                        canary,
                        dom_hash,
                    } => {
                        final_sev = Severity::Info;
                        suppressed = Some("no_interface_markers");
                        found_url = Some(url);
                        extra_evidence = Some(format!(
                            "http={status} marker=none dom={dom_hash:016x} canary=[{canary}]"
                        ));
                    }
                    RoleHttpVerdict::Unreachable => {
                        final_sev = Severity::Info;
                        suppressed = Some("http_unverified");
                    }
                }
            } else {
                final_sev = Severity::Info;
                suppressed = Some("http_unverified");
            }
        }

        records.push((
            n.clone(),
            json!({
                "host": n,
                "roles": r.roles().into_iter().map(|x| x.as_str()).collect::<Vec<_>>(),
                "tags": r.tags,
                "priority": r.priority,
                "alive": alive,
                "severity": final_sev,
                "verified": verified,
                "suppressed": suppressed,
                "url": found_url,
            }),
        ));

        let should_emit = alive
            && suppressed != Some("canary_match")
            && (final_sev != Severity::Info || suppressed.is_some());
        if should_emit && base_sev != Severity::Info {
            let roles: Vec<&str> = r.roles().into_iter().map(|x| x.as_str()).collect();
            let mut evidence = r
                .tags
                .iter()
                .map(|t| format!("{}: {}", t.role.as_str(), t.token))
                .collect::<Vec<_>>()
                .join("\n");
            if let Some(extra) = extra_evidence {
                evidence.push('\n');
                evidence.push_str(&extra);
            }
            add_finding(
                f,
                InfraFinding {
                    code: "host_role_exposed",
                    sev: final_sev,
                    host: &n,
                    object: &n,
                    detail: &format!("роли: {}", roles.join(", ")),
                    evidence,
                    module: "roles",
                    active,
                    time: now,
                    scan: Some(sid),
                    url: found_url,
                    tags: rules_infra::role_tags(Some(&r)),
                },
            );
        }
    }
    Ok(records)
}

/// Classifies host names by role and verifies exposed web services before raising `Medium+` findings.
pub(in crate::scan) async fn roles(
    c: &Ctx,
    f: &mut NetFacts,
    now: &str,
    sid: &str,
) -> Result<(), Stop> {
    if !c.module("infra") {
        return Ok(());
    }
    let zone = c.domains.first().cloned();
    let target_net = if c.level != "external" {
        Some(c.group_net("target")?)
    } else {
        None
    };
    let recs = evaluate_roles(target_net.as_ref(), zone.as_deref(), f, now, sid).await?;
    for (host, val) in recs {
        put(c, "role", &host, &val);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use foca_core::{FindingConfidence, Scope, Severity};
    use foca_net::testserver::{TestRequest, TestResponse, TestServer};
    use foca_net::{NetClient, NetConfig, NullSink};

    #[tokio::test]
    async fn roles_http_canary_verifies_interfaces_and_filters_soft404() {
        let seen_canary = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_c = seen_canary.clone();
        let srv = TestServer::start(move |r: &TestRequest| {
            let p = r.path().to_string();
            let host = r
                .headers
                .get("host")
                .map(|s| s.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if p.starts_with("/foca-nonexistent-") {
                seen_c.lock().unwrap().push(format!("{host}{p}"));
            }
            if host.starts_with("cms.") {
                // SPA catch-all returning identical shell for any path -> must suppress/not emit Medium+
                return TestResponse::ok(
                    "<!DOCTYPE html><html><head><title>Portal</title></head><body><div id=\"app\"></div><script src=\"app.js\"></script></body></html>",
                )
                .header("Content-Type", "text/html");
            }
            if host.starts_with("files.") {
                if p == "/" {
                    return TestResponse::ok(
                        "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><a href=\"../\">Parent Directory</a></body></html>",
                    )
                    .header("Content-Type", "text/html");
                }
                return TestResponse::status(404);
            }
            if host.starts_with("auth.") {
                if p == "/" {
                    return TestResponse::ok(
                        "<html><head><title>SSO Sign In</title></head><body><form><input name=\"username\"><input type=\"password\" name=\"password\"></form></body></html>",
                    )
                    .header("Content-Type", "text/html");
                }
                return TestResponse::status(404);
            }
            if host.starts_with("helpdesk.") {
                if p == "/" {
                    return TestResponse::ok("<html><body>Welcome</body></html>")
                        .header("Content-Type", "text/html");
                }
                return TestResponse::status(404);
            }
            if host.starts_with("dspace-api.") {
                if p == "/" {
                    return TestResponse::ok(
                        "<html><head><title>DSpace REST API</title></head><body><div>HAL Browser</div></body></html>",
                    )
                    .header("Content-Type", "text/html");
                }
                return TestResponse::status(404);
            }
            TestResponse::status(404)
        })
        .await;

        let u = url::Url::parse(&srv.url()).unwrap();
        let ip: std::net::IpAddr = u.host_str().unwrap().parse().unwrap();
        let port = u.port().unwrap();
        let mut cfg = NetConfig::default();
        for name in [
            "cms.example.test",
            "files.example.test",
            "auth.example.test",
            "helpdesk.example.test",
            "dspace-api.example.test",
        ] {
            cfg.host_overrides.insert(name.into(), vec![ip]);
        }
        let (scope, errs) = Scope::from_lines(&format!("example.test\n{ip}"), "");
        assert!(errs.is_empty(), "{errs:?}");
        let net = NetClient::new(cfg, scope, Arc::new(NullSink)).unwrap();

        let mut facts = NetFacts::default();
        for name in [
            "cms.example.test",
            "files.example.test",
            "auth.example.test",
            "helpdesk.example.test",
            "dspace-api.example.test",
        ] {
            let h = facts.host(name);
            h.ip = ip.to_string();
            h.services
                .push((format!("{port}/tcp"), "http".into(), String::new()));
        }

        let recs = evaluate_roles(
            Some(&net),
            Some("example.test"),
            &mut facts,
            "2026-12-02T00:00:00Z",
            "scan-1",
        )
        .await
        .ok()
        .expect("evaluate_roles");
        assert_eq!(recs.len(), 5);

        let canaries = seen_canary.lock().unwrap();
        assert!(
            canaries
                .iter()
                .any(|c| c.contains("/foca-nonexistent-") && !c.ends_with('/'))
                && canaries
                    .iter()
                    .any(|c| c.contains("/foca-nonexistent-") && c.ends_with('/')),
            "expected canary requests with and without trailing slash: {canaries:?}"
        );

        let by_host = |h: &str| {
            facts
                .findings
                .values()
                .find(|f| f.host == h && f.provenance.rule == "infra.host_role_exposed")
        };

        // cms.* SPA catch-all matching canary must be suppressed (no Medium+ / Confirmed finding).
        assert!(
            by_host("cms.example.test").is_none(),
            "{:?}",
            facts.findings
        );

        // helpdesk.* with generic HTML without real interface markers must be Info + Heuristic.
        let hd = by_host("helpdesk.example.test").expect("helpdesk Info/Heuristic");
        assert_eq!(hd.sev, Severity::Info);
        assert_eq!(hd.confidence, FindingConfidence::Heuristic);

        // files.*, auth.*, dspace-api.* with verified HTTP markers must emit Confirmed Medium+.
        for host in [
            "files.example.test",
            "auth.example.test",
            "dspace-api.example.test",
        ] {
            let f =
                by_host(host).unwrap_or_else(|| panic!("expected confirmed finding for {host}"));
            assert!(
                f.sev.rank() >= Severity::Medium.rank(),
                "{host}: expected Medium+, got {:?}",
                f.sev
            );
            assert_eq!(f.confidence, FindingConfidence::Confirmed, "{host}");
        }
    }
}
