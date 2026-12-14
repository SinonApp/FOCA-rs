//! Shared persistence and finding-construction helpers for `scan::infra` and `scan::infra::roles`.

use foca_analysis::infra::{self as rules_infra, InfraFinding};
use serde_json::Value;

use super::super::Ctx;
use crate::analysis::facts::{NetFacts, NetHost};
use crate::engine::lock;

pub(super) fn put(c: &Ctx, kind: &str, key: &str, v: &Value) {
    let db = lock(&c.db);
    if let Err(e) = db.infra_put(kind, key, v, Some(&c.scan_id)) {
        tracing::warn!(target: "foca::scan", "infra {kind}/{key}: {e}");
    }
}

pub(super) fn add_finding(f: &mut NetFacts, x: InfraFinding<'_>) {
    let nf = rules_infra::finding(x);
    f.findings.entry(nf.id).or_insert(nf);
}

/// Open ports of a host confirmed by our liveness check or port scan (`port/tcp`, service).
pub(crate) fn open_ports(h: &NetHost) -> Vec<(u16, String)> {
    h.services
        .iter()
        .filter(|s| s.2 != "Shodan InternetDB")
        .filter_map(|s| Some((s.0.split('/').next()?.parse().ok()?, s.1.clone())))
        .collect()
}
