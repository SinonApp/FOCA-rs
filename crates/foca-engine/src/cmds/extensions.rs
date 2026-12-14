//! Signature bundle, OCR model and plugin commands.

use std::sync::Arc;

use foca_core::Scope;
use foca_net::Access;
use serde_json::{json, Value};

use crate::engine::lock;
use crate::util::is_loopback_host;
use crate::util::{arg_str, req_str};
use crate::{CmdError, CmdResult, Engine};

/// Serializes changes of the process-wide ONNX NER runtime (load, unload, model removal).
static NER_SYNC: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Engine {
    /// Status JSON with `last_check.error_msg` for the UI language and `auto`: the automatic
    /// check settings and schedule (`mode`, `wifi_only`, `checked_at`, `next_at` in epoch
    /// seconds, `null` when off).
    fn sig_json(&self, st: crate::services::sigbundle::SigStatus) -> CmdResult {
        use crate::services::sigauto;
        let mut v = serde_json::to_value(st)?;
        if v["last_check"].is_object() {
            crate::i18n::annotate(&mut v["last_check"], &["error"]);
        }
        let set = self.sig_auto_settings();
        let sched = sigauto::read(&self.inner.cfg.data_dir);
        let next = sigauto::next_check(&set, &sched).map(|t| t.max(self.now().unix_timestamp()));
        v["auto"] = json!({
            "mode": set.mode.as_str(),
            "wifi_only": set.wifi_only,
            "checked_at": (sched.checked_epoch > 0).then_some(sched.checked_epoch),
            "next_at": next,
        });
        Ok(v)
    }

    fn sig_auto_settings(&self) -> crate::services::sigauto::AutoSettings {
        let s = self.store().settings_get().unwrap_or_default();
        crate::services::sigauto::AutoSettings::from_settings(&s)
    }

    /// `signatures_status {}` → current verified signature database metadata.
    pub(crate) fn signatures_status(&self) -> CmdResult {
        let today = self.now().date();
        self.sig_json(crate::services::sigbundle::status(
            &self.inner.cfg.data_dir,
            today,
        ))
    }

    /// `signatures_import { bundle_json }` → verifies Ed25519 + SHA-256 and atomically applies the bundle.
    pub(crate) fn signatures_import(&self, a: &Value) -> CmdResult {
        let raw = if let Some(s) = arg_str(a, "bundle_json") {
            s.to_string()
        } else if let Some(obj) = a.get("bundle") {
            serde_json::to_string(obj).map_err(|e| {
                CmdError::new(
                    "bad_args",
                    format!("Некорректный JSON пакета сигнатур: {e}"),
                )
            })?
        } else {
            return Err(CmdError::new(
                "bad_args",
                "Нужен bundle_json или bundle (foca-sig-bundle/v2)",
            ));
        };
        let today = self.now().date();
        let st = crate::services::sigbundle::import_bundle(&self.inner.cfg.data_dir, &raw, today)?;
        self.sig_json(st)
    }

    /// `signatures_update { url?, auto? }` → checks the update feed (the official one when `url`
    /// is absent): installs a newer verified bundle, reports `no_update` when nothing is
    /// published (HTTP 404) and `up_to_date` when the feed holds no newer version. The outcome is
    /// stored in `last_check`; a failed check is stored too and returned as the error.
    ///
    /// `auto: true` is the scheduled check (app start, back to the foreground): it runs only when
    /// due by `settings.signatures` (`auto` off/daily/weekly, `wifi_only`), not on a metered
    /// network with Wi-Fi only, not during a scan and not before a rate limit or failure backoff
    /// ends; otherwise it answers `outcome: "skipped"` with `skipped` (`disabled`, `not_due`,
    /// `backoff`, `metered`, `scan`). An automatic check never returns an error: a failure comes
    /// back as `outcome: "failed"` with the status.
    pub(crate) async fn signatures_update(&self, a: &Value) -> CmdResult {
        use crate::services::{sigauto, sigbundle};
        let auto = a["auto"].as_bool().unwrap_or(false);
        let data_dir = &self.inner.cfg.data_dir;
        let now = self.now().unix_timestamp();
        let set = self.sig_auto_settings();
        let mut sched = sigauto::read(data_dir);
        if auto {
            let cond = sigauto::Conditions {
                metered: self.mobile.metered(),
                scanning: self.is_scanning(),
            };
            if let Some(reason) = sigauto::skip_reason(&set, &sched, now, cond) {
                let mut v = self.sig_json(sigbundle::status(data_dir, self.now().date()))?;
                v["outcome"] = json!("skipped");
                v["skipped"] = json!(reason);
                return Ok(v);
            }
        }
        let explicit = arg_str(a, "url").map(str::trim).filter(|u| !u.is_empty());
        let feeds = &self.inner.cfg.endpoints;
        let url = explicit.unwrap_or(feeds.sig_feed.as_str());
        let mut retry_after: Option<i64> = None;
        let mut fetched = self.fetch_sig_feed(url, &mut retry_after).await;
        if let Err(e) = &fetched {
            if e.code == "bad_args" {
                return Err(e.clone());
            }
        }
        let mut used = url;
        // The official v3 feed falls back to the v2 compatibility feed while nothing is
        // published there.
        if explicit.is_none() && matches!(&fetched, Err(e) if e.code == "not_published") {
            used = feeds.sig_feed_fallback.as_str();
            fetched = self.fetch_sig_feed(used, &mut retry_after).await;
        }
        let rate_limited = matches!(&fetched, Err(e) if e.code == "rate_limited");
        let result = sigbundle::apply_feed(
            data_dir,
            used,
            fetched,
            &sigbundle::official_pubkey_bytes(),
            self.now(),
        );
        let outcome = match &result {
            Ok(_) => sigauto::Outcome::Done,
            Err(_) if rate_limited => sigauto::Outcome::RateLimited(retry_after),
            Err(_) => sigauto::Outcome::Failed,
        };
        sigauto::record(&mut sched, &set, now, outcome);
        sigauto::write(data_dir, &sched);
        let st = match result {
            Ok(st) => st,
            Err(e) if !auto => return Err(e),
            Err(_) => sigbundle::status(data_dir, self.now().date()),
        };
        let installed = st
            .last_check
            .as_ref()
            .map(|c| c.outcome.clone())
            .unwrap_or_default();
        tracing::info!(target: "foca::sig", "проверка базы сигнатур (auto={auto}): {installed}");
        let mut v = self.sig_json(st)?;
        v["outcome"] = json!(installed);
        Ok(v)
    }

    /// Downloads a signature feed URL (HTTPS, public host; plain HTTP only to loopback).
    async fn fetch_sig_feed(
        &self,
        url: &str,
        retry_after: &mut Option<i64>,
    ) -> Result<String, CmdError> {
        let parsed = url::Url::parse(url).ok().filter(|u| {
            let scheme_ok = match u.scheme() {
                "https" => true,
                "http" => u.host_str().is_some_and(is_loopback_host),
                _ => false,
            };
            scheme_ok
                && u.host_str().is_some_and(|h| {
                    u.scheme() == "http" || !crate::util::is_private_or_metadata_host(h)
                })
                && u.username().is_empty()
                && u.password().is_none()
        });
        if parsed.is_none() {
            return Err(CmdError::new(
                "bad_args",
                "URL фида сигнатур должен использовать HTTPS и публичный хост",
            ));
        }
        let net = self.net_client(Scope::default(), Arc::new(foca_net::NullSink))?;
        let req = foca_net::NetRequest::get(url, "signatures", Access::Passive)
            .map_err(|e| CmdError::new("net", format!("Загрузка пакета сигнатур: {e}")))?;
        let resp = net
            .send(req)
            .await
            .map_err(|e| CmdError::new("net", format!("Загрузка пакета сигнатур: {e}")))?;
        let status = resp.status();
        match status {
            200..=299 => resp
                .text_limited(32 << 20)
                .await
                .map_err(|e| CmdError::new("net", format!("Загрузка пакета сигнатур: {e}"))),
            404 | 410 => Err(CmdError::new("not_published", format!("HTTP {status}"))),
            429 | 403 => {
                *retry_after = resp
                    .header("retry-after")
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .filter(|&s| s > 0);
                Err(CmdError::new(
                    "rate_limited",
                    format!("Загрузка пакета сигнатур: HTTP {status}"),
                ))
            }
            _ => Err(CmdError::new(
                "net",
                format!("Загрузка пакета сигнатур: HTTP {status}"),
            )),
        }
    }

    /// `signatures_rollback {}` → restores the previous verified bundle or the builtin database.
    pub(crate) fn signatures_rollback(&self) -> CmdResult {
        let today = self.now().date();
        let st = crate::services::sigbundle::rollback(&self.inner.cfg.data_dir, today)?;
        self.sig_json(st)
    }

    // ================= OCR language models =================

    fn ocr_dir(&self) -> std::path::PathBuf {
        crate::services::ocr::model_dir(&self.inner.cfg.data_dir)
    }

    /// `ocr_status {}` → engine availability, `settings.ocr.enabled` and the model catalog with
    /// sizes and install state.
    pub(crate) fn ocr_status(&self) -> CmdResult {
        let enabled = crate::services::ocr::OcrSettings::from_settings(
            &self.store().settings_get().unwrap_or_default(),
        )
        .enabled;
        Ok(crate::services::ocr_models::status_json(
            &self.ocr_dir(),
            enabled,
        ))
    }

    /// `ocr_model_download { lang }` → downloads one model through the app's proxy settings,
    /// checks the signed manifest, the pinned SHA-256 and the file hash, then installs it. The
    /// first installed model switches OCR on.
    pub(crate) async fn ocr_model_download(&self, a: &Value) -> CmdResult {
        use crate::services::ocr_models::{self, ModelError};
        let lang = req_str(a, "lang")?;
        let model = foca_ocr::models::find(lang).ok_or_else(|| {
            CmdError::new(
                ModelError::UnknownLang.code(),
                ModelError::UnknownLang.to_string(),
            )
        })?;
        let fail = |e: ModelError| CmdError::new(e.code(), e.to_string());
        let base = self.inner.cfg.endpoints.ocr_models.trim_end_matches('/');
        let net = self.net_client(Scope::default(), Arc::new(foca_net::NullSink))?;
        let get = |file: &str| {
            let url = format!("{base}/{file}");
            let net = net.clone();
            async move {
                let r = net
                    .send(foca_net::NetRequest::get(
                        &url,
                        "ocr_models",
                        Access::Passive,
                    )?)
                    .await?
                    .ensure_success()?;
                r.bytes_limited(64 * 1024 * 1024).await
            }
        };
        let net_err =
            |e: foca_net::NetError| CmdError::new("net", format!("Загрузка модели OCR: {e}"));
        let manifest = get(foca_ocr::models::MANIFEST).await.map_err(net_err)?;
        let manifest = String::from_utf8_lossy(&manifest).into_owned();
        let sig = get(foca_ocr::models::MANIFEST_SIG).await.map_err(net_err)?;
        ocr_models::verify_manifest(
            &manifest,
            &String::from_utf8_lossy(&sig),
            &crate::services::sigbundle::official_pubkey_bytes(),
        )
        .map_err(fail)?;
        if foca_ocr::models::manifest_hash(&manifest, model.file) != Some(model.sha256) {
            return Err(fail(ModelError::PinMismatch));
        }
        let bytes = get(model.file).await.map_err(net_err)?;
        let dir = self.ocr_dir();
        let first = foca_ocr::models::installed(&dir).is_empty();
        ocr_models::install(&dir, model, &manifest, &bytes).map_err(fail)?;
        tracing::info!(target: "foca::ocr", "модель OCR установлена: {}", model.lang);
        if first {
            self.store()
                .settings_set(&json!({ "ocr": { "enabled": true } }))?;
        }
        self.ocr_status()
    }

    /// `ocr_model_remove { lang }` → deletes an installed model; OCR stays configured but is
    /// not ready without models.
    pub(crate) fn ocr_model_remove(&self, a: &Value) -> CmdResult {
        use crate::services::ocr_models::{self, ModelError};
        let lang = req_str(a, "lang")?;
        let fail = |e: ModelError| CmdError::new(e.code(), e.to_string());
        let model = foca_ocr::models::find(lang).ok_or_else(|| fail(ModelError::UnknownLang))?;
        ocr_models::remove(&self.ocr_dir(), model).map_err(fail)?;
        self.ocr_status()
    }

    // ================= Optional on-device ONNX NER (tract-onnx) =================

    fn ner_dir(&self) -> std::path::PathBuf {
        self.inner
            .cfg
            .data_dir
            .join("models")
            .join(foca_analysis::textpeople::onnx_ner::MODEL_DIR_NAME)
    }

    /// Loads or unloads the optional ONNX NER engine according to `settings.ner.enabled`.
    /// Runtime changes are serialized ([`NER_SYNC`]) and the setting is read under that lock: a
    /// slow model load can no longer finish after a later unload and bring the engine back.
    pub(crate) fn sync_ner_runtime(&self) {
        let _serial = lock(&NER_SYNC);
        let enabled = self
            .store()
            .settings_get()
            .ok()
            .and_then(|s| s["ner"]["enabled"].as_bool())
            .unwrap_or(false);
        let dir = self.ner_dir();
        let target = if enabled { Some(dir.as_path()) } else { None };
        if let Err(e) = foca_analysis::textpeople::onnx_ner::configure(target) {
            tracing::warn!(target: "foca::ner", "ONNX NER load failed: {e}");
        }
    }

    /// `ner_status {}` → optional ONNX NER engine availability, install state, and toggle.
    pub(crate) fn ner_status(&self) -> CmdResult {
        let enabled = self
            .store()
            .settings_get()?
            .get("ner")
            .and_then(|n| n.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if enabled {
            self.sync_ner_runtime();
        }
        Ok(crate::services::ner_models::status_json(
            &self.ner_dir(),
            enabled,
        ))
    }

    /// `ner_model_download {}` → downloads the pinned DistilBERT INT8 ONNX model + vocab.txt
    /// through the app's proxy settings (`TcpConnector`), verifies SHA-256, installs atomically,
    /// and enables the hybrid Latin NER enhancer.
    pub(crate) async fn ner_model_download(&self) -> CmdResult {
        use crate::services::ner_models::{self, NerModelError};
        use foca_analysis::textpeople::onnx_ner;
        let fail = |e: NerModelError| CmdError::new(e.code(), e.to_string());
        let net_err =
            |e: foca_net::NetError| CmdError::new("net", format!("NER model download: {e}"));
        let net = self.net_client(Scope::default(), Arc::new(foca_net::NullSink))?;
        let base = onnx_ner::DEFAULT_BASE_URL.trim_end_matches('/');
        let dir = self.ner_dir();
        for file in onnx_ner::FILES {
            let url = format!("{base}/{}", file.remote_path);
            let req =
                foca_net::NetRequest::get(&url, "ner_models", Access::Passive).map_err(net_err)?;
            let r = net
                .send(req)
                .await
                .map_err(net_err)?
                .ensure_success()
                .map_err(net_err)?;
            let limit = file.bytes.saturating_add(1024 * 1024);
            let bytes = r.bytes_limited(limit).await.map_err(net_err)?;
            ner_models::install_file(&dir, file, &bytes).map_err(fail)?;
        }
        self.store()
            .settings_set(&json!({ "ner": { "enabled": true } }))?;
        self.sync_ner_runtime();
        self.ner_status()
    }

    /// `ner_model_remove {}` → unloads and deletes the installed ONNX NER model pack.
    pub(crate) fn ner_model_remove(&self) -> CmdResult {
        use crate::services::ner_models::{self, NerModelError};
        {
            // the setting goes first: a load waiting for the lock then sees it disabled
            let _serial = lock(&NER_SYNC);
            self.store()
                .settings_set(&json!({ "ner": { "enabled": false } }))?;
            let _ = foca_analysis::textpeople::onnx_ner::configure(None);
        }
        ner_models::remove_all(&self.ner_dir())
            .map_err(|e: NerModelError| CmdError::new(e.code(), e.to_string()))?;
        self.ner_status()
    }

    // ================= Sandboxed plugin engine =================

    /// `plugins_list {}` → lists builtin and custom plugins with their status and permissions.
    pub(crate) fn plugins_list(&self) -> CmdResult {
        let store = crate::services::plugins::PluginStore::new(&self.inner.cfg.data_dir);
        let items = store.list();
        let total = items.len();
        let enabled = items.iter().filter(|p| p.enabled).count();
        let builtin = items.iter().filter(|p| p.builtin).count();
        let custom = total.saturating_sub(builtin);
        Ok(json!({
            "items": items,
            "counts": {
                "total": total,
                "enabled": enabled,
                "builtin": builtin,
                "custom": custom
            }
        }))
    }

    /// `plugin_install { manifest }` → validates and installs a custom JSON/TOML plugin manifest.
    pub(crate) fn plugin_install(&self, a: &Value) -> CmdResult {
        let raw = if let Some(s) = arg_str(a, "manifest") {
            s.to_string()
        } else if let Some(obj) = a.get("manifest").filter(|v| v.is_object()) {
            serde_json::to_string(obj)
                .map_err(|e| CmdError::new("bad_args", format!("manifest JSON: {e}")))?
        } else {
            return Err(CmdError::new(
                "bad_args",
                "Нужен параметр manifest (JSON/TOML строка или объект)",
            ));
        };
        let store = crate::services::plugins::PluginStore::new(&self.inner.cfg.data_dir);
        let info = store.install(&raw)?;
        serde_json::to_value(info).map_err(Into::into)
    }

    /// `plugin_toggle { id, enabled }` → enables or disables a builtin/custom plugin.
    pub(crate) fn plugin_toggle(&self, a: &Value) -> CmdResult {
        let id = req_str(a, "id")?;
        let enabled = a["enabled"]
            .as_bool()
            .ok_or_else(|| CmdError::new("bad_args", "Нужен boolean параметр enabled"))?;
        let store = crate::services::plugins::PluginStore::new(&self.inner.cfg.data_dir);
        let info = store.toggle(id, enabled)?;
        serde_json::to_value(info).map_err(Into::into)
    }

    /// `plugin_remove { id }` → removes a custom plugin (builtin plugins cannot be deleted).
    pub(crate) fn plugin_remove(&self, a: &Value) -> CmdResult {
        let id = req_str(a, "id")?;
        let store = crate::services::plugins::PluginStore::new(&self.inner.cfg.data_dir);
        store.remove(id)?;
        Ok(json!({ "ok": true, "id": id }))
    }

    /// `plugin_run_test { id, target?, passive?, sample_body?, fuel_limit? }` → runs plugin inside
    /// the sandbox enforcing `Scope` and ADR-0009 (`Access::Passive` blocks target-host HTTP).
    pub(crate) async fn plugin_run_test(&self, a: &Value) -> CmdResult {
        let id = req_str(a, "id")?;
        let store = crate::services::plugins::PluginStore::new(&self.inner.cfg.data_dir);
        let manifest = store.get(id)?;
        let target = arg_str(a, "target")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("example.test");
        let passive = a["passive"].as_bool().unwrap_or(true);
        let scope = crate::services::plugins::default_target_scope(target);
        let sample = arg_str(a, "sample_body");
        let fuel = a["fuel_limit"]
            .as_u64()
            .unwrap_or(crate::services::plugins::DEFAULT_FUEL_LIMIT);
        let res = crate::services::plugins::run_plugin(
            &manifest, target, passive, &scope, None, sample, fuel,
        )
        .await?;
        serde_json::to_value(res).map_err(Into::into)
    }
}
