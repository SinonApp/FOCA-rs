//! Contents of the scan foreground service notification, shared by the UI bridge and the
//! headless resume runner.

use foca_core::Lang;
use serde_json::{json, Value};

/// Background job the foreground service notification describes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    #[default]
    Scan,
    /// Re-analysis of stored documents (`project_reextract`); its stage is the event stage id.
    Reextract,
}

/// Scan notification summary.
#[derive(Default)]
pub struct ServiceState {
    running: bool,
    pub job: Job,
    pub title: String,
    pub stage: String,
    pub progress: u8,
    paused: Option<String>,
    /// Download stage counter from the `progress` event: (handled, queued), the same pair the scan
    /// screen, the overview card and the floating bar show.
    pub files: Option<(u64, u64)>,
}

impl ServiceState {
    /// Resets the notification for a new scan and claims the service start. `running` is set
    /// immediately (before the native call), so of the two paths that may start the service:
    /// `service_begin` on `scan_start` and the worker on the `started` event: only the first
    /// gets `true` and issues `scan_service_start`; `service_start` then stores the real result.
    pub fn claim_start(&mut self, title: String) -> bool {
        let first = !self.running;
        *self = ServiceState {
            running: true,
            job: Job::Scan,
            title,
            stage: "Поиск".into(),
            progress: 0,
            paused: None,
            files: None,
        };
        first
    }

    /// Like [`Self::claim_start`] for a re-analysis of stored documents: its own title, stage
    /// and route. Returns `true` when the caller must start the service.
    pub fn claim_reextract(&mut self, title: String) -> bool {
        let first = !self.running;
        *self = ServiceState {
            running: true,
            job: Job::Reextract,
            title,
            stage: "start".into(),
            progress: 0,
            paused: None,
            files: None,
        };
        first
    }

    /// Stores a re-analysis stage id (`start`, `file`, `download`, `analysis`); returns true
    /// when it changed.
    pub fn set_reextract_stage(&mut self, stage: &str) -> bool {
        if self.job != Job::Reextract || stage.is_empty() || self.stage == stage {
            return false;
        }
        self.stage = stage.to_string();
        true
    }

    /// Re-claims a foreground service start after an Android timeout without resetting title/stage/progress.
    pub fn reclaim_start(&mut self) -> bool {
        let was_stopped = !self.running;
        self.running = true;
        was_stopped
    }

    /// Whether the foreground service is (being) started.
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Applies a foreground-service lifecycle event (`timeout`, `destroyed`, `stopped`, or
    /// `failed` for a refused native start): the service is gone, a new scan claims it again.
    /// A successful start needs no event: `claim_start` already marked it running.
    pub fn on_service_event(&mut self, action: &str) {
        if matches!(action, "timeout" | "destroyed" | "stopped" | "failed") {
            self.running = false;
        }
    }

    /// Applies the pause state the policy chose: a reason, or `None` when it resumed.
    pub fn on_policy(&mut self, pause: Option<&str>) {
        self.paused = pause.map(str::to_string);
    }

    /// Stores a new stage label; the file counter belongs to the download stage only.
    pub fn set_stage(&mut self, label: &str) {
        self.stage = label.to_string();
        self.files = None;
    }

    /// Applies a `progress` event; returns true when the percentage changed (the notification is
    /// refreshed on that, the file pair rides along).
    pub fn apply_progress(&mut self, ev: &Value) -> bool {
        let p = ev["progress"].as_u64().unwrap_or(0).min(100) as u8;
        self.files = match (
            ev["stage"].as_str(),
            ev["done"].as_u64(),
            ev["total"].as_u64(),
        ) {
            (Some("download" | "file" | "analysis"), Some(d), Some(t)) if t > 0 => {
                Some((d.min(t), t))
            }
            (Some(_), _, _) => None,
            _ => self.files,
        };
        let changed = self.progress != p;
        self.progress = p;
        changed
    }

    /// Builds the `scan_service_start`/`scan_service_update` arguments in the UI language.
    pub fn payload(&self, lang: Lang) -> Value {
        use foca_engine::i18n::{core_text, localize};
        let stage = match self.job {
            Job::Scan => localize(lang, &self.stage),
            Job::Reextract => {
                let key = format!("notify.reextract_stage.{}", self.stage);
                let t = core_text(lang, &key, &json!({}));
                if t == key || t.is_empty() {
                    self.stage.clone()
                } else {
                    t
                }
            }
        };
        let (title_key, route) = match self.job {
            Job::Scan => ("notify.running_title", "/p/scan"),
            // the re-analysis banner and its sheet live on the project overview
            Job::Reextract => ("notify.reextract_title", "/p/overview"),
        };
        let text = match &self.paused {
            Some(r) => core_text(
                lang,
                "notify.paused_text",
                &json!({ "reason": localize(lang, reason_label(r)), "progress": self.progress }),
            ),
            None => match self.files {
                Some((done, total)) => core_text(
                    lang,
                    "notify.stage_files_text",
                    &json!({ "stage": stage, "done": done, "total": total, "progress": self.progress }),
                ),
                None => core_text(
                    lang,
                    "notify.stage_text",
                    &json!({ "stage": stage, "progress": self.progress }),
                ),
            },
        };
        json!({
            "title": core_text(lang, title_key, &json!({ "title": self.title })),
            "text": text,
            "progress": self.progress,
            "paused": self.paused.is_some(),
            "route": route,
        })
    }
}

/// The `status_notify` arguments for a scan paused by the monthly mobile data limit; `usage` is
/// the engine's `mobile_usage` result.
pub fn mobile_cap_note(lang: Lang, usage: &Value) -> Value {
    use foca_engine::i18n::core_text;
    let p = json!({ "used": usage["used_mb"], "limit": usage["limit_mb"] });
    json!({
        "tag": "mobile_cap",
        "title": core_text(lang, "notify.mobile_cap_title", &p),
        "text": core_text(lang, "notify.mobile_cap_text", &p),
        "route": "/p/scan",
    })
}

pub fn reason_label(r: &str) -> &'static str {
    match r {
        "offline" => "нет сети",
        "wifi" => "нет Wi-Fi",
        "vpn" | "proxy" => "обрыв туннеля",
        "battery" => "питание",
        "thermal" => "перегрев",
        "android" => "ограничение Android",
        "mobile_cap" => "лимит мобильного трафика",
        "user" => "вручную",
        _ => "пауза",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_cap_note_names_usage_and_limit() {
        let n = mobile_cap_note(Lang::En, &json!({ "used_mb": 1000.4, "limit_mb": 1000 }));
        assert_eq!(n["title"], "Mobile data limit reached");
        assert_eq!(
            n["text"],
            "Mobile data limit reached: 1000.4 of 1000 MB this month. Resume on Wi-Fi or raise the limit"
        );
        assert_eq!(n["tag"], "mobile_cap");
        let ru = mobile_cap_note(Lang::Ru, &json!({ "used_mb": 12, "limit_mb": 10 }));
        assert!(ru["text"].as_str().unwrap().contains("12 из 10 МБ"), "{ru}");
    }

    #[test]
    fn paused_notification_names_mobile_cap() {
        let s = ServiceState {
            running: true,
            job: Job::Scan,
            title: "Contoso".into(),
            stage: "Поиск".into(),
            progress: 40,
            paused: Some("mobile_cap".into()),
            files: None,
        };
        assert_eq!(
            s.payload(Lang::En)["text"],
            "Paused: mobile data limit · 40%"
        );
    }

    #[test]
    fn download_notification_uses_the_stage_pair() {
        let mut s = ServiceState::default();
        s.claim_start("Contoso".into());
        s.set_stage("Загрузка");
        // Same pair as the scan screen stage row: handled of queued, not documents in the database.
        assert!(s.apply_progress(
            &json!({ "progress": 12, "stage": "download", "done": 127, "total": 800 })
        ));
        let t = s.payload(Lang::En)["text"].as_str().unwrap().to_string();
        assert!(t.contains("127/800") && t.ends_with("12%"), "{t}");
        // A counter update within the same percent keeps the notification as is but stores the pair.
        assert!(!s.apply_progress(
            &json!({ "progress": 12, "stage": "download", "done": 128, "total": 800 })
        ));
        assert_eq!(s.files, Some((128, 800)));
        // Other stages drop the pair.
        s.set_stage("Метаданные");
        assert!(!s.payload(Lang::En)["text"].as_str().unwrap().contains('/'));
    }

    #[test]
    fn reextract_notification_has_its_own_title_stage_and_route() {
        let mut s = ServiceState::default();
        assert!(s.claim_reextract("Contoso".into()));
        assert!(s.set_reextract_stage("analysis"));
        assert!(!s.set_reextract_stage("analysis"));
        s.apply_progress(&json!({ "progress": 40, "stage": "analysis", "done": 4, "total": 10 }));
        let p = s.payload(Lang::En);
        assert_eq!(p["route"], "/p/overview");
        let title = p["title"].as_str().unwrap();
        assert!(
            title.contains("Contoso") && !title.contains("Scanning"),
            "{title}"
        );
        let text = p["text"].as_str().unwrap();
        assert!(text.contains("4/10") && !text.contains("Search"), "{text}");
        assert!(!text.contains("reextract_stage"), "{text}");
        // a scan taking over the service gets the scan notification back
        assert!(!s.claim_start("Contoso".into()));
        assert_eq!(s.payload(Lang::En)["route"], "/p/scan");
        assert!(
            !s.set_reextract_stage("file"),
            "scan stages are not re-analysis stages"
        );
    }
}
