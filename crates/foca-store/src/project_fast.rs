//! Fast read-only queries on [`ProjectDb`] used by cached analytics, graph views and playbooks.

use std::collections::BTreeMap;

use foca_core::api::{Finding, ProjectSummary};
use foca_core::{Document, FindingStatus};
use rusqlite::params;

use crate::live::RETIRED;
use crate::project::{
    fstatus_str, in_list, parse_finding_status, ProjectDb, StoredDoc, PROVENANCE_KEY,
    REFERENCE_CASE_ARCHIVE, REFERENCE_CASE_KEY,
};
use crate::{Result, StoreError};

impl ProjectDb {
    /// Fetches a single document directly by primary key (`WHERE id = ?1`).
    pub fn document(&self, id: u64) -> Result<StoredDoc> {
        let mut st = self.conn().prepare(
            "SELECT id, url, host, name, ext, sha256, status, size, source, error, metadata_json, first_scan, deleted_at, text_excerpt, local_path, error_kind
             FROM documents WHERE id = ?1",
        )?;
        let mut rows = st.query_map([id as i64], Self::row_doc)?;
        match rows.next() {
            Some(r) => {
                let (mut d, meta) = r?;
                if let Some(m) = meta {
                    d.doc.metadata = Some(serde_json::from_str(&m)?);
                }
                Ok(d)
            }
            None => Err(StoreError::NotFound(format!("документ {id}"))),
        }
    }
    /// Returns all documents without loading `text_excerpt` blobs (fast path for metadata-only
    /// views such as the relation graph, network map, timeline and org chart).
    fn documents_meta_only(&self, include_deleted: bool) -> Result<Vec<StoredDoc>> {
        let sql = format!(
            "SELECT id, url, host, name, ext, sha256, status, size, source, error, metadata_json, first_scan, deleted_at, NULL, local_path, error_kind
             FROM documents {} ORDER BY id",
            if include_deleted {
                ""
            } else {
                "WHERE deleted_at IS NULL"
            }
        );
        let mut st = self.conn().prepare(&sql)?;
        let rows = st.query_map([], Self::row_doc)?;
        let mut out = Vec::new();
        for r in rows {
            let (mut d, meta) = r?;
            if let Some(m) = meta {
                d.doc.metadata = Some(serde_json::from_str(&m)?);
            }
            out.push(d);
        }
        Ok(out)
    }

    /// Same as [`ProjectDb::analysis_documents`], omitting `text_excerpt` blobs for fast insights.
    pub fn analysis_documents_meta_only(&self) -> Result<Vec<StoredDoc>> {
        let mut docs = self.documents_meta_only(true)?;
        let prov = self
            .setting(PROVENANCE_KEY)?
            .and_then(|v| serde_json::from_value(v).ok());
        let mut refs: Vec<&mut Document> = docs.iter_mut().map(|d| &mut d.doc).collect();
        crate::storage_docs::attribute_storage(&mut refs, &prov.unwrap_or_default());
        self.apply_key_aliases(&mut docs)?;
        Ok(docs)
    }

    /// Lightweight document names for a list of ids (avoids loading every document blob).
    pub fn doc_names_by_ids(&self, ids: &[u64]) -> Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let list = in_list(ids);
        let sql = format!("SELECT id, name, url FROM documents WHERE id IN ({list})");
        let mut st = self.conn().prepare(&sql)?;
        let map: BTreeMap<u64, String> = st
            .query_map([], |r| {
                let id = r.get::<_, i64>(0)? as u64;
                let name: String = r.get(1)?;
                let url: Option<String> = r.get(2)?;
                Ok((
                    id,
                    if name.is_empty() {
                        url.unwrap_or_default()
                    } else {
                        name
                    },
                ))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        Ok(ids.iter().filter_map(|id| map.get(id).cloned()).collect())
    }

    /// Cheap revision stamp that changes whenever project metadata, scope, settings, documents,
    /// entities, findings, infra or scans change (including in-place updates).
    pub fn cache_token(&self) -> Result<String> {
        let pupd: String = self.conn().query_row(
            "SELECT COALESCE(updated_at, '') FROM project LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        let sc_len: i64 = self.conn().query_row(
            "SELECT COALESCE(SUM(LENGTH(json)), 0) FROM scope",
            [],
            |r| r.get(0),
        )?;
        let (st_c, st_len): (i64, i64) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(value_json)), 0) FROM settings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (dc, dmax, ddel, dlen): (i64, i64, i64, i64) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(MAX(id), 0), COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0), COALESCE(SUM(COALESCE(LENGTH(metadata_json), 0) + COALESCE(LENGTH(status), 0) + COALESCE(LENGTH(error), 0)), 0) FROM documents",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let eupd: String = self.conn().query_row(
            "SELECT COALESCE(MAX(updated_at), '') FROM entities",
            [],
            |r| r.get(0),
        )?;
        let (fc, fupd): (i64, String) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(MAX(updated_at), '') FROM findings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (ic, ilen): (i64, i64) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(json)), 0) FROM infra",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let sc: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))?;
        // Sizes miss an in-place edit of the same length: the write counters do not. Rows changed
        // through this connection, and commits of other connections (`data_version`); the
        // connection's open time keeps a reopened database from repeating an old token.
        let own = self.conn().total_changes();
        let other: i64 = self
            .conn()
            .query_row("PRAGMA data_version", [], |r| r.get(0))?;
        Ok(format!(
            "{pupd}:{sc_len}|{st_c}:{st_len}|{dc}:{dmax}:{ddel}:{dlen}|{eupd}|{fc}:{fupd}|{ic}:{ilen}:{sc}|{}:{own}:{other}",
            self.opened_nanos
        ))
    }

    /// Bulk-updates the status of all non-retired findings matching `rule` (optionally
    /// restricted to `hash_ids`). Returns the hash ids whose status changed.
    pub fn finding_bulk_triage(
        &self,
        rule: &str,
        status: &str,
        hash_ids: Option<&[u64]>,
    ) -> Result<Vec<u64>> {
        let rule = rule.trim();
        if rule.is_empty() {
            return Ok(Vec::new());
        }
        let s = parse_finding_status(status)?;
        let st_str = fstatus_str(s);
        let hidden = self.findings_of_deleted_docs()?;
        let mut st = self.conn().prepare(&format!(
            "SELECT id, status, data_json FROM findings WHERE NOT ({})",
            RETIRED
        ))?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(st);

        let mut changed = Vec::new();
        for (fid, cur_st, data_json) in rows {
            if hidden.contains(&fid) {
                continue;
            }
            if let Some(filter) = hash_ids {
                if !filter.contains(&fid) {
                    continue;
                }
            }
            let Ok(f) = serde_json::from_str::<Finding>(&data_json) else {
                continue;
            };
            if f.provenance.rule == rule && cur_st != st_str {
                changed.push(fid);
            }
        }
        if changed.is_empty() {
            return Ok(changed);
        }
        let now = self.now();
        let tx = self.conn().unchecked_transaction()?;
        for fid in &changed {
            tx.execute(
                "UPDATE findings SET status = ?2, updated_at = ?3 WHERE id = ?1",
                params![*fid as i64, st_str, now],
            )?;
        }
        tx.commit()?;
        changed.sort_unstable();
        Ok(changed)
    }

    /// True for a built-in reference case: marked on import, or (older cases) holding documents
    /// imported from the reference archive.
    pub fn is_reference_case(&self) -> Result<bool> {
        if self.setting(REFERENCE_CASE_KEY)?.and_then(|v| v.as_bool()) == Some(true) {
            return Ok(true);
        }
        Ok(self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM documents WHERE source = ?1)",
            [format!("zip:{REFERENCE_CASE_ARCHIVE}")],
            |r| r.get(0),
        )?)
    }

    /// Returns the summary used by `project_list`.
    pub fn summary(&self) -> Result<ProjectSummary> {
        let info = self.info()?;
        let scans = self.scans()?;
        let findings = self.findings()?;
        let docs: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM documents WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        let last = scans.last();
        let live = findings
            .iter()
            .filter(|f| {
                !matches!(
                    f.status,
                    FindingStatus::FalsePositive | FindingStatus::Fixed
                )
            })
            .count();
        Ok(ProjectSummary {
            id: info.id,
            name: info.name,
            client: info.client,
            created_at: info.created_at,
            archived: info.archived,
            last_scan_at: last.map(|s| s.finished_at.clone().unwrap_or(s.started_at.clone())),
            last_profile: last.map(|s| s.profile.clone()),
            scans: scans.len() as u32,
            docs: docs as u32,
            findings: live as u32,
            risk: foca_analysis::findings::risk(&findings, !scans.is_empty() || docs > 0).score,
            scanning: scans.iter().any(|s| s.status == "running"),
            progress: 0,
            reference: self.is_reference_case()?,
        })
    }
}
