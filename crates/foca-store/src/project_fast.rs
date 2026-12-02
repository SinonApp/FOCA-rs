//! Fast read-only queries on [`ProjectDb`] used by cached analytics, graph views and playbooks.

use std::collections::BTreeMap;

use foca_core::api::Finding;
use foca_core::Document;
use rusqlite::params;

use crate::live::RETIRED;
use crate::project::{
    fstatus_str, in_list, parse_finding_status, ProjectDb, StoredDoc, PROVENANCE_KEY,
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

    /// Cheap revision stamp that changes whenever documents, entities, findings, infra or scans change.
    pub fn cache_token(&self) -> Result<String> {
        let (dc, dmax, ddel): (i64, i64, i64) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(MAX(id), 0), COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0) FROM documents",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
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
        let ic: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM infra", [], |r| r.get(0))?;
        let sc: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))?;
        Ok(format!("{dc}:{dmax}:{ddel}|{eupd}|{fc}:{fupd}|{ic}:{sc}"))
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
}
