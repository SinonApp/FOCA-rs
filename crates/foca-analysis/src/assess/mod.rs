//! Assessment: finding rules and drafts, document forensics, infrastructure rules, standards
//! mapping, playbooks and attack paths.

pub mod attack_paths;
pub(crate) mod draft;
pub mod findings;
pub mod forensic;
mod grouped;
pub use grouped::merge_docx_pdf_findings;
pub mod guides;
pub mod infra;
mod people_text;
pub mod playbooks;
pub mod policy;
pub mod portmerge;
pub mod standards;
