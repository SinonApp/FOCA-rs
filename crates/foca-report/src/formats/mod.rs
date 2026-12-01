//! Format writers: each turns the prepared report context into one output format.

pub mod docx;
pub(crate) mod html;
pub mod logo;
pub(crate) mod md;
pub mod sarif;
pub mod stix;
pub(crate) mod tabular;
