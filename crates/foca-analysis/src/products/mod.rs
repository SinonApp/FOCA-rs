//! Software products: signature detection, version comparison, the CISA KEV catalog and the
//! offline NVD CVE table.

pub mod cve;
pub mod kev;
pub(crate) mod repack;
pub mod software;
pub mod vercmp;
mod verparse;
pub mod vex;
