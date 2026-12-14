//! X.509 certificates and PEM key/certificate bundles (`.pem`, `.crt`, `.cer`, `.der`).

use foca_core::{DocFormat, Metadata, PersonRole};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::formats::signature::{base64, cert_info};
use crate::util::{decode_text, truncate};
use crate::MetaError;

const MAX_PEM_CERTS: usize = 16;

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";

/// Returns `true` when the text head begins with a PEM certificate or key header.
pub(crate) fn is_pem_cert_or_key(head: &str) -> bool {
    [
        PEM_CERT_BEGIN,
        "-----BEGIN X509 CERTIFICATE-----",
        "-----BEGIN TRUSTED CERTIFICATE-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN PUBLIC KEY-----",
    ]
    .iter()
    .any(|m| head.contains(m))
}

/// Returns `true` when `b` is a DER-encoded X.509 certificate.
pub(crate) fn is_der_cert(b: &[u8]) -> bool {
    b.len() >= 32 && b.len() <= (1 << 20) && b[0] == 0x30 && X509Certificate::from_der(b).is_ok()
}

pub(crate) fn extract(b: &[u8]) -> Result<Metadata, MetaError> {
    crate::guard("cert", || extract_inner(b))
}

fn extract_inner(b: &[u8]) -> Result<Metadata, MetaError> {
    let mut meta = Metadata::new(DocFormat::Cert);
    let txt = decode_text(b);
    if is_pem_cert_or_key(&txt) {
        if has_private_key(&txt) {
            meta.fields.insert("cert:private_key".into(), "true".into());
            meta.warnings.push("PEM file contains a private key".into());
        }
        let mut count = 0u64;
        for der in pem_cert_blocks(&txt) {
            if apply_der(&mut meta, &der, count == 0) {
                count += 1;
            }
        }
        if count > 0 {
            meta.stats.insert("certificates".into(), count);
        }
        return Ok(meta);
    }

    if apply_der(&mut meta, b, true) {
        meta.stats.insert("certificates".into(), 1);
        return Ok(meta);
    }
    Err(MetaError::malformed(
        "cert",
        "unrecognized certificate or key",
    ))
}

pub(crate) fn text(b: &[u8]) -> String {
    let txt = decode_text(b);
    if is_pem_cert_or_key(&txt) {
        return txt;
    }
    extract_inner(b)
        .map(|m| crate::metadata_text(&m))
        .unwrap_or_default()
}

fn has_private_key(txt: &str) -> bool {
    [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    ]
    .iter()
    .any(|m| txt.contains(m))
}

fn pem_cert_blocks(txt: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = txt;
    while out.len() < MAX_PEM_CERTS {
        let Some(start) = rest.find(PEM_CERT_BEGIN) else {
            break;
        };
        let after = &rest[start + PEM_CERT_BEGIN.len()..];
        let Some(end) = after.find(PEM_CERT_END) else {
            break;
        };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Some(der) = base64(&body) {
            out.push(der);
        }
        rest = &after[end + PEM_CERT_END.len()..];
    }
    out
}

fn apply_der(meta: &mut Metadata, der: &[u8], primary: bool) -> bool {
    let Some(info) = cert_info(der) else {
        return false;
    };
    if let Some(cn) = info.common_name.as_deref() {
        meta.add_person(cn, PersonRole::Other, "cert:subject");
    }
    if let Some(email) = info.email.as_deref() {
        Metadata::add_unique(&mut meta.emails, email);
    }
    if let Ok((_, cert)) = X509Certificate::from_der(der) {
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            let mut sans = Vec::new();
            for name in &san.value.general_names {
                match name {
                    GeneralName::DNSName(d) => sans.push((*d).to_string()),
                    GeneralName::RFC822Name(e) => {
                        Metadata::add_unique(&mut meta.emails, e);
                        sans.push((*e).to_string());
                    }
                    GeneralName::IPAddress(ip) => {
                        if let Ok(arr) = <[u8; 4]>::try_from(*ip) {
                            sans.push(std::net::Ipv4Addr::from(arr).to_string());
                        } else if let Ok(arr) = <[u8; 16]>::try_from(*ip) {
                            sans.push(std::net::Ipv6Addr::from(arr).to_string());
                        }
                    }
                    _ => {}
                }
            }
            if primary && !sans.is_empty() {
                meta.fields
                    .insert("cert:sans".into(), truncate(&sans.join(", "), 2048));
            }
        }
    }

    if primary {
        if meta.title.is_none() {
            meta.title = info.common_name.clone();
        }
        if meta.company.is_none() {
            meta.company = info.organization.clone();
        }
        if meta.author.is_none() {
            meta.author = info.issuer_cn.clone();
        }
        if meta.created.is_none() {
            meta.created = info.not_before.clone();
        }
        if !info.subject.is_empty() {
            meta.fields
                .insert("cert:subject".into(), truncate(&info.subject, 1024));
        }
        if !info.issuer.is_empty() {
            meta.fields
                .insert("cert:issuer".into(), truncate(&info.issuer, 1024));
        }
        if !info.serial.is_empty() {
            meta.fields
                .insert("cert:serial".into(), truncate(&info.serial, 128));
        }
        if let Some(nb) = info.not_before {
            meta.fields.insert("cert:not_before".into(), nb);
        }
        if let Some(na) = info.not_after {
            meta.fields.insert("cert:not_after".into(), na);
        }
        let fp: String = Sha256::digest(der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        meta.fields.insert("cert:sha256".into(), fp);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_private_key_pem() {
        let pem = b"-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=\n-----END PRIVATE KEY-----\n";
        let m = crate::extract(pem, Some("server.key"), &crate::Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::Cert);
        assert_eq!(
            m.fields.get("cert:private_key").map(String::as_str),
            Some("true")
        );
        assert!(!m.warnings.is_empty());
        let t = crate::text(pem, &crate::Limits::default()).unwrap();
        assert!(t.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn rejects_corrupt_der() {
        assert!(extract(&[0x30, 0x03, 0x01, 0x02, 0x03]).is_err());
    }
}
