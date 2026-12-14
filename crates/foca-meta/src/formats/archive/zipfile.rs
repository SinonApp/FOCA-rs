//! Plain ZIP archives: entry list, timestamps, archive comment, suspicious (Zip-Slip) entry
//! names and recursive parsing of members through [`Ctx::extract_child`] under the shared
//! decompression budget.
//!
//! Nothing is ever written to disk: members are decompressed into memory and identified by the
//! entry name only as a label.

use foca_core::{Attachment, DocFormat, Metadata, SignatureKind};

use crate::formats::signature::{apply_signers, from_cms, parse_cms, xmldsig};
use crate::util::{clean_str, decode_text, truncate};
use crate::zipx::SafeZip;
use crate::{Ctx, MetaError, MAX_CHILDREN};

/// Maximum number of listed archive entries.
const MAX_LISTED: usize = 1000;

/// Returns `true` for entry names that would escape an extraction directory.
pub(crate) fn is_unsafe_name(name: &str) -> bool {
    let n = name.replace('\\', "/");
    let b = n.as_bytes();
    n.starts_with('/')
        || (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic())
        || n.split('/').any(|c| c == "..")
        || n.contains('\0')
}

/// Formats a DOS date/time as ISO 8601 without an offset.
fn dos_time(dt: zip::DateTime) -> Option<String> {
    if !dt.is_valid() || dt.year() < 1981 {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

pub fn extract(bytes: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    let mut z = SafeZip::open(bytes, ctx.max_entries())?;
    let mut meta = Metadata::new(DocFormat::Zip);
    if let Some(c) = clean_str(&decode_text(z.comment())) {
        meta.description = Some(truncate(&c, 2048));
    }
    let names: Vec<String> = z.names().to_vec();
    let (mut files, mut dirs, mut total, mut encrypted) = (0u64, 0u64, 0u64, 0u64);
    let mut unsafe_names = Vec::new();
    let mut times: Vec<String> = Vec::new();
    let mut has_macos_marker = false;
    for n in &names {
        let info = z.info(n);
        if n.starts_with("__MACOSX/") || n.ends_with("/.DS_Store") || n == ".DS_Store" {
            has_macos_marker = true;
        }
        if is_unsafe_name(n) {
            unsafe_names.push(truncate(n, 256));
        }
        if n.ends_with('/') {
            dirs += 1;
            continue;
        }
        files += 1;
        let Some(info) = info else { continue };
        total = total.saturating_add(info.size);
        if info.encrypted {
            encrypted += 1;
        }
        if let Some(t) = info.modified.and_then(dos_time) {
            times.push(t);
        }
        if meta.attachments.len() < MAX_LISTED {
            meta.attachments.push(Attachment {
                name: truncate(n, 512),
                size: Some(info.size),
                mime: None,
            });
        }
    }
    meta.stats.insert("files".into(), files);
    if dirs > 0 {
        meta.stats.insert("dirs".into(), dirs);
    }
    meta.stats.insert("uncompressed_bytes".into(), total);
    if encrypted > 0 {
        meta.encrypted = true;
        meta.stats.insert("encrypted_entries".into(), encrypted);
    }
    times.sort();
    meta.created = times.first().cloned();
    meta.modified = times.last().cloned();
    crate::formats::archive::zipcd::apply(&mut meta, bytes, ctx.max_entries());
    if has_macos_marker {
        meta.os.get_or_insert_with(|| "macOS".into());
    }
    if !unsafe_names.is_empty() {
        meta.warnings.push(format!(
            "ZIP: {} entries with path traversal names",
            unsafe_names.len()
        ));
        meta.fields.insert(
            "zip:unsafe_names".into(),
            truncate(&unsafe_names.join("; "), 2048),
        );
    }
    apply_asic(&mut meta, &mut z, &names, ctx)?;
    if !ctx.can_descend() {
        return Ok(meta);
    }
    for n in &names {
        if n.ends_with('/') || meta.embedded.len() >= MAX_CHILDREN {
            continue;
        }
        let short = n.rsplit(['/', '\\']).next().unwrap_or(n);
        // a single oversized member (a video, a disk image) is skipped instead of failing the
        // whole archive; a forged declared size is still caught by `SafeZip::read`
        if let Some(size) = z.info(n).map(|i| i.size) {
            if size > ctx.remaining() || size > ctx.max_file() {
                meta.warnings.push(format!(
                    "{}: {size} bytes exceed the decompression budget, skipped",
                    truncate(n, 128)
                ));
                continue;
            }
        }
        let Some(b) = z.read(n, ctx)? else { continue };
        ctx.attach_child(&mut meta, &b, short, n)?;
    }
    Ok(meta)
}

fn is_asic_xml(lower: &str) -> bool {
    lower.starts_with("meta-inf/signatures") && lower.ends_with(".xml")
}

fn is_asic_p7s(lower: &str) -> bool {
    lower.starts_with("meta-inf/") && lower.ends_with(".p7s")
}

fn apply_asic(
    meta: &mut Metadata,
    z: &mut SafeZip<'_>,
    names: &[String],
    ctx: &Ctx,
) -> Result<(), MetaError> {
    let mut asic_type = if names.iter().any(|n| n == "mimetype") {
        z.read_prefix("mimetype", 200, ctx)?.and_then(|b| {
            match std::str::from_utf8(&b).ok()?.trim() {
                "application/vnd.etsi.asic-e+zip" => Some("ASiC-E"),
                "application/vnd.etsi.asic-s+zip" => Some("ASiC-S"),
                _ => None,
            }
        })
    } else {
        None
    };

    let sig_entries: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            is_asic_xml(&l) || is_asic_p7s(&l)
        })
        .collect();

    if asic_type.is_none() && !sig_entries.is_empty() {
        let has_xml = sig_entries
            .iter()
            .any(|n| is_asic_xml(&n.to_ascii_lowercase()));
        asic_type = Some(if has_xml { "ASiC-E" } else { "ASiC-S" });
    }
    let Some(kind) = asic_type else {
        return Ok(());
    };
    meta.fields.insert("asic:type".into(), kind.into());

    for n in sig_entries {
        if meta.signatures.len() >= 16 {
            break;
        }
        let Some(b) = z.read(n, ctx)? else { continue };
        let l = n.to_ascii_lowercase();
        if is_asic_p7s(&l) {
            if let Some(cms) = parse_cms(&b) {
                meta.signatures.push(from_cms(SignatureKind::Cms, n, &cms));
            }
            continue;
        }
        if let Ok(xml) = std::str::from_utf8(&b) {
            if let Ok(root) = crate::xml::parse(xml, ctx.max_xml_depth(), ctx.max_xml_nodes()) {
                let sig_els = root.descendants("Signature");
                if sig_els.is_empty() {
                    if let Some(s) = xmldsig(&root, n) {
                        meta.signatures.push(s);
                    }
                } else {
                    for el in sig_els.into_iter().take(16) {
                        if let Some(s) = xmldsig(el, n) {
                            meta.signatures.push(s);
                        }
                    }
                }
            }
        }
    }
    if !meta.signatures.is_empty() {
        apply_signers(meta, "asic:signature");
    }
    Ok(())
}

/// Calls `f(name, bytes)` for every file member of a ZIP archive, in archive order, under the
/// limits (entry count, shared decompression budget, `max_file` per member). Directory entries,
/// encrypted and corrupt members are skipped. Entry names are labels only: callers must never
/// use them as file-system paths.
///
/// # Errors
///
/// Returns [`MetaError`] if the archive cannot be opened or a limit is exceeded.
pub fn for_each_zip_member(
    bytes: &[u8],
    limits: &crate::Limits,
    mut f: impl FnMut(&str, &[u8]),
) -> Result<(), MetaError> {
    crate::check_size(bytes, limits)?;
    let budget = std::cell::Cell::new(limits.max_unzipped_total);
    let ctx = Ctx::standalone(limits, &budget);
    crate::guard("zip", || {
        let mut z = SafeZip::open(bytes, limits.max_entries)?;
        let names: Vec<String> = z.names().to_vec();
        for n in &names {
            if n.ends_with('/') {
                continue;
            }
            if z.info(n).is_some_and(|i| i.size > limits.max_file) {
                continue;
            }
            if let Some(b) = z.read(n, &ctx)? {
                f(n, &b);
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opt = SimpleFileOptions::default();
            for (name, data) in entries {
                w.start_file(*name, opt).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf
    }

    #[test]
    fn unsafe_names() {
        for n in ["../x", "a/../../b", "/etc/passwd", "C:\\x", "a\\..\\b"] {
            assert!(is_unsafe_name(n), "{n}");
        }
        for n in ["a/b.txt", "..a/b", "x..y"] {
            assert!(!is_unsafe_name(n), "{n}");
        }
    }

    #[test]
    fn asic_e_container_and_xades_signature() {
        let sig_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#">
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo>
      <ds:Reference><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></ds:Reference>
    </ds:SignedInfo>
    <ds:Object><xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#">
      <xades:SignedProperties><xades:SignedSignatureProperties>
        <xades:SigningTime>2026-11-28T10:00:00Z</xades:SigningTime>
      </xades:SignedSignatureProperties></xades:SignedProperties>
    </xades:QualifyingProperties></ds:Object>
  </ds:Signature>
</asic:XAdESSignatures>"#;
        let bytes = make_zip(&[
            ("mimetype", b"application/vnd.etsi.asic-e+zip"),
            ("doc.txt", b"Signed payload\ncontact: alice@example.org\n"),
            ("META-INF/signatures.xml", sig_xml),
        ]);
        let m = crate::extract(&bytes, Some("bundle.asice"), &crate::Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::Zip);
        assert_eq!(
            m.fields.get("asic:type").map(String::as_str),
            Some("ASiC-E")
        );
        assert_eq!(m.signatures.len(), 1);
        assert_eq!(
            m.signatures[0].signing_time.as_deref(),
            Some("2026-11-28T10:00:00Z")
        );
        assert_eq!(m.embedded.len(), 1);
        assert_eq!(m.embedded[0].name, "doc.txt");
    }

    #[test]
    fn zip_recurses_into_config_and_text_children() {
        let bytes = make_zip(&[
            (
                "app/.env",
                b"API_URL=https://api.example.org\nADMIN_EMAIL=ops@example.org\n",
            ),
            ("notes.txt", b"Internal note for bob@example.org\n"),
        ]);
        let m = crate::extract(&bytes, Some("bundle.zip"), &crate::Limits::default()).unwrap();
        assert_eq!(m.embedded.len(), 2);
        assert!(m
            .embedded
            .iter()
            .all(|e| e.metadata.format == DocFormat::Txt));
        assert!(m.embedded.iter().all(|e| e
            .metadata
            .fields
            .get("text:encoding")
            .map(String::as_str)
            == Some("UTF-8")));
        let env = m.embedded.iter().find(|e| e.name == "app/.env").unwrap();
        assert_eq!(env.metadata.stats.get("lines").copied(), Some(2));
    }
}
