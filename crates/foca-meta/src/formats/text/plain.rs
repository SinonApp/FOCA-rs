//! Plain text files (`.txt`, `.csv`, `.tsv`, `.log`), chosen by name once the content looks
//! like text. The encoding is detected (UTF-8 and UTF-16 byte order marks, UTF-16 without a
//! mark, valid UTF-8, else Windows-1251 or Windows-1252 by how high bytes group) so that
//! the text rules (PII, e-mails, phones, paths, secrets) see readable text. Only the first
//! [`MAX_TEXT`] bytes are decoded.

use foca_core::{DocFormat, Metadata};

use crate::util::{decode_codepage, utf16be, utf16le};

/// File name extensions parsed as plain text.
pub(crate) const EXTENSIONS: [&str; 11] = [
    "txt", "csv", "tsv", "log", "env", "json", "sql", "yml", "yaml", "ini", "conf",
];

/// Bytes of a text file decoded.
const MAX_TEXT: usize = 16 << 20;

/// Decodes text and names the encoding that was used.
pub(crate) fn decode(b: &[u8]) -> (String, &'static str) {
    let b = &b[..b.len().min(MAX_TEXT)];
    if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return (utf8_prefix(rest), "UTF-8");
    }
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE]) {
        return (utf16le(rest), "UTF-16LE");
    }
    if let Some(rest) = b.strip_prefix(&[0xFE, 0xFF]) {
        return (utf16be(rest), "UTF-16BE");
    }
    match utf16_without_bom(b) {
        Some(true) => return (utf16le(b), "UTF-16LE"),
        Some(false) => return (utf16be(b), "UTF-16BE"),
        None => {}
    }
    match std::str::from_utf8(b) {
        Ok(s) => (s.to_string(), "UTF-8"),
        // a character cut by the size cap is not an encoding error
        Err(e) if e.error_len().is_none() => (utf8_prefix(b), "UTF-8"),
        Err(_) => {
            // Cyrillic words in Windows-1251 are runs of high bytes; Western text in
            // Windows-1252 has single accented letters between ASCII ones
            let high = |i: usize| b.get(i).is_some_and(|&c| c >= 0x80);
            let (mut all, mut in_runs) = (0usize, 0usize);
            for i in (0..b.len()).filter(|&i| high(i)) {
                all += 1;
                in_runs += usize::from((i > 0 && high(i - 1)) || high(i + 1));
            }
            if in_runs * 2 > all {
                (decode_codepage(b, 1251), "windows-1251")
            } else {
                (decode_codepage(b, 1252), "windows-1252")
            }
        }
    }
}

/// Byte order of UTF-16 text without a byte order mark (`true` for little endian). Text in
/// one script has at most two high byte values (zero for ASCII and the script block, such as
/// 0x04 for Cyrillic), while its low bytes vary and are rarely zero.
pub(crate) fn utf16_without_bom(b: &[u8]) -> Option<bool> {
    if b.len() < 8 {
        return None;
    }
    let n = b.len().min(4096) / 2;
    let counts = |off: usize| {
        let mut c = [0usize; 256];
        for i in 0..n {
            c[usize::from(b[i * 2 + off])] += 1;
        }
        c
    };
    let (even, odd) = (counts(0), counts(1));
    let top2 = |c: &[usize; 256]| {
        let mut v = c.to_vec();
        v.sort_unstable_by(|x, y| y.cmp(x));
        v[0] + v[1]
    };
    let varied = |c: &[usize; 256]| c[0] * 10 < n && c.iter().filter(|&&k| k > 0).count() >= 8;
    if top2(&odd) * 10 >= n * 9 && odd[0] > 0 && varied(&even) {
        Some(true)
    } else if top2(&even) * 10 >= n * 9 && even[0] > 0 && varied(&odd) {
        Some(false)
    } else {
        None
    }
}

/// UTF-8 up to the last complete character.
fn utf8_prefix(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(e) if e.error_len().is_none() => {
            String::from_utf8_lossy(&b[..e.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(b).into_owned(),
    }
}

/// Metadata of a text file: the encoding, line and character counts.
pub(crate) fn extract(b: &[u8]) -> Metadata {
    let (text, enc) = decode(b);
    let mut meta = Metadata::new(DocFormat::Txt);
    meta.fields.insert("text:encoding".into(), enc.into());
    if b.len() > MAX_TEXT {
        meta.warnings.push(format!(
            "текст: прочитаны первые {} МБ из {}",
            MAX_TEXT >> 20,
            b.len()
        ));
    }
    meta.stats
        .insert("lines".into(), text.lines().count() as u64);
    meta.stats
        .insert("characters".into(), text.chars().count() as u64);
    meta
}

/// Text of a text file, without a byte order mark.
pub(crate) fn text(b: &[u8]) -> String {
    decode(b).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        let s = "Привіт, Ivan: ivan@example.org";
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend(s.as_bytes());
        assert_eq!(decode(&bom), (s.to_string(), "UTF-8"));
        assert_eq!(decode(s.as_bytes()).1, "UTF-8");
        let mut le = vec![0xFF, 0xFE];
        le.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode(&le), (s.to_string(), "UTF-16LE"));
        let be: Vec<u8> = "plain ascii text"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(decode(&be), ("plain ascii text".to_string(), "UTF-16BE"));
        let nobom: Vec<u8> = "plain ascii text"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode(&nobom).1, "UTF-16LE");
        // "Телефон: +380 44 000 00 00" in Windows-1251
        let cp1251 = b"\xd2\xe5\xeb\xe5\xf4\xee\xed: +380 44 000 00 00";
        assert_eq!(
            decode(cp1251),
            ("Телефон: +380 44 000 00 00".to_string(), "windows-1251")
        );
        // "Café crème, Zürich" in Windows-1252
        let cp1252 = b"Caf\xe9 cr\xe8me, Z\xfcrich";
        assert_eq!(
            decode(cp1252),
            ("Café crème, Zürich".to_string(), "windows-1252")
        );
    }

    #[test]
    fn a_character_cut_at_the_end_is_dropped() {
        let b = "abc д".as_bytes();
        assert_eq!(utf8_prefix(&b[..b.len() - 1]), "abc ");
    }

    #[test]
    fn text_files_by_name() {
        use crate::{extract, text, Limits, MetaError};
        let l = Limits::default();
        let b = b"\xc8\xe2\xe0\xed: ivan@example.org, +380 44 000 00 00\r\n";
        let m = extract(b, Some("contacts.TXT"), &l).unwrap();
        assert_eq!(m.format, DocFormat::Txt);
        assert_eq!(m.fields["text:encoding"], "windows-1251");
        assert!(extract(b"a,b\n1,2\n", Some("data.csv"), &l).is_ok());
        assert!(extract(b"2026-01-01 started\n", Some("app.log"), &l).is_ok());
        // the text needs no name
        assert!(text(b, &l).unwrap().starts_with("Иван: ivan@example.org"));
        // a binary file named .txt is not text, an unnamed one has no signature
        let bin: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        assert!(matches!(
            extract(&bin, Some("x.txt"), &l),
            Err(MetaError::Unsupported(_))
        ));
        assert!(matches!(
            extract(b"just text", None, &l),
            Err(MetaError::Unsupported(_))
        ));
        // Cyrillic UTF-16LE without a byte order mark
        let s = "Звіт за квартал; телефон 044 000 00 00";
        let le: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let m = extract(&le, Some("report.log"), &l).unwrap();
        assert_eq!(m.fields["text:encoding"], "UTF-16LE");
        assert_eq!(text(&le, &l).unwrap(), s);
    }

    #[test]
    fn metadata_counts() {
        let m = extract(b"name;phone\nAnn;+380440000000\n");
        assert_eq!(m.fields["text:encoding"], "UTF-8");
        assert_eq!(m.stats["lines"], 2);
    }
}
