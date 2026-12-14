//! Adversarial & deterministic fuzz-style stress tests for 2.0.0-beta.5 parsers:
//! GeoJSON, STEP/IFC, HAR, SQLite 3, MS Access (.mdb/.accdb), BitTorrent, AVIF, JXL,
//! OLE2 `\x05DigitalSignature`, and PDF `/EmbeddedFiles`.
//! Verifies 0 panics, bounded memory/time on oversized/deeply-nested inputs, and clean errors on
//! truncated or mutated byte streams.

use std::io::{Cursor, Write};
use std::time::{Duration, Instant};

use foca_meta::{extract, Limits};

fn fuzz_mutations(seed_bytes: &[u8], name: &str, rounds: usize) {
    let lim = Limits::default();
    // 1. Truncated prefixes
    for len in [0usize, 1, 2, 4, 8, 16, 32, seed_bytes.len() / 2] {
        let end = len.min(seed_bytes.len());
        let _ = extract(&seed_bytes[..end], Some(name), &lim);
    }
    // 2. Deterministic bit-flip & byte-override mutations
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..rounds {
        let mut buf = seed_bytes.to_vec();
        if !buf.is_empty() {
            for _ in 0..4 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let idx = (rng as usize) % buf.len();
                buf[idx] ^= (rng >> 8) as u8 | 1;
            }
        }
        let _ = extract(&buf, Some(name), &lim);
    }
}

#[test]
fn beta5_parsers_survive_truncation_and_mutations() {
    let geojson = br#"{"type":"FeatureCollection","crs":{"type":"name","properties":{"name":"EPSG:4326"}},"features":[{"type":"Feature","properties":{"author":"Alice"},"geometry":{"type":"Point","coordinates":[30,50]}}]}"#;
    fuzz_mutations(geojson, "map.geojson", 60);

    let step = b"ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION(('Model'),'2;1');\nFILE_NAME('C:\\\\Users\\\\dev\\\\part.stp','2025-01-01',('Author'),('Org'),'PreProc','Origin','Auth');\nFILE_SCHEMA(('AP214'));\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n";
    fuzz_mutations(step, "part.stp", 60);

    let ifc = b"ISO-10303-21;\nHEADER;\nFILE_NAME('/home/bim/building.ifc','2025-01-01',('Architect'),('Studio'),'','Revit','');\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n";
    fuzz_mutations(ifc, "building.ifc", 60);

    let har = br#"{"log":{"version":"1.2","creator":{"name":"Chrome","version":"120"},"entries":[{"request":{"url":"https://user:pass@api.example.com/v1","headers":[{"name":"Authorization","value":"Bearer tok123"}]}}]}}"#;
    fuzz_mutations(har, "trace.har", 60);

    let mut sqlite = b"SQLite format 3\0".to_vec();
    sqlite.resize(100, 0);
    sqlite.extend_from_slice(b"CREATE TABLE users(id INT, email TEXT);");
    fuzz_mutations(&sqlite, "data.sqlite", 60);

    let mut mdb = vec![0u8; 128];
    mdb[..20].copy_from_slice(b"\x00\x01\x00\x00Standard Jet DB\x00");
    fuzz_mutations(&mdb, "legacy.mdb", 60);

    let mut accdb = vec![0u8; 128];
    accdb[..20].copy_from_slice(b"\x00\x01\x00\x00Standard ACE DB\x00");
    fuzz_mutations(&accdb, "modern.accdb", 60);

    let torrent = b"d8:announce24:http://tracker.local/ann10:created by13:qBittorrent/413:creation datei1700000000e4:infod4:name8:test.isoe";
    fuzz_mutations(torrent, "dist.torrent", 60);

    let avif = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1miaf\x00\x00\x00\x08meta";
    fuzz_mutations(avif, "photo.avif", 60);

    let jxl = b"\x00\x00\x00\x0cJXL \x0d\x0a\x87\x0a\x00\x00\x00\x14ftypjxl ";
    fuzz_mutations(jxl, "photo.jxl", 60);

    // OLE2 with \x05DigitalSignature
    let mut ole_buf = Cursor::new(Vec::new());
    {
        let mut cf = cfb::CompoundFile::create(&mut ole_buf).unwrap();
        cf.create_stream("WordDocument")
            .unwrap()
            .write_all(&[0u8; 32])
            .unwrap();
        cf.create_stream("\u{5}DigitalSignature")
            .unwrap()
            .write_all(&[0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48])
            .unwrap();
        cf.flush().unwrap();
    }
    fuzz_mutations(&ole_buf.into_inner(), "signed.doc", 40);

    // PDF with /Filespec /EF
    let pdf = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Names<</EmbeddedFiles<</Names[(a.txt)2 0 R]>>>>>>endobj\n2 0 obj<</Type/Filespec/UF(a.txt)/EF<</F 3 0 R>>>>endobj\n3 0 obj<</Type/EmbeddedFile/Length 5>>stream\nhello\nendstream\nendobj\n%%EOF\n";
    fuzz_mutations(pdf, "embedded.pdf", 40);
}

#[test]
fn beta5_parsers_enforce_oversized_and_deep_limits_fast() {
    let lim = Limits::default();
    let t0 = Instant::now();

    // >16 MiB HAR must be rejected/skipped fast without OOM
    let mut big_har = Vec::with_capacity(17 * 1024 * 1024);
    big_har.extend_from_slice(br#"{"log":{"version":"1.2","entries":[]},"pad":""#);
    big_har.resize(17 * 1024 * 1024, b'a');
    big_har.extend_from_slice(br#""}"#);
    let _ = extract(&big_har, Some("huge.har"), &lim);

    // Deeply nested GeoJSON
    let mut deep_geo = String::new();
    for _ in 0..2000 {
        deep_geo.push_str(r#"{"a":"#);
    }
    deep_geo.push('1');
    for _ in 0..2000 {
        deep_geo.push('}');
    }
    let _ = extract(deep_geo.as_bytes(), Some("deep.geojson"), &lim);

    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "oversized/deep stress took {:?}",
        t0.elapsed()
    );
}
