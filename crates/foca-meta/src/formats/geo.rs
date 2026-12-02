//! Geodata: KML, KMZ (zipped KML) and GPX. Coordinates become [`GeoPoint`]s with their source
//! (capped), plus document name, author, creating tool and times.

use foca_core::{DocFormat, GeoPoint, Metadata, PersonRole};

use crate::util::{clean_str, truncate};
use crate::xml::Element;
use crate::zipx::SafeZip;
use crate::{Ctx, MetaError};

const MAX_POINTS: usize = 500;

/// A ZIP with a `.kml` at the root is KMZ.
pub(crate) fn is_kmz(names: &[String]) -> bool {
    names
        .iter()
        .any(|n| !n.contains('/') && n.to_ascii_lowercase().ends_with(".kml"))
}

pub fn extract_kmz(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    let mut z = SafeZip::open(b, ctx.max_entries())?;
    let name = z
        .names()
        .iter()
        .find(|n| n.eq_ignore_ascii_case("doc.kml"))
        .or_else(|| z.names().iter().find(|n| is_kmz(std::slice::from_ref(n))))
        .cloned()
        .ok_or_else(|| MetaError::malformed("kmz", "нет KML"))?;
    let kml = z
        .read(&name, ctx)?
        .ok_or_else(|| MetaError::malformed("kmz", "KML не читается"))?;
    let mut meta = extract_kml(&kml, ctx)?;
    meta.format = DocFormat::Kmz;
    Ok(meta)
}

struct Acc {
    total: u64,
}

impl Acc {
    fn push(&mut self, meta: &mut Metadata, p: GeoPoint) {
        if !(-90.0..=90.0).contains(&p.lat) || !(-180.0..=180.0).contains(&p.lon) {
            return;
        }
        self.total += 1;
        if meta.geo_points.len() < MAX_POINTS {
            meta.geo_points.push(p);
        }
    }
}

pub fn extract_kml(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    let root = crate::xml::parse_bytes(b, ctx.max_xml_depth(), ctx.max_xml_nodes())?;
    let mut meta = Metadata::new(DocFormat::Kml);
    let mut acc = Acc { total: 0 };
    if let Some(doc) = root.child("Document").or(Some(&root)) {
        if let Some(n) = doc.child("name").and_then(Element::text_opt) {
            meta.title = Some(truncate(&n, 512));
        }
        if let Some(d) = doc.child("description").and_then(Element::text_opt) {
            meta.description = Some(truncate(&d, 2048));
        }
    }
    for a in root.descendants("author") {
        if let Some(n) = a.child("name").and_then(Element::text_opt) {
            meta.add_person(&n, PersonRole::Author, "kml:atom:author");
            meta.author.get_or_insert(truncate(&n, 256));
        }
        if let Some(e) = a.child("email").and_then(Element::text_opt) {
            Metadata::add_unique(&mut meta.emails, &e);
        }
    }
    for pm in root.descendants("Placemark") {
        let name = pm
            .child("name")
            .and_then(Element::text_opt)
            .map(|n| truncate(&n, 256));
        let when = pm.descendants("when").first().and_then(|w| w.text_opt());
        for c in pm.descendants("coordinates") {
            for tuple in c.text().split_whitespace().take(MAX_POINTS * 4) {
                let mut it = tuple.split(',').map(|x| x.trim().parse::<f64>());
                if let (Some(Ok(lon)), Some(Ok(lat))) = (it.next(), it.next()) {
                    let alt = it.next().and_then(Result::ok);
                    acc.push(
                        &mut meta,
                        GeoPoint {
                            lat,
                            lon,
                            alt,
                            time: when.clone(),
                            name: name.clone(),
                            source: "kml:coordinates".into(),
                        },
                    );
                }
            }
        }
        for c in pm.descendants("coord") {
            let t = c.text();
            let mut it = t.split_whitespace().map(str::parse::<f64>);
            if let (Some(Ok(lon)), Some(Ok(lat))) = (it.next(), it.next()) {
                acc.push(
                    &mut meta,
                    GeoPoint {
                        lat,
                        lon,
                        alt: it.next().and_then(Result::ok),
                        time: None,
                        name: name.clone(),
                        source: "kml:gx:coord".into(),
                    },
                );
            }
        }
    }
    let mut times: Vec<String> = root
        .descendants("when")
        .into_iter()
        .chain(root.descendants("begin"))
        .filter_map(|w| w.text_opt())
        .take(10_000)
        .collect();
    times.sort();
    meta.created = times.first().cloned();
    meta.modified = times.last().cloned();
    meta.stats.insert("geo_points".into(), acc.total);
    Ok(meta)
}

pub fn extract_gpx(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    let root = crate::xml::parse_bytes(b, ctx.max_xml_depth(), ctx.max_xml_nodes())?;
    let mut meta = Metadata::new(DocFormat::Gpx);
    if let Some(c) = root.attr("creator").and_then(clean_str) {
        Metadata::add_unique(&mut meta.software, &c);
        meta.application = Some(truncate(&c, 256));
    }
    if let Some(v) = root.attr("version") {
        meta.fields.insert("gpx:version".into(), truncate(v, 16));
    }
    if let Some(md) = root.child("metadata") {
        if let Some(n) = md.child("name").and_then(Element::text_opt) {
            meta.title = Some(truncate(&n, 512));
        }
        if let Some(d) = md.child("desc").and_then(Element::text_opt) {
            meta.description = Some(truncate(&d, 2048));
        }
        if let Some(t) = md.child("time").and_then(Element::text_opt) {
            meta.created = Some(truncate(&t, 64));
        }
        if let Some(k) = md.child("keywords").and_then(Element::text_opt) {
            meta.keywords = Some(truncate(&k, 512));
        }
        if let Some(a) = md.child("author") {
            if let Some(n) = a.child("name").and_then(Element::text_opt) {
                meta.add_person(&n, PersonRole::Author, "gpx:author");
                meta.author = Some(truncate(&n, 256));
            }
            if let Some(e) = a.child("email") {
                if let (Some(id), Some(dom)) = (e.attr("id"), e.attr("domain")) {
                    Metadata::add_unique(&mut meta.emails, &format!("{id}@{dom}"));
                }
            }
        }
    }
    let mut acc = Acc { total: 0 };
    let mut times: Vec<String> = Vec::new();
    for el in root.walk() {
        let src = match el.local() {
            "wpt" => "gpx:wpt",
            "trkpt" => "gpx:trkpt",
            "rtept" => "gpx:rtept",
            _ => continue,
        };
        let (Some(lat), Some(lon)) = (
            el.attr("lat").and_then(|v| v.trim().parse::<f64>().ok()),
            el.attr("lon").and_then(|v| v.trim().parse::<f64>().ok()),
        ) else {
            continue;
        };
        let time = el.child("time").and_then(Element::text_opt);
        if let Some(t) = &time {
            if times.len() < 100_000 {
                times.push(t.clone());
            }
        }
        acc.push(
            &mut meta,
            GeoPoint {
                lat,
                lon,
                alt: el
                    .child("ele")
                    .and_then(|e| e.text().trim().parse::<f64>().ok()),
                time,
                name: el
                    .child("name")
                    .and_then(Element::text_opt)
                    .map(|n| truncate(&n, 256)),
                source: src.into(),
            },
        );
    }
    times.sort();
    if meta.created.is_none() {
        meta.created = times.first().cloned();
    }
    meta.modified = times.last().cloned();
    meta.stats.insert("geo_points".into(), acc.total);
    Ok(meta)
}

/// Returns `true` when the head looks like a GeoJSON document (RFC 7946).
pub(crate) fn looks_like_geojson(head: &str) -> bool {
    let t = head.trim_start_matches('\u{feff}').trim_start();
    if !t.starts_with('{') || !t.contains("\"type\"") {
        return false;
    }
    let has_geo_type = t.contains("\"FeatureCollection\"")
        || t.contains("\"Feature\"")
        || t.contains("\"Point\"")
        || t.contains("\"LineString\"")
        || t.contains("\"Polygon\"")
        || t.contains("\"MultiPoint\"")
        || t.contains("\"MultiLineString\"")
        || t.contains("\"MultiPolygon\"")
        || t.contains("\"GeometryCollection\"");
    has_geo_type
        && (t.contains("\"features\"")
            || t.contains("\"coordinates\"")
            || t.contains("\"geometry\""))
}

const MAX_GEOJSON_BYTES: usize = 16 << 20;

fn push_geojson_coords(
    v: &serde_json::Value,
    name: Option<&str>,
    src: &str,
    meta: &mut Metadata,
    acc: &mut Acc,
    depth: usize,
) {
    if depth > 8 || meta.geo_points.len() >= MAX_POINTS {
        return;
    }
    let Some(arr) = v.as_array() else { return };
    if arr.len() >= 2 && arr[0].as_f64().is_some() && arr[1].as_f64().is_some() {
        let (lon, lat) = (
            arr[0].as_f64().unwrap_or(999.0),
            arr[1].as_f64().unwrap_or(999.0),
        );
        if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
            acc.push(
                meta,
                GeoPoint {
                    lat,
                    lon,
                    alt: arr.get(2).and_then(|x| x.as_f64()),
                    time: None,
                    name: name.map(|n| truncate(n, 256)),
                    source: src.into(),
                },
            );
        }
        return;
    }
    for item in arr {
        push_geojson_coords(item, name, src, meta, acc, depth + 1);
        if meta.geo_points.len() >= MAX_POINTS {
            break;
        }
    }
}

/// Extracts metadata and coordinates from a GeoJSON (RFC 7946) file.
pub fn extract_geojson(b: &[u8], _ctx: &Ctx) -> Result<Metadata, MetaError> {
    if b.len() > MAX_GEOJSON_BYTES {
        return Err(MetaError::malformed(
            "geojson",
            "превышает лимит разбора (16 МиБ)",
        ));
    }
    let root: serde_json::Value =
        serde_json::from_slice(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b))
            .map_err(|e| MetaError::malformed("geojson", e))?;
    let mut meta = Metadata::new(DocFormat::GeoJson);
    let mut acc = Acc { total: 0 };
    if let Some(obj) = root.as_object() {
        for (k, target) in [
            ("name", "title"),
            ("title", "title"),
            ("description", "desc"),
            ("author", "author"),
            ("creator", "creator"),
            ("generator", "app"),
        ] {
            if let Some(s) = obj.get(k).and_then(|v| v.as_str()).and_then(clean_str) {
                match target {
                    "title" => {
                        meta.title.get_or_insert(truncate(&s, 512));
                    }
                    "desc" => {
                        meta.description.get_or_insert(truncate(&s, 2048));
                    }
                    "author" => {
                        meta.author.get_or_insert(truncate(&s, 256));
                        meta.add_person(&truncate(&s, 256), PersonRole::Author, "geojson:author");
                    }
                    "creator" | "app" => {
                        meta.application.get_or_insert(truncate(&s, 256));
                    }
                    _ => {}
                }
            }
        }
        if let Some(crs) = obj
            .get("crs")
            .and_then(|c| c.get("properties"))
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
            .and_then(clean_str)
        {
            meta.fields.insert("geo:crs".into(), truncate(&crs, 256));
        }
        if let Some(feats) = obj.get("features").and_then(|v| v.as_array()) {
            meta.stats.insert("features".into(), feats.len() as u64);
            for feat in feats {
                let props = feat.get("properties").and_then(|v| v.as_object());
                let fname = props.and_then(|p| {
                    p.get("name")
                        .or_else(|| p.get("title"))
                        .or_else(|| p.get("NAME"))
                        .and_then(|v| v.as_str())
                        .and_then(clean_str)
                });
                if let Some(p) = props {
                    for ak in ["author", "creator", "owner", "operator"] {
                        if let Some(a) = p.get(ak).and_then(|v| v.as_str()).and_then(clean_str) {
                            if meta.people.len() < 32 {
                                meta.add_person(
                                    &truncate(&a, 256),
                                    PersonRole::Other,
                                    "geojson:property",
                                );
                            }
                        }
                    }
                }
                if let Some(geom) = feat.get("geometry") {
                    if let Some(coords) = geom.get("coordinates") {
                        push_geojson_coords(
                            coords,
                            fname.as_deref(),
                            "geojson",
                            &mut meta,
                            &mut acc,
                            0,
                        );
                    }
                }
            }
        } else if let Some(coords) = obj.get("coordinates") {
            push_geojson_coords(
                coords,
                meta.title.as_deref().map(str::to_string).as_deref(),
                "geojson",
                &mut meta,
                &mut acc,
                0,
            );
        } else if let Some(geom) = obj.get("geometry") {
            if let Some(coords) = geom.get("coordinates") {
                push_geojson_coords(coords, None, "geojson", &mut meta, &mut acc, 0);
            }
        }
    }
    meta.stats.insert("geo_points".into(), acc.total);
    Ok(meta)
}

#[cfg(test)]
mod geojson_tests {
    use super::*;
    use crate::Limits;

    #[test]
    fn geojson_extracts_points_crs_and_author() {
        let data = br#"{"type":"FeatureCollection","name":"Kyiv Sites","author":"Ivan Petrenko","crs":{"type":"name","properties":{"name":"urn:ogc:def:crs:OGC:1.3:CRS84"}},"features":[{"type":"Feature","properties":{"name":"Office"},"geometry":{"type":"Point","coordinates":[30.5234,50.4501,179.0]}}]}"#;
        assert!(looks_like_geojson(std::str::from_utf8(data).unwrap()));
        let m = crate::extract(data, None, &Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::GeoJson);
        assert_eq!(m.title.as_deref(), Some("Kyiv Sites"));
        assert_eq!(m.author.as_deref(), Some("Ivan Petrenko"));
        assert_eq!(m.geo_points.len(), 1);
        assert!((m.geo_points[0].lat - 50.4501).abs() < 1e-4);
        assert!((m.geo_points[0].lon - 30.5234).abs() < 1e-4);
        assert_eq!(
            m.fields.get("geo:crs").map(String::as_str),
            Some("urn:ogc:def:crs:OGC:1.3:CRS84")
        );
    }

    #[test]
    fn geojson_extracts_integer_coordinates() {
        let data = br#"{"type":"Point","coordinates":[30,50]}"#;
        let m = crate::extract(data, None, &Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::GeoJson);
        assert_eq!(m.geo_points.len(), 1);
        assert!((m.geo_points[0].lon - 30.0).abs() < 1e-6);
        assert!((m.geo_points[0].lat - 50.0).abs() < 1e-6);
    }
}
