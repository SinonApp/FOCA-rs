//! Email Intel: public e-mail addresses of an organisation from passive sources beyond the site
//! pages ([`crate::contacts`]), and checks of the found addresses.
//!
//! Sources:
//! - DNS records: SOA `RNAME` (`hostmaster.example.com.` is `hostmaster@example.com`), DMARC
//!   `rua`/`ruf`, TLS-RPT `rua`, CAA `iodef` (`mailto:` values only);
//! - TLS certificates: subject `emailAddress` and SAN `rfc822Name`;
//! - RDAP contacts of the domain (registrant, admin, tech, abuse);
//! - site pages and public JS bundles (Cloudflare `data-cfemail`, `[at]`/`[dot]`, JSON-LD),
//!   merged by the caller from [`crate::contacts::SiteContacts`].
//!
//! Checks ([`probe`]): a published OpenPGP key on a keyserver (VKS `by-email`, third party,
//! `Access::Passive`), a WKD key on the domain's own web server (`Access::TouchesTarget`, only
//! when the caller allows touching the target) and a Gravatar profile (SHA-256 of the address,
//! `?d=404`, third party). Only the existence is recorded; nothing is downloaded or stored.

use foca_net::mail::{Caa, Dmarc, TlsRpt};
use foca_net::{Access, NetClient, NetRequest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::report::contacts::normalize_email;

pub const MODULE: &str = "emailintel";
/// keys.openpgp.org (Verifying Keyserver API).
pub const KEYSERVER: &str = "https://keys.openpgp.org";
pub const GRAVATAR: &str = "https://gravatar.com";
/// Addresses kept per project.
pub const MAX_EMAILS: usize = 200;

/// One address with every source that produced it and the results of the checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntelEmail {
    pub addr: String,
    /// `soa`, `dmarc`, `tlsrpt`, `caa`, `x509`, `rdap`, `mailto`, `text`, `cfemail`,
    /// `obfuscated`, `jsonld`, `js`.
    pub sources: Vec<String>,
    /// A key for the address is published on the keyserver.
    pub pgp: bool,
    /// The domain serves a WKD key for the address.
    pub wkd: bool,
    /// A Gravatar profile exists for the address.
    pub gravatar: bool,
}

/// Addresses found by Email Intel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailIntel {
    pub emails: Vec<IntelEmail>,
}

impl EmailIntel {
    /// Adds an address (normalized; junk and example domains are dropped) with its source.
    pub fn add(&mut self, raw: &str, source: &str) {
        let Some(addr) = normalize_email(raw.trim().trim_start_matches("mailto:")) else {
            return;
        };
        let e = match self.emails.iter().position(|e| e.addr == addr) {
            Some(i) => &mut self.emails[i],
            None if self.emails.len() < MAX_EMAILS => {
                self.emails.push(IntelEmail {
                    addr,
                    ..Default::default()
                });
                self.emails.last_mut().expect("just pushed")
            }
            None => return,
        };
        if !e.sources.iter().any(|s| s == source) {
            e.sources.push(source.to_string());
        }
    }
}

/// The mailbox of an SOA `RNAME`: the first unescaped dot separates the local part
/// (`john\.doe.example.com.` is `john.doe@example.com`).
pub fn soa_rname(rname: &str) -> Option<String> {
    let r = rname.trim().trim_end_matches('.');
    let mut local = String::new();
    let mut chars = r.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                if let Some((_, n)) = chars.next() {
                    local.push(n);
                }
            }
            '.' => {
                let domain = &r[i + 1..];
                return (!local.is_empty() && domain.contains('.'))
                    .then(|| format!("{local}@{domain}"));
            }
            c => local.push(c),
        }
    }
    None
}

/// Addresses of `mailto:` URIs (`mailto:dmarc@example.com!10m`); other schemes are skipped.
pub fn mailto_values(uris: &[String]) -> Vec<String> {
    uris.iter()
        .filter_map(|u| {
            let u = u.trim();
            let rest = u.get(..7).filter(|p| p.eq_ignore_ascii_case("mailto:"))?;
            let addr = &u[rest.len()..];
            let addr = addr.split(['!', '?']).next().unwrap_or(addr).trim();
            addr.contains('@').then(|| addr.to_string())
        })
        .collect()
}

/// Addresses from the domain's DNS records with their source ids.
pub fn from_dns(
    soa_rname_value: Option<&str>,
    dmarc: Option<&Dmarc>,
    tls_rpt: Option<&TlsRpt>,
    caa: &[Caa],
) -> Vec<(String, &'static str)> {
    let mut out: Vec<(String, &'static str)> = Vec::new();
    if let Some(a) = soa_rname_value.and_then(soa_rname) {
        out.push((a, "soa"));
    }
    if let Some(d) = dmarc {
        let all: Vec<String> = d.rua.iter().chain(&d.ruf).cloned().collect();
        out.extend(mailto_values(&all).into_iter().map(|a| (a, "dmarc")));
    }
    if let Some(t) = tls_rpt {
        out.extend(mailto_values(&t.rua).into_iter().map(|a| (a, "tlsrpt")));
    }
    let iodef: Vec<String> = caa
        .iter()
        .filter(|c| c.tag == "iodef")
        .map(|c| c.value.clone())
        .collect();
    out.extend(mailto_values(&iodef).into_iter().map(|a| (a, "caa")));
    out
}

/// SHA-1 (FIPS 180-4), only for the WKD local-part hash the protocol prescribes.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// z-base-32 (the WKD encoding of the hashed local part).
pub fn zbase32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// WKD hash of a local part: z-base-32 of SHA-1 of the lowercased local part.
pub fn wkd_hash(local: &str) -> String {
    zbase32(&sha1(local.to_lowercase().as_bytes()))
}

/// WKD lookup URLs of an address: (advanced `openpgpkey.<domain>`, direct `<domain>`).
pub fn wkd_urls(addr: &str) -> Option<(String, String)> {
    let (local, domain) = addr.trim().split_once('@')?;
    let domain = domain.to_ascii_lowercase();
    let h = wkd_hash(local);
    let l: String = url::form_urlencoded::byte_serialize(local.as_bytes()).collect();
    Some((
        format!("https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{h}?l={l}"),
        format!("https://{domain}/.well-known/openpgpkey/hu/{h}?l={l}"),
    ))
}

/// Gravatar hash of an address: hex SHA-256 of the trimmed lowercased address.
pub fn gravatar_hash(addr: &str) -> String {
    Sha256::digest(addr.trim().to_lowercase().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Options of [`probe`].
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub keyserver: String,
    pub gravatar: String,
    /// Ask the domain's own web server for WKD keys (touches the target: standard profile and up).
    pub wkd: bool,
    /// Origin used instead of `https://<domain>` for the direct WKD URL (tests).
    pub wkd_base: Option<String>,
    /// Addresses checked per run.
    pub max: usize,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        ProbeOptions {
            keyserver: KEYSERVER.into(),
            gravatar: GRAVATAR.into(),
            wkd: false,
            wkd_base: None,
            max: 25,
        }
    }
}

async fn exists(net: &NetClient, url: &str, access: Access) -> Option<bool> {
    let req = NetRequest::get(url, MODULE, access).ok()?.retries(0);
    let r = net.send(req).await.ok()?;
    Some((200..300).contains(&r.status()))
}

/// Checks found addresses: keyserver, Gravatar and (when allowed) WKD. Failed requests leave the
/// flags as they are. Returns the number of requests sent.
pub async fn probe(net: &NetClient, intel: &mut EmailIntel, opt: &ProbeOptions) -> usize {
    let mut sent = 0;
    for e in intel.emails.iter_mut().take(opt.max) {
        let enc: String = url::form_urlencoded::byte_serialize(e.addr.as_bytes()).collect();
        let ks = format!(
            "{}/vks/v1/by-email/{enc}",
            opt.keyserver.trim_end_matches('/')
        );
        sent += 1;
        if let Some(found) = exists(net, &ks, Access::Passive).await {
            e.pgp |= found;
        }
        let gr = format!(
            "{}/avatar/{}?d=404&s=1",
            opt.gravatar.trim_end_matches('/'),
            gravatar_hash(&e.addr)
        );
        sent += 1;
        if let Some(found) = exists(net, &gr, Access::Passive).await {
            e.gravatar |= found;
        }
        if opt.wkd {
            if let Some((_, direct)) = wkd_urls(&e.addr) {
                let url = match &opt.wkd_base {
                    Some(b) => match direct.find("/.well-known/") {
                        Some(i) => format!("{}{}", b.trim_end_matches('/'), &direct[i..]),
                        None => direct,
                    },
                    None => direct,
                };
                sent += 1;
                if let Some(found) = exists(net, &url, Access::TouchesTarget).await {
                    e.wkd |= found;
                }
            }
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn soa_rname_and_mailto() {
        assert_eq!(
            soa_rname("hostmaster.univ.edu.ua.").as_deref(),
            Some("hostmaster@univ.edu.ua")
        );
        assert_eq!(
            soa_rname("john\\.doe.example.com").as_deref(),
            Some("john.doe@example.com")
        );
        assert_eq!(soa_rname("localhost."), None);
        assert_eq!(
            mailto_values(&s(&[
                "mailto:dmarc@univ.edu.ua!10m",
                "https://x/rpt",
                "MAILTO:a@b.ua"
            ])),
            vec!["dmarc@univ.edu.ua", "a@b.ua"]
        );
    }

    #[test]
    fn dns_sources() {
        let dmarc = foca_net::mail::parse_dmarc(
            "v=DMARC1; p=none; rua=mailto:dm@univ.edu.ua; ruf=mailto:f@univ.edu.ua",
        )
        .unwrap();
        let rpt = foca_net::mail::parse_tls_rpt("v=TLSRPTv1; rua=mailto:tls@univ.edu.ua").unwrap();
        let caa = vec![
            foca_net::mail::parse_caa("0 iodef \"mailto:sec@univ.edu.ua\"").unwrap(),
            foca_net::mail::parse_caa("0 issue \"letsencrypt.org\"").unwrap(),
        ];
        let got = from_dns(Some("admin.univ.edu.ua."), Some(&dmarc), Some(&rpt), &caa);
        assert_eq!(
            got,
            vec![
                ("admin@univ.edu.ua".to_string(), "soa"),
                ("dm@univ.edu.ua".to_string(), "dmarc"),
                ("f@univ.edu.ua".to_string(), "dmarc"),
                ("tls@univ.edu.ua".to_string(), "tlsrpt"),
                ("sec@univ.edu.ua".to_string(), "caa"),
            ]
        );
        let mut intel = EmailIntel::default();
        for (a, src) in &got {
            intel.add(a, src);
        }
        intel.add("mailto:DM@univ.edu.ua", "rdap");
        intel.add("not an address", "rdap");
        assert_eq!(intel.emails.len(), 5);
        assert_eq!(intel.emails[1].sources, vec!["dmarc", "rdap"]);
    }

    #[test]
    fn hashes() {
        // FIPS 180 test vector and the WKD draft example (`Joe.Doe@Example.ORG`).
        let h: String = sha1(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(h, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(wkd_hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        let (adv, direct) = wkd_urls("Joe.Doe@Example.ORG").unwrap();
        assert_eq!(
            adv,
            "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(
            direct,
            "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(
            gravatar_hash(" MyEmailAddress@example.com "),
            "84059b07d4be67b806386c0aad8070a23f18836bbaae342275dc0a83414c32ee"
        );
    }
}
