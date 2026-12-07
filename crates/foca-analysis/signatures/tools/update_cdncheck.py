#!/usr/bin/env python3
"""Ingest ProjectDiscovery cdncheck (MIT) CDN/Cloud/WAF IP ranges into
`crates/foca-net/data/cloud_ranges.txt.gz`, collapsing overlapping CIDRs per (provider, kind).

Preserves the TSV format expected by `crates/foca-net/src/intel/cdn.rs`:
    <provider>\t<cdn|cloud|hosting>\t<cidr>

Usage: python3 update_cdncheck.py
"""

import gzip
import ipaddress
import json
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
OUT = REPO / "crates/foca-net/data/cloud_ranges.txt.gz"
URL = "https://raw.githubusercontent.com/projectdiscovery/cdncheck/main/sources_data.json"

# Only collapse alias spellings that refer to the exact same provider; all other providers
# from cdncheck are ingested dynamically under their own lowercased key.
ALIAS_MAP = {
    "cloudfront": "aws",
    "amazon": "aws",
    "google": "gcp",
    "incapsula": "imperva",
}

KIND_MAP = {
    "cdn": "cdn",
    "waf": "cdn",
    "cloud": "cloud",
}


def main() -> None:
    # Seed with existing ranges so Hetzner/DigitalOcean/curated entries are never lost.
    buckets: dict[tuple[str, str], list[ipaddress._BaseNetwork]] = {}
    if OUT.exists():
        with gzip.open(OUT, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split("\t")
                if len(parts) != 3:
                    continue
                prov, kind, cidr = parts
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    buckets.setdefault((prov, kind), []).append(net)
                except ValueError:
                    pass

    req = urllib.request.Request(URL, headers={"User-Agent": "foca-sig-updater"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    added = 0
    for cat, kind in KIND_MAP.items():
        section = data.get(cat) or {}
        if not isinstance(section, dict):
            continue
        for raw_prov, cidrs in section.items():
            key = raw_prov.lower().strip()
            if not key or not isinstance(cidrs, list):
                continue
            prov = ALIAS_MAP.get(key, key)
            for cidr in cidrs:
                try:
                    net = ipaddress.ip_network(str(cidr).strip(), strict=False)
                    buckets.setdefault((prov, kind), []).append(net)
                    added += 1
                except ValueError:
                    pass

    lines = []
    for (prov, kind) in sorted(buckets.keys()):
        v4 = [n for n in buckets[(prov, kind)] if n.version == 4]
        v6 = [n for n in buckets[(prov, kind)] if n.version == 6]
        for net in ipaddress.collapse_addresses(v4):
            lines.append(f"{prov}\t{kind}\t{net}")
        for net in ipaddress.collapse_addresses(v6):
            lines.append(f"{prov}\t{kind}\t{net}")

    raw = ("\n".join(lines) + "\n").encode("utf-8")
    with gzip.open(OUT, "wb", compresslevel=9) as f:
        f.write(raw)
    print(f"{OUT.name}: {len(lines)} collapsed CIDRs ({OUT.stat().st_size} bytes gz, ingested {added} cdncheck CIDRs)")


if __name__ == "__main__":
    main()
