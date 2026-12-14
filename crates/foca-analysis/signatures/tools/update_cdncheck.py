#!/usr/bin/env python3
"""Ingest ProjectDiscovery cdncheck (MIT) CDN/Cloud/WAF IP ranges into
`crates/foca-net/data/cloud_ranges.txt.gz`, collapsing overlapping CIDRs per (provider, kind).

Preserves the TSV format expected by `crates/foca-net/src/intel/cdn.rs`:
    <provider>\t<cdn|cloud|hosting>\t<cidr>

The input is read at a pinned commit and checked against `sources.lock.json` like every other
pinned source; moving to a newer upstream means changing COMMIT and running with `--repin`.

Usage: python3 update_cdncheck.py [--repin]
"""

import gzip
import io
import ipaddress
import json

import sigsrc

NAME = "cdncheck"
SRC_REPO = "projectdiscovery/cdncheck"
COMMIT = "3a06308b4c2bfda62d66b28ccdb6758a738d8457"
OUT = sigsrc.REPO / "crates/foca-net/data/cloud_ranges.txt.gz"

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
    opts = sigsrc.args()
    files = {"sources_data.json": sigsrc.raw(SRC_REPO, COMMIT, "sources_data.json"),
             "LICENSE.md": sigsrc.raw(SRC_REPO, COMMIT, "LICENSE.md")}
    inputs = sigsrc.verify_inputs(NAME, files, "--repin" in opts)
    # Seed with existing ranges so Hetzner/DigitalOcean/curated entries are never lost.
    buckets: dict[tuple[str, str], list[ipaddress._BaseNetwork]] = {}
    if OUT.exists():
        with io.TextIOWrapper(io.BytesIO(gzip.decompress(OUT.read_bytes())), encoding="utf-8",
                              errors="ignore") as f:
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

    data = json.loads(files["sources_data.json"].decode("utf-8"))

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

    size = sigsrc.write_gz(OUT, "\n".join(lines) + "\n")
    sigsrc.record(NAME, {
        "repo": f"https://github.com/{SRC_REPO}", "commit": COMMIT, "license": "MIT",
        "license_file": "LICENSE.md", "license_sha256": sigsrc.sha256(files["LICENSE.md"]),
        "attribution": "CDN, cloud and WAF IP ranges from ProjectDiscovery cdncheck, "
                       "Copyright (c) 2021 ProjectDiscovery, Inc., MIT License, "
                       "https://github.com/projectdiscovery/cdncheck",
        "inputs": inputs, "outputs": [sigsrc.out_hash(OUT)],
        "stats": {"cidrs": len(lines), "cdncheck_cidrs": added},
    })
    print(f"{OUT.name}: {len(lines)} collapsed CIDRs ({size} bytes gz, ingested {added} cdncheck CIDRs)")


if __name__ == "__main__":
    main()
