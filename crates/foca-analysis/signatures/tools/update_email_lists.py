#!/usr/bin/env python3
"""Ingest role-based email local parts (`fnando/email_data`, MIT) and public/free webmail
domains (`fnando/email_data` + `microlinkhq/free-email-domains`, both MIT) into
`crates/foca-analysis/signatures/email_lists.tsv.gz`.

Output format (sorted, deduplicated TSV):
    role\t<local>    role/functional email local-parts (`info`, `hr`, `noreply`, ...)
    free\t<domain>   free/public webmail domains never treated as corporate domains

Usage: python3 update_email_lists.py [--repin]
"""

import json

import sigsrc

NAME = "email_lists"
FNANDO_REPO = "fnando/email_data"
FNANDO_COMMIT = "093b91c37fc381e6bf8fd41ab54e2c9f9aa2d1a4"
MICROLINK_REPO = "microlinkhq/free-email-domains"
MICROLINK_COMMIT = "79377bb8c3ce80476dd3f66924d1e5cee6e3b0f5"
OUT = sigsrc.SIG / "email_lists.tsv.gz"

# Regional UA/RU/GDPR role mailboxes & legacy webmail aliases not listed upstream.
EXTRA_ROLES = {
    "buh",
    "contacts",
    "dmarc",
    "donotreply",
    "dpo",
    "kadry",
    "kanc",
    "kancelaria",
    "no-reply",
    "pressa",
    "tender",
    "tenders",
    "zakupivli",
    "zakupki",
}

EXTRA_FREE_DOMAINS = {
    "yandex.ua",
}


def main() -> None:
    repin = "--repin" in sigsrc.args()
    files = {
        "fnando/data/roles.txt": sigsrc.raw(FNANDO_REPO, FNANDO_COMMIT, "data/roles.txt"),
        "fnando/data/free_email_domains.txt": sigsrc.raw(
            FNANDO_REPO, FNANDO_COMMIT, "data/free_email_domains.txt"
        ),
        "microlink/domains.json": sigsrc.raw(MICROLINK_REPO, MICROLINK_COMMIT, "domains.json"),
    }
    inputs = sigsrc.verify_inputs(NAME, files, repin)

    roles: set[str] = set(EXTRA_ROLES)
    for line in files["fnando/data/roles.txt"].decode("utf-8").splitlines():
        tok = line.strip().lower()
        if tok and not tok.startswith("#") and any(c.isalpha() for c in tok):
            roles.add(tok)

    free: set[str] = set(EXTRA_FREE_DOMAINS)
    for line in files["fnando/data/free_email_domains.txt"].decode("utf-8").splitlines():
        dom = line.strip().lower()
        if dom and not dom.startswith("#") and "." in dom:
            free.add(dom)
    for dom in json.loads(files["microlink/domains.json"].decode("utf-8")):
        d = str(dom).strip().lower()
        if d and "." in d:
            free.add(d)

    lines = ["# Role email locals (fnando/email_data) & free webmail domains (microlinkhq/free-email-domains), MIT\n"]
    for tok in sorted(roles):
        lines.append(f"role\t{tok}\n")
    for dom in sorted(free):
        lines.append(f"free\t{dom}\n")

    gz_bytes = sigsrc.write_gz(OUT, "".join(lines))
    sigsrc.record(NAME, {
        "upstream": f"https://github.com/{FNANDO_REPO}",
        "pinned": f"{FNANDO_COMMIT[:12]}+{MICROLINK_COMMIT[:12]}",
        "license": "MIT",
        "attribution": (
            "Role-based email addresses from fnando/email_data (MIT, https://github.com/fnando/email_data) "
            "and free webmail domain list from microlinkhq/free-email-domains (MIT, "
            "https://github.com/microlinkhq/free-email-domains)."
        ),
        "inputs": inputs,
        "counts": {"roles": len(roles), "free_domains": len(free)},
        "outputs": [sigsrc.out_hash(OUT)],
    })
    print(f"{OUT.name}: {len(roles)} roles, {len(free)} free domains ({gz_bytes} bytes gz)")


if __name__ == "__main__":
    main()
