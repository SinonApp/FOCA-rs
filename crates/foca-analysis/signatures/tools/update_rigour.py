#!/usr/bin/env python3
"""Ingest opensanctions/rigour (MIT) organization legal forms and institutional symbols
into `crates/foca-analysis/signatures/rigour_names.tsv.gz`.

Output format (sorted, deduplicated TSV):
    form\t<token>   legal entity forms stripped when normalizing org names (orgchart)
    org\t<token>    organization/institution tokens distinguishing orgs from people (people)

Any token that appears in `[given]` or `[family]` sections of `signatures/people/*.txt` is
excluded from `org` so real personal names are never misclassified as organizations.

Usage: python3 update_rigour.py [--repin]
"""

import pathlib
import yaml

import sigsrc

NAME = "rigour"
REPO = "opensanctions/rigour"
COMMIT = "fa59e7deda69118a323d1f6e63ffe1cd33c1a334"
OUT = sigsrc.SIG / "rigour_names.tsv.gz"

# Institutional org_domains keys from rigour/symbols.yml safe from personal-name collisions.
SAFE_DOMAIN_KEYS = {
    "academy",
    "education",
    "hospital",
    "information",
    "lab",
    "museum",
    "police",
    "school",
    "security",
    "university",
}

# Regional Ukrainian/Russian/English institutional & legal-form terms not present as single
# tokens in rigour's org_types.yml / org_symbols.
EXTRA_FORMS = {
    "прат",
    "ат",
    "кп",
    "corp",
    "corporation",
    "company",
}

EXTRA_ORG_WORDS = {
    "commission",
    "council",
    "board",
    "division",
    "employee",
    "employees",
    "staff",
    "team",
    "administration",
    "unit",
    "section",
    "program",
    "programs",
    "college",
    "faculty",
    "відділ",
    "відділення",
    "управління",
    "департамент",
    "міністерство",
    "факультет",
    "кафедра",
    "прат",
}

# Short Latin/Cyrillic legal forms that are unambiguous as standalone org tokens.
SHORT_ORG_ALLOW = {"тов", "ооо", "пао", "оао", "зао", "пат", "фоп", "inc", "llc", "ltd"}


def load_personal_names() -> set[str]:
    names: set[str] = set()
    people_dir = sigsrc.SIG / "people"
    for p in people_dir.glob("*.txt"):
        sec = None
        for line in p.read_text("utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("[") and s.endswith("]"):
                sec = s[1:-1]
                continue
            if sec in ("given", "given_m", "given_f", "first", "family", "last"):
                for w in s.lower().split():
                    names.add(w)
    return names


def clean_tok(raw: str) -> str:
    return str(raw).strip().lower().strip(".,;:'\"()[]{}")


def is_single_word(tok: str) -> bool:
    return bool(tok) and not any(ch.isspace() for ch in tok) and any(ch.isalpha() for ch in tok)


def main() -> None:
    repin = "--repin" in sigsrc.args()
    files = {
        "resources/names/org_types.yml": sigsrc.raw(REPO, COMMIT, "resources/names/org_types.yml"),
        "resources/names/symbols.yml": sigsrc.raw(REPO, COMMIT, "resources/names/symbols.yml"),
    }
    inputs = sigsrc.verify_inputs(NAME, files, repin)

    org_types = yaml.safe_load(files["resources/names/org_types.yml"].decode("utf-8"))
    symbols = yaml.safe_load(files["resources/names/symbols.yml"].decode("utf-8"))
    personal_names = load_personal_names()

    forms: set[str] = set(EXTRA_FORMS)
    for entry in org_types.get("types", []):
        for key in ("display", "compare", "generic"):
            val = entry.get(key)
            if val:
                tok = clean_tok(val)
                if is_single_word(tok) and len(tok) >= 2:
                    forms.add(tok)
        for alias in entry.get("aliases", []) or []:
            tok = clean_tok(alias)
            if is_single_word(tok) and len(tok) >= 2:
                forms.add(tok)

    org_words: set[str] = set(EXTRA_ORG_WORDS)
    for tok in forms:
        if (len(tok) >= 4 or tok in SHORT_ORG_ALLOW) and tok not in personal_names:
            org_words.add(tok)
    for vals in (symbols.get("org_symbols") or {}).values():
        for raw in vals or []:
            tok = clean_tok(raw)
            if is_single_word(tok) and (len(tok) >= 4 or tok in SHORT_ORG_ALLOW):
                if tok not in personal_names:
                    org_words.add(tok)
    for dom_key, vals in (symbols.get("org_domains") or {}).items():
        if dom_key not in SAFE_DOMAIN_KEYS:
            continue
        for raw in vals or []:
            tok = clean_tok(raw)
            if is_single_word(tok) and len(tok) >= 4 and tok not in personal_names:
                org_words.add(tok)

    lines = ["# opensanctions/rigour org forms & institutional tokens (MIT)\n"]
    for tok in sorted(forms):
        lines.append(f"form\t{tok}\n")
    for tok in sorted(org_words):
        lines.append(f"org\t{tok}\n")

    gz_bytes = sigsrc.write_gz(OUT, "".join(lines))
    sigsrc.record(NAME, {
        "upstream": f"https://github.com/{REPO}",
        "pinned": COMMIT[:12],
        "license": "MIT",
        "attribution": (
            "Organization types and institutional symbols from OpenSanctions rigour, "
            "Copyright OpenSanctions, MIT License, https://github.com/opensanctions/rigour."
        ),
        "inputs": inputs,
        "counts": {"forms": len(forms), "org_words": len(org_words)},
        "outputs": [sigsrc.out_hash(OUT)],
    })
    print(f"{OUT.name}: {len(forms)} forms, {len(org_words)} org words ({gz_bytes} bytes gz)")


if __name__ == "__main__":
    main()
