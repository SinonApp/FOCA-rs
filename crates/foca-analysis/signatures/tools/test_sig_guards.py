#!/usr/bin/env python3
"""Unit tests of the safety guards shared by the signature ingest scripts (no network).

Run: python3 crates/foca-analysis/signatures/tools/test_sig_guards.py
"""

import gzip
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import sigsrc  # noqa: E402
import update_kev  # noqa: E402
import update_kev_enrich  # noqa: E402
import update_nvd  # noqa: E402
import update_recog  # noqa: E402


class AtomicWriteTests(unittest.TestCase):
    def test_atomic_write_replaces_content_and_leaves_no_temp_files(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "out.txt"
            p.write_text("old", "utf-8")
            sigsrc.atomic_write(p, "new")
            self.assertEqual(p.read_text("utf-8"), "new")
            self.assertEqual(sorted(x.name for x in pathlib.Path(d).iterdir()), ["out.txt"])

    def test_failed_multi_file_write_changes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            a = pathlib.Path(d) / "a.txt"
            a.write_text("a-old", "utf-8")
            missing = pathlib.Path(d) / "no-such-dir" / "b.txt"
            with self.assertRaises(OSError):
                sigsrc.atomic_write_all({a: "a-new", missing: "b-new"})
            self.assertEqual(a.read_text("utf-8"), "a-old")
            self.assertEqual(sorted(x.name for x in pathlib.Path(d).iterdir()), ["a.txt"])

    def test_multi_file_write_updates_every_file(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = pathlib.Path(d) / "a.txt", pathlib.Path(d) / "b.gz"
            sigsrc.atomic_write_all({a: "x", b: sigsrc.gz_bytes("y")})
            self.assertEqual(a.read_text("utf-8"), "x")
            self.assertEqual(b.read_bytes(), sigsrc.gz_bytes("y"))


class KevSnapshotWriteTests(unittest.TestCase):
    FEED = {
        "catalogVersion": "2026.12.01", "dateReleased": "2026-12-01T00:00:00Z", "count": 1,
        "vulnerabilities": [{
            "cveID": "CVE-2021-0001", "vendorProject": "Microsoft", "product": "Exchange Server",
            "dateAdded": "2021-03-03", "knownRansomwareCampaignUse": "Known",
            "vulnerabilityName": "Example remote code execution",
        }],
    }

    def run_update(self, d):
        here = pathlib.Path(d)
        shutil.copy(update_kev.HERE / "kev_products.toml", here / "kev_products.toml")
        feed = here / "feed.json"
        feed.write_text(json.dumps(self.FEED), "utf-8")
        with mock.patch.object(update_kev, "HERE", here), \
                mock.patch.object(sys, "argv", ["update_kev.py", str(feed)]):
            update_kev.main()
        return here / "kev.tsv.gz"

    def test_snapshot_is_written_deterministically(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.run_update(d)
            text = gzip.decompress(out.read_bytes()).decode("utf-8")
            self.assertTrue(text.startswith("# cisa-kev catalog=2026.12.01"), text)
            self.assertEqual(out.read_bytes(), sigsrc.gz_bytes(text))

    def test_interrupted_write_keeps_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "kev.tsv.gz"
            out.write_bytes(b"previous")
            with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    self.run_update(d)
            self.assertEqual(out.read_bytes(), b"previous")
            self.assertFalse([x.name for x in pathlib.Path(d).iterdir() if x.suffix == ".tmp"])


class NvdCompletenessTests(unittest.TestCase):
    def full(self, n=100):
        return {str(y): n for y in range(update_nvd.FIRST_YEAR, update_nvd.LAST_YEAR + 1)}

    def test_complete_snapshot_passes(self):
        stats = {"cves": 1000, "products": 50, "ranges": 2000}
        prev = {"cves": 990, "products": 50, "ranges": 1990, "feed_cves": self.full(99)}
        self.assertEqual(update_nvd.check_complete(self.full(), stats, prev), [])

    def test_missing_year_is_rejected(self):
        feeds = self.full()
        del feeds[str(update_nvd.LAST_YEAR)]
        problems = update_nvd.check_complete(feeds, {"cves": 1}, {})
        self.assertTrue(any(str(update_nvd.LAST_YEAR) in p for p in problems), problems)

    def test_shrunken_year_or_table_is_rejected(self):
        feeds = self.full()
        feeds["2020"] = 50
        prev = {"cves": 1000, "feed_cves": self.full()}
        problems = update_nvd.check_complete(feeds, {"cves": 900}, prev)
        self.assertTrue(any("feed 2020" in p for p in problems), problems)
        self.assertTrue(any(p.startswith("cves:") for p in problems), problems)

    def test_meta_gz_size(self):
        meta = "lastModifiedDate:2026-12-10T03:04:12-05:00\r\nsize:9\r\ngzSize:1234\r\nsha256:AB\r\n"
        self.assertEqual(update_nvd.meta_gz_size(meta), 1234)
        self.assertIsNone(update_nvd.meta_gz_size("size:9\n"))


class KevEnrichCoverageTests(unittest.TestCase):
    def test_full_coverage_passes(self):
        self.assertIsNone(update_kev_enrich.coverage_problem(932, 932))

    def test_low_coverage_fails(self):
        self.assertIn("below", update_kev_enrich.coverage_problem(1000, 900))

    def test_empty_kev_fails(self):
        self.assertIsNotNone(update_kev_enrich.coverage_problem(0, 0))


class RecogFaviconTests(unittest.TestCase):
    XML = b"""<fingerprints>
      <fingerprint pattern="^d41d8cd98f00b204e9800998ecf8427e$">
        <description>Zero byte favicon</description>
      </fingerprint>
      <fingerprint pattern="^(?:0000eeec59841e6e63dd9f90424cac75|d41d8cd98f00b204e9800998ecf8427e)$">
        <description>x</description>
        <param pos="0" name="service.vendor" value="Tenable"/>
        <param pos="0" name="service.product" value="Nessus"/>
      </fingerprint>
    </fingerprints>"""

    def test_empty_body_hash_is_skipped(self):
        skipped = {}
        rows = update_recog.favicon_rows(self.XML, skipped)
        self.assertEqual(rows, ["0000eeec59841e6e63dd9f90424cac75\tTenable Nessus\t"])
        self.assertEqual(skipped, {"empty_body": 2})


if __name__ == "__main__":
    unittest.main()
