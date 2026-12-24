"""Follow-ups to revision 45: dated commitment counts, and the policy copy behind the reference days.

Uses the frozen archives (real captures) and our real captures of the policy page
(captures/policy/2026-11 and 2026-12, both kept unedited). Rows built in a test are INVENTED test
data and say so."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from helpers import frozen_archive, frozen_archive_ledger_by_id

from verifier.build import build
from verifier.build.phase3 import (LEFT_OUT_KEY, POLICY, POLICY_REFERENCE_SHA256, compare_intervals,
                                   policy_source)
from verifier.build.schema import SUMMARY_FIELDS
from verifier.report import weekly_report
from verifier.wording import find

ROOT = Path(__file__).resolve().parents[1]
POLICY_NOV = "captures/policy/2026-11"
POLICY_DEC = "captures/policy/2026-12"


def add_policy(root: Path, *folders: str) -> None:
    for f in folders:
        shutil.copytree(ROOT / f, root / f)


class CommitmentsAsOf(unittest.TestCase):
    def test_last_ledger_with_hashes_when_the_ledger_lists_ids(self):
        with tempfile.TemporaryDirectory() as t:
            r = build(frozen_archive_ledger_by_id(Path(t)))
            s = r["summary"]
            self.assertFalse(s["ledger_lists_hashes"])
            self.assertEqual(s["commitments_as_of_utc"], s["last_ledger_with_hashes_captured_utc"])
            self.assertEqual(s["commitments_as_of_utc"], "2026-12-07T07:58:31Z")
            self.assertNotEqual(s["commitments_as_of_utc"], s["capture_utc"])

    def test_capture_utc_while_the_ledger_lists_hashes(self):
        with tempfile.TemporaryDirectory() as t:
            s = build(frozen_archive(Path(t)))["summary"]
            self.assertTrue(s["ledger_lists_hashes"])
            self.assertEqual(s["commitments_as_of_utc"], s["capture_utc"])

    def test_schema_says_what_the_counts_cover(self):
        doc = {name: d for name, _, d in SUMMARY_FIELDS}
        self.assertIn("commitments_as_of_utc", doc)
        for f in ("commitments_total", "by_tier", "earliest_commitment", "latest_commitment"):
            self.assertIn("last ledger we captured that listed hashes", doc[f], f)
            self.assertIn("commitments_as_of_utc", doc[f], f)
        self.assertEqual(find(" ".join(doc.values())), [])


class PolicyAttribution(unittest.TestCase):
    def test_names_the_reference_copy_with_its_last_updated_date(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            add_policy(root, POLICY_NOV)
            src = policy_source(root)
            self.assertIn("captures/policy/2026-11/policy.html", src)
            self.assertIn('"Last updated Mar 6, 2026"', src)
            self.assertIn("fetched 2026-11-08T23:18:19Z", src)

    def test_a_newer_capture_does_not_change_it(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            add_policy(root, POLICY_NOV)
            before = policy_source(root)
            add_policy(root, POLICY_DEC)  # real capture, "Last updated Nov 20, 2026"
            self.assertEqual(policy_source(root), before)
            self.assertNotIn("2026-12", policy_source(root))
            self.assertNotIn("Nov 20, 2026", policy_source(root))

    def test_none_without_the_reference_copy(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            add_policy(root, POLICY_DEC)
            self.assertIsNone(policy_source(root))

    def test_reference_copy_is_pinned_and_reference_days_unchanged(self):
        import hashlib
        self.assertEqual(hashlib.sha256((ROOT / POLICY_NOV / "policy.html").read_bytes()).hexdigest(),
                         POLICY_REFERENCE_SHA256)
        self.assertEqual(POLICY, {"days_report_to_patch": 90, "days_patch_to_reveal": 45, "days_report_to_reveal": 135})


def row(report, patch, reveal, merge=None, d_rp=None, d_pr=None, d_rr=None):
    """INVENTED verification row for the interval tests."""
    return {"report_date": report, "patch_released_date": patch, "reveal_date": reveal,
            "days_report_to_patch": d_rp, "days_patch_to_reveal": d_pr, "days_report_to_reveal": d_rr,
            "days_report_to_merge": merge}


class LeftOutFrom2027(unittest.TestCase):
    def test_reported_on_or_after_2027_01_01_are_left_out_and_counted(self):
        ver = [row("2026-12-31", "2027-01-20", "2027-03-01", None, 20, 40, 60),   # INVENTED: kept
               row("2027-01-01", "2027-01-11", "2027-02-01", None, 10, 21, 31),   # INVENTED: left out
               row("2027-02-01", None, "2027-03-01", None, None, None, 28),      # INVENTED: left out (one interval)
               row(None, None, None)]                                             # INVENTED: no dates
        ic = compare_intervals(ver)
        self.assertEqual(ic["days_report_to_patch"]["with_dates"], 1)
        self.assertEqual(ic["days_report_to_patch"][LEFT_OUT_KEY], 1)
        self.assertEqual(ic["days_patch_to_reveal"][LEFT_OUT_KEY], 1)
        self.assertEqual(ic["days_report_to_reveal"]["with_dates"], 1)
        self.assertEqual(ic["days_report_to_reveal"][LEFT_OUT_KEY], 2)
        self.assertNotIn(LEFT_OUT_KEY, ic["days_report_to_merge"])
        for k in POLICY:
            c = ic[k]
            self.assertEqual(c["within_from_zero"] + c["above"] + c["dated_before_earlier_named_event"], c["with_dates"])

    def test_real_data_leaves_none_out(self):
        rows = json.loads((ROOT / "data/verification.json").read_text())["rows"]
        ic = compare_intervals(rows)
        for k in POLICY:
            self.assertEqual(ic[k][LEFT_OUT_KEY], 0, k)


class Report(unittest.TestCase):
    def test_report_names_the_policy_copy_and_the_left_out_count(self):
        with tempfile.TemporaryDirectory() as t:
            root = frozen_archive(Path(t))
            add_policy(root, POLICY_NOV, POLICY_DEC)
            build(root)
            text = weekly_report(root, "2026-12-27")
            self.assertIn('captures/policy/2026-11/policy.html, fetched 2026-11-08T23:18:19Z; the page states '
                          '"Last updated Mar 6, 2026"', text)
            self.assertIn("- Findings reported on or after 2027-01-01, left out of the three comparisons above: "
                          "report to patch 0, patch to reveal 0, report to reveal 0.", text)
            self.assertEqual(find(text), [])


if __name__ == "__main__":
    unittest.main()
