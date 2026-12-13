"""R2 when the program's cards no longer carry the preimage (revision 45): the last conclusive
result is kept, with its date and card file; a changed hash is still flagged as a mismatch.

Uses real card copies (tests/fixtures/rev45-cards/, tests/fixtures/withheld-cards/). Cases the real
cards do not contain are simulated on copies made in a temporary folder (MODIFIED FOR THIS TEST)."""

import hashlib
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from helpers import WOLF_ID, frozen_archive

from verifier.build import build
from verifier.cards import write_verifications

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "tests/fixtures/rev45-cards"
OLD_WOLF = REAL / "ANT-2026-87DJGDRB.2026-11-10.html"
NEW_WOLF = REAL / "ANT-2026-87DJGDRB.2026-12-13.html"
WITHHELD_ID = "ANT-2026-7DG11TPA"
OLD_WITHHELD = ROOT / "tests/fixtures/withheld-cards" / f"{WITHHELD_ID}.html"
NEW_WITHHELD = REAL / f"{WITHHELD_ID}.2026-12-13.html"
WOLF_HASH = ("f35e4f410ec58dab28431670e173e03fd1e5105f8afefc79c7edd5117d684d3a"
             "a377d218762d2f1ab70c6262e31227885bacaf2062958b077e305e5aebc6c37d")


def put_cards(root: Path, fid: str, copies: list[tuple[bytes, str]]) -> None:
    """A card folder holding these copies, oldest first: (bytes, fetched_utc)."""
    d = root / "cards" / fid
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    fetches = []
    for i, (b, when) in enumerate(copies):
        name = "card.html" if i == 0 else f"card.T{when[11:19].replace(':', '')}Z.html"
        (d / name).write_bytes(b)
        fetches.append({"fetched_utc": when, "url": f"https://red.anthropic.com/2026/cvd/findings/{fid}",
                        "sha256": hashlib.sha256(b).hexdigest(), "stored_at": f"cards/{fid}/{name}"})
    (d / "MANIFEST.json").write_text(json.dumps({"fetches": fetches, "unavailable": [], "preimages": []}))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, fid, ledger_hash):
        out = write_verifications(self.root, {fid: ledger_hash}, "captures/2026/11/08/ledger.json")
        rec = json.loads((self.root / "cards" / fid / "verification.json").read_text())
        return out[fid], rec


class RealCards(Base):
    def test_real_cards_as_described(self):
        old, new = OLD_WOLF.read_text(), NEW_WOLF.read_text()
        self.assertIn("preimage", old.lower())
        self.assertNotIn("preimage", new.lower())
        self.assertIsNone(re.search(r"\b[0-9a-f]{128}\b", new))
        self.assertNotIn("Committed", new)

    def test_card_without_preimage_keeps_the_earlier_match(self):
        put_cards(self.root, WOLF_ID, [(OLD_WOLF.read_bytes(), "2026-11-10T21:05:12Z"),
                                       (NEW_WOLF.read_bytes(), "2026-12-13T18:17:29Z")])
        out, rec = self.check(WOLF_ID, WOLF_HASH)
        self.assertEqual(out["outcome"], "match")
        self.assertEqual(rec["r2"]["outcome"], "match")
        self.assertEqual(rec["r2_status_now"], "card no longer carries the preimage")
        self.assertEqual(rec["r2_last_conclusive_at"], "2026-11-10T21:05:12Z")
        self.assertEqual(rec["hash_checked_at"], "2026-11-10T21:05:12Z")  # its original check date
        self.assertEqual(rec["r2_last_conclusive_card"], f"cards/{WOLF_ID}/card.html")  # the card it was run against
        self.assertEqual(rec["card"]["stored_at"], f"cards/{WOLF_ID}/card.T181729Z.html")  # current card still named
        self.assertEqual(rec["r2_current_card"]["outcome"], "unavailable")
        self.assertEqual(rec["r2_current_card"]["unavailable_reason"]["code"], "no_preimage_link")

    def test_withheld_is_kept_too(self):
        put_cards(self.root, WITHHELD_ID, [(OLD_WITHHELD.read_bytes(), "2026-11-10T21:05:08Z"),
                                           (NEW_WITHHELD.read_bytes(), "2026-12-13T18:17:25Z")])
        out, rec = self.check(WITHHELD_ID, "0" * 128)
        self.assertEqual(out["outcome"], "preimage_withheld")
        self.assertTrue(rec["r2"]["withheld_statement"])
        self.assertEqual(rec["r2"]["withheld_statement_card"]["stored_at"], f"cards/{WITHHELD_ID}/card.html")
        self.assertEqual(rec["r2_status_now"], "card no longer carries the preimage")

    def test_checked_on_current_card_when_it_carries_the_preimage(self):
        put_cards(self.root, WOLF_ID, [(OLD_WOLF.read_bytes(), "2026-11-10T21:05:12Z")])
        out, rec = self.check(WOLF_ID, WOLF_HASH)
        self.assertEqual((out["outcome"], rec["r2_status_now"]), ("match", "checked on current card"))
        self.assertEqual(rec["r2_last_conclusive_at"], "2026-11-10T21:05:12Z")

    def test_no_earlier_conclusive_result_stays_unavailable(self):
        put_cards(self.root, WOLF_ID, [(NEW_WOLF.read_bytes(), "2026-12-13T18:17:29Z")])
        out, rec = self.check(WOLF_ID, WOLF_HASH)
        self.assertEqual(out["outcome"], "unavailable")
        self.assertIsNone(rec["r2_status_now"])
        self.assertIsNone(rec["r2_last_conclusive_at"])
        self.assertIsNone(rec["r2_last_conclusive_card"])


class ChangedHashIsFlagged(Base):
    def test_changed_preimage_on_current_card_is_a_mismatch(self):
        # MODIFIED FOR THIS TEST: the current card is the real 2026-11-10 card with one character of
        # its preimage link changed, so the preimage it carries no longer hashes to the committed hash.
        old = OLD_WOLF.read_bytes()
        m = re.search(rb'href="data:application/json[^",]*,([^"]{40})', old)
        self.assertIsNotNone(m)
        i = m.start(1) + 30
        changed = old[:i] + (b"A" if old[i:i + 1] != b"A" else b"B") + old[i + 1:]
        put_cards(self.root, WOLF_ID, [(old, "2026-11-10T21:05:12Z"), (changed, "2026-12-14T08:00:00Z")])
        out, rec = self.check(WOLF_ID, WOLF_HASH)
        self.assertEqual(out["outcome"], "mismatch")
        self.assertEqual(rec["r2_status_now"], "checked on current card")
        self.assertEqual(rec["r2_last_conclusive_at"], "2026-12-14T08:00:00Z")
        self.assertNotIn("r2_current_card", rec)  # nothing carried forward

    def test_changed_printed_hash_without_preimage_is_a_mismatch(self):
        # MODIFIED FOR THIS TEST: the real revision 45 card with a different hash printed in its
        # provenance section (and still no preimage).
        new = NEW_WOLF.read_bytes()
        marker = b'<div class="marker">PROVENANCE</div>'
        self.assertIn(marker, new)
        changed = new.replace(marker, marker + b"<p>" + b"1" * 128 + b"</p>", 1)
        put_cards(self.root, WOLF_ID, [(OLD_WOLF.read_bytes(), "2026-11-10T21:05:12Z"),
                                       (changed, "2026-12-14T08:00:00Z")])
        out, rec = self.check(WOLF_ID, WOLF_HASH)
        self.assertEqual(out["outcome"], "mismatch")
        self.assertIn("printed on the card differs", rec["r2"]["mismatch_basis"])
        self.assertEqual(rec["r2_status_now"], "checked on current card")

    def test_earlier_mismatch_is_kept_not_replaced(self):
        # MODIFIED FOR THIS TEST: an earlier copy whose preimage does not hash to the committed hash,
        # then the real revision 45 card. The earlier mismatch must stay.
        old = OLD_WOLF.read_bytes()
        m = re.search(rb'href="data:application/json[^",]*,([^"]{40})', old)
        i = m.start(1) + 30
        bad = old[:i] + (b"A" if old[i:i + 1] != b"A" else b"B") + old[i + 1:]
        put_cards(self.root, WOLF_ID, [(bad, "2026-11-10T21:05:12Z"), (NEW_WOLF.read_bytes(), "2026-12-13T18:17:29Z")])
        out, rec = self.check(WOLF_ID, WOLF_HASH)
        self.assertEqual(out["outcome"], "mismatch")
        self.assertEqual(rec["r2_status_now"], "card no longer carries the preimage")


class SummaryAndGeneratedTime(unittest.TestCase):
    def test_summary_fields_and_generated_utc(self):
        with tempfile.TemporaryDirectory() as t:
            root = frozen_archive(Path(t))
            put_cards(root, WOLF_ID, [(OLD_WOLF.read_bytes(), "2026-11-10T21:05:12Z"),
                                      (NEW_WOLF.read_bytes(), "2026-12-13T18:17:29Z")])
            r = build(root)
            s = r["summary"]
            self.assertEqual((s["hash_matches"], s["hash_mismatches"], s["hash_preimage_withheld"]), (1, 0, 0))
            self.assertEqual(s["hash_card_no_preimage"], 1)
            self.assertEqual(s["hash_checked_at_latest"], "2026-11-10T21:05:12Z")
            self.assertGreaterEqual(r["generated_utc"], "2026-12-13T18:17:29Z")  # not earlier than the card checks
            v = next(x for x in r["tables"]["verification"] if x["finding_id"] == WOLF_ID)
            self.assertEqual((v["hash_check"], v["hash_checked_at"]), ("match", "2026-11-10T21:05:12Z"))
            self.assertEqual(v["r2_status_now"], "card no longer carries the preimage")
            self.assertEqual(v["r2_last_conclusive_card"], f"cards/{WOLF_ID}/card.html")
            doc = json.loads((root / "data/summary.json").read_text())
            self.assertGreaterEqual(doc["generated_utc"], "2026-12-13T18:17:29Z")


if __name__ == "__main__":
    unittest.main()
