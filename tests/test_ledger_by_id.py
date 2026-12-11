"""Revision 45: the program's ledger lists findings by identifier and no longer lists
commitment hashes (first captured by us 2026-12-08).

Uses the frozen archive plus our REAL capture of 2026-12-08; its ledger is the labelled copy in
tests/fixtures/ledger-2026-12-08/. Cases this data does not contain are simulated in the test
itself (said so in its comments); no invented data file is used."""

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import LEDGER_2026_12_08, WOLF_ID, frozen_archive, frozen_archive_ledger_by_id
from test_phase3 import WITHHELD

from verifier.build import build, hash_sources, latest_ledger
from verifier.build.sources import Sources
from verifier.report import LEDGER_BY_ID_SENTENCE, weekly_report
from verifier.wording import find

ROOT = Path(__file__).resolve().parents[1]
LAST_HASH_LEDGER = "captures/2026/11/08/ledger.json"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = frozen_archive_ledger_by_id(Path(self.tmp.name))
        self.src = Sources(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def last_hash_utc(self):
        return self.src.last_hash_run().fetched("ledger.json")


class TheRealLedger(Base):
    def test_fixture_is_the_real_capture(self):
        import hashlib
        readme = (LEDGER_2026_12_08.parent / "README.md").read_text()
        self.assertTrue(readme.startswith("# REAL: copy"))
        self.assertIn(hashlib.sha256(LEDGER_2026_12_08.read_bytes()).hexdigest(), readme)
        m = json.loads((self.root / "captures/2026/12/08/MANIFEST.json").read_text())
        entry = [f for r in m["runs"] for f in r["files"] if f["name"] == "ledger.json"][0]
        self.assertEqual(entry["sha256"], hashlib.sha256(LEDGER_2026_12_08.read_bytes()).hexdigest())
        self.assertFalse((LEDGER_2026_12_08.parent / "SYNTHETIC").exists())
        self.assertFalse(any("SYNTHETIC" in p.name for p in LEDGER_2026_12_08.parent.iterdir()))

    def test_format(self):
        entries = json.loads(LEDGER_2026_12_08.read_bytes())
        self.assertEqual(len(entries), 5072)
        self.assertFalse(any("hash" in e for e in entries))
        self.assertTrue(all(e.get("ant_id") for e in entries))
        self.assertFalse(self.src.ledger_lists_hashes("captures/2026/12/08/ledger.json"))
        self.assertTrue(self.src.ledger_lists_hashes(LAST_HASH_LEDGER))


class LatestLedger(Base):
    def test_no_key_error_and_hashes_from_the_last_ledger_listing_them(self):
        rel, revealed = latest_ledger(self.src)  # raised KeyError: 'hash' before the fix
        self.assertEqual(rel, "captures/2026/12/08/ledger.json")
        self.assertEqual(len(revealed), 237)
        old = {e["ant_id"]: e["hash"] for e in json.loads((self.root / LAST_HASH_LEDGER).read_bytes())
               if e.get("ant_id")}
        self.assertEqual(revealed, {fid: old[fid] for fid in revealed})
        src = hash_sources(self.src, rel, revealed)
        self.assertEqual({s["ledger"] for s in src.values()}, {LAST_HASH_LEDGER})
        self.assertEqual({s["captured_utc"] for s in src.values()}, {self.last_hash_utc()})

    def test_unchanged_while_ledgers_list_hashes(self):
        with tempfile.TemporaryDirectory() as t:
            src = Sources(frozen_archive(Path(t)))
            rel, revealed = latest_ledger(src)
            ledger = {e["ant_id"]: e["hash"] for e in src.load_json_file(rel) if e.get("ant_id")}
            self.assertEqual(revealed, {fid: ledger[fid] for fid in revealed})


class Build(Base):
    def setUp(self):
        super().setUp()
        for f in WITHHELD.glob("*.html"):  # the five real withheld cards, as in the other build tests
            d = self.root / "cards" / f.stem
            d.mkdir(parents=True)
            shutil.copy(f, d / "card.html")
            import hashlib
            (d / "MANIFEST.json").write_text(json.dumps({"fetches": [{
                "fetched_utc": "2026-01-01T00:00:00Z", "url": "frozen fixture",
                "sha256": hashlib.sha256(f.read_bytes()).hexdigest(), "stored_at": f"cards/{f.stem}/card.html"}],
                "unavailable": [], "preimages": []}))

    def test_build_and_new_fields(self):
        r = build(self.root)
        s = r["summary"]
        self.assertEqual((s["ledger_lists_hashes"], s["ledger_entries"]), (False, 5072))
        self.assertEqual(s["last_ledger_with_hashes_entries"], 7349)
        self.assertEqual(s["last_ledger_with_hashes_captured_utc"], self.last_hash_utc())
        self.assertEqual((s["hash_matches"], s["hash_preimage_withheld"]), (1, 5))
        ver = {v["finding_id"]: v for v in r["tables"]["verification"]}
        self.assertEqual(len(ver), 237)
        for v in ver.values():
            self.assertTrue(v["hash"])
            self.assertEqual(v["ledger_hash_source"], LAST_HASH_LEDGER)
            self.assertEqual(v["ledger_hash_captured_utc"], self.last_hash_utc())
        self.assertEqual(ver[WOLF_ID]["hash_check"], "match")
        card = json.loads((self.root / f"cards/{WOLF_ID}/verification.json").read_text())
        self.assertEqual((card["ledger_source"], card["ledger_hash_captured_utc"]),
                         (LAST_HASH_LEDGER, self.last_hash_utc()))
        schema = json.loads((self.root / "data/schema/summary.json").read_text())
        names = [c["name"] for c in schema["fields"]] if "fields" in schema else json.dumps(schema)
        for f in ("ledger_lists_hashes", "ledger_entries", "last_ledger_with_hashes_captured_utc",
                  "last_ledger_with_hashes_entries"):
            self.assertIn(f, names)

    def test_commitments_keep_hash_rows_and_update_revealed_fields(self):
        r = build(self.root)
        rows = r["tables"]["commitments"]
        hashes = {e["hash"] for e in json.loads((self.root / LAST_HASH_LEDGER).read_bytes())}
        self.assertTrue(hashes <= {x["hash"] for x in rows})
        by_id = {x["finding_id"]: x for x in rows if x["finding_id"]}
        self.assertEqual(by_id["ANT-2026-Y9CTVKPP"]["cve_ids"], ["CVE-2026-19204"])  # real change on 12-08
        self.assertEqual(by_id["ANT-2026-0BETG8WD"]["project"], "poppler/poppler")

    def test_status_ledger_named_on_every_commitments_row(self):
        r = build(self.root)
        rows = r["tables"]["commitments"]
        self.assertEqual(len(rows), 7349)
        self.assertEqual(self.last_hash_utc(), "2026-12-07T07:58:31Z")  # the real 12-07 capture
        revealed = [x for x in rows if x["tier"] == "revealed"]
        others = [x for x in rows if x["tier"] != "revealed"]
        self.assertEqual(len(revealed), 237)
        self.assertEqual({x["status_ledger_captured_utc"] for x in revealed}, {"2026-12-08T07:43:47Z"})
        self.assertEqual({x["status_ledger_captured_utc"] for x in others}, {"2026-12-07T07:58:31Z"})
        # additive only: every other column has the value it has without the new field's source rule
        from verifier.build.schema import columns
        self.assertEqual(columns("commitments")[-1], "status_ledger_captured_utc")

    def test_events_compare_revealed_findings_by_id(self):
        r = build(self.root)
        ev = [e for e in r["tables"]["events"] if e["capture_utc"].startswith("2026-12-08")]
        types = {e["event_type"] for e in ev}
        self.assertNotIn("new_commitment", types)
        self.assertNotIn("removed_commitment", types)
        fc = sorted((e["hash_or_finding_id"], e["field"]) for e in ev if e["event_type"] == "field_change")
        self.assertEqual(len(fc), 7)
        self.assertIn(("ANT-2026-0BETG8WD", "project"), fc)
        revealed = {e["ant_id"] for e in json.loads(LEDGER_2026_12_08.read_bytes()) if e["reveal_tier"] == "revealed"}
        self.assertTrue(all(e["hash_or_finding_id"] in revealed for e in ev if e["hash_or_finding_id"]))
        for e in ev:  # no field that only one of the two formats has
            self.assertNotIn(e["field"], ("hash", "additional_projects", "superseded_by", "firm_severity_sealed"))


class Report(Build):
    def item(self, text):
        m = re.search(r"^\d+\. The program's dashboard \(revision 45.*?(?=^\d+\. |^## )", text, re.M | re.S)
        self.assertIsNotNone(m, "the new review item is in the report")
        return m.group(0)

    def test_item_quotes_only_the_programs_sentence_then_counts(self):
        build(self.root)
        text = weekly_report(self.root, "2026-12-13")
        item = self.item(text)
        quotes = [l.strip()[2:] for l in item.splitlines() if l.strip().startswith(">")]
        self.assertEqual(quotes, [LEDGER_BY_ID_SENTENCE])
        self.assertEqual(LEDGER_BY_ID_SENTENCE, "Findings are now listed by identifier instead of a hash.")
        last = self.last_hash_utc()[:10]
        self.assertIn(f"Ledger entries listed with commitment hashes, in our capture of {last}: 7,349.", item)
        self.assertIn("Ledger entries listed by ID, from our capture of 2026-12-08: 5,072.", item)
        self.assertIn("The dashboard's data file states 5,279 reported to maintainers and 1,424 patched "
                      "(revision 45).", item)
        for word in ("withdrawn", "removed", "missing", "because", "reason"):
            self.assertNotIn(word, item.lower())
        self.assertEqual(find(text), [])

    def test_quote_only_if_verbatim_on_the_captured_dashboard(self):
        # SIMULATED: the captured dashboard without that sentence (a copy edited inside the test's
        # temporary folder only); the item then carries the counts and no quotation.
        dash = self.root / "captures/2026/12/08/dashboard.html"
        dash.write_bytes(dash.read_bytes().replace(LEDGER_BY_ID_SENTENCE.encode(), b""))
        build(self.root)
        text = weekly_report(self.root, "2026-12-13")
        self.assertNotIn(LEDGER_BY_ID_SENTENCE, text)
        self.assertIn("Ledger entries listed by ID, from our capture of 2026-12-08: 5,072.", text)

    def test_no_item_while_the_ledger_lists_hashes(self):
        with tempfile.TemporaryDirectory() as t:
            root = frozen_archive(Path(t))
            build(root)
            text = weekly_report(root, "2026-12-13")
            self.assertNotIn("listed by ID", text)


class FindingsWithoutAPairing(Build):
    """SIMULATED: a revealed finding whose ID no ledger listing hashes pairs with a hash (as for a
    finding revealed after revision 45). Done by hiding wolfSSL's pairing in the test only."""

    def hide_pairing(self):
        real = Sources.committed_hashes
        return mock.patch.object(Sources, "committed_hashes",
                                 lambda self: {k: v for k, v in real(self).items() if k != WOLF_ID})

    def test_printed_hash_listed_in_an_earlier_ledger_is_used(self):
        with self.hide_pairing():
            r = build(self.root)
        v = next(x for x in r["tables"]["verification"] if x["finding_id"] == WOLF_ID)
        self.assertEqual(v["hash_check"], "match")
        card = json.loads((self.root / f"cards/{WOLF_ID}/verification.json").read_text())
        self.assertIn("the hash printed on the finding card, listed in our capture of ledger.json", card["ledger_hash_basis"])
        self.assertEqual(v["ledger_hash_source"], "captures/2026/10/30/ledger.json")  # first listed there

    def test_no_hash_anywhere_is_unavailable_with_a_plain_reason(self):
        with self.hide_pairing(), mock.patch.object(Sources, "hash_first_listed", lambda self: {}):
            r = build(self.root)
        v = next(x for x in r["tables"]["verification"] if x["finding_id"] == WOLF_ID)
        self.assertEqual(v["hash_check"], "unavailable")
        self.assertIsNone(v["hash"])
        card = json.loads((self.root / f"cards/{WOLF_ID}/verification.json").read_text())
        self.assertIn("lists findings by identifier", card["r2"]["unavailable_reason"]["text"])
        self.assertEqual(find(card["r2"]["unavailable_reason"]["text"]), [])


class NothingUnderCapturesChanges(unittest.TestCase):
    def test_build_writes_nothing_under_captures(self):
        with tempfile.TemporaryDirectory() as t:
            root = frozen_archive_ledger_by_id(Path(t))
            before = {p: p.read_bytes() for p in (root / "captures").rglob("*") if p.is_file()}
            build(root)
            after = {p: p.read_bytes() for p in (root / "captures").rglob("*") if p.is_file()}
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
