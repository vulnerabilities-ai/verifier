"""Finding cards: fetch them (rule R2 input) and write each card's derived
verification.json.

- Only revealed findings with no card yet are fetched; known cards are
  re-checked monthly (or at once if we only hold a manual copy).
- Addresses tried, in order: findings/<ID>.html, findings/<ID>/, findings/<ID>.
- Raw card bytes are stored exactly as served, never edited; a changed card
  is stored as a new time-suffixed copy. Fetches are only ever appended to
  the card's MANIFEST.json.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin

from . import config
from .capture import file_entry, time_suffix, validate
from .net import CaptureError, Fetcher, RobotsDisallowed, sha256_hex, utc_now
from .r2 import (UNAVAILABLE_REASONS, card_hints, extract_preimage, parse_card,
                 patch_before_discovery, r2_check)
from .store import Archive

RECHECK_DAYS = 30


def card_addresses(base_url: str, fid: str) -> list[str]:
    return [urljoin(base_url, f"findings/{fid}.html"), urljoin(base_url, f"findings/{fid}/"),
            urljoin(base_url, f"findings/{fid}")]


def _manifest_rel(fid: str) -> str:
    return f"cards/{fid}/MANIFEST.json"


def _new_manifest(fid: str) -> dict:
    return {"schema_version": 1, "program": config.PROGRAM, "finding_id": fid,
            "about": ("Raw copies of this finding's card, exactly as served. Never edited; a changed card "
                      "is stored as a new, time-suffixed copy. Fetches are only ever appended."),
            "fetches": [], "unavailable": [], "preimages": []}


def is_due(manifest: dict | None, now: str, recheck_days: int = RECHECK_DAYS) -> bool:
    if not manifest or not manifest.get("fetches"):
        return True
    times = [f.get("fetched_utc") for f in manifest["fetches"]]
    if any(t is None for t in times) and all(f.get("url") is None for f in manifest["fetches"]):
        return True  # only a manual copy so far
    last = max(t for t in times if t)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return (datetime.strptime(now, fmt) - datetime.strptime(last, fmt)) >= timedelta(days=recheck_days)


def fetch_cards(root: Path, revealed: dict[str, str], fetcher: Fetcher,
                base_url: str = config.BASE_URL, now: str | None = None,
                recheck_days: int = RECHECK_DAYS) -> dict:
    """Fetch new or due cards. revealed: finding ID -> ledger hash. Returns a tally."""
    store = Archive(root, area="cards")
    now = now or utc_now()
    tally = {"fetched": 0, "new_copies": 0, "unchanged": 0, "unavailable": [], "unavailable_reasons": {},
             "not_due": 0}
    for fid in sorted(revealed):
        rel = _manifest_rel(fid)
        manifest = store.load_json(rel)
        if not is_due(manifest, now, recheck_days):
            tally["not_due"] += 1
            continue
        manifest = manifest or _new_manifest(fid)
        attempts, got = [], None
        for url in card_addresses(base_url, fid):
            try:
                resp = fetcher.get(url)
            except RobotsDisallowed:
                raise
            except CaptureError as e:
                attempts.append({"url": url, "error": str(e)})
                continue
            try:
                validate(resp, "html")
                if fid.encode() not in resp.body:
                    raise CaptureError(f"{url} does not mention {fid}")
            except CaptureError as e:
                attempts.append({"url": url, "status": resp.status, "error": str(e)})
                continue
            got = resp
            break
        folder = f"cards/{fid}"
        if got is None:
            manifest["unavailable"].append({"checked_utc": utc_now(), "attempts": attempts})
            store.save_json(rel, manifest)
            tally["unavailable"].append(fid)
            tally["unavailable_reasons"][fid] = fetch_failure_text(attempts)
            continue
        blobs = store.known_blobs()
        stored_at, new = store.store(folder, "card.html", got.body, blobs, time_suffix(got.fetched_utc))
        entry = file_entry("card.html", got)
        entry.update(stored_at=stored_at, newly_stored=new, attempts_before=attempts)
        manifest["fetches"].append(entry)
        pre = extract_preimage(got.body)
        if pre.get("bytes") is not None:
            p_at, p_new = store.store(folder, "preimage.json", pre["bytes"], blobs,
                                      time_suffix(got.fetched_utc))
            manifest["preimages"].append({
                "extracted_from": stored_at, "method": pre["method"], "extracted_utc": got.fetched_utc,
                "size_bytes": len(pre["bytes"]), "sha256": sha256_hex(pre["bytes"]),
                "stored_at": p_at, "newly_stored": p_new})
        store.save_json(rel, manifest)
        tally["fetched"] += 1
        tally["new_copies" if new else "unchanged"] += 1
    return tally


def fetch_failure_text(attempts: list[dict]) -> str:
    parts = []
    for a in attempts:
        what = f"HTTP {a['status']}" if a.get("status") is not None else "no response"
        parts.append(f"{a['url']} ({what}: {a.get('error', '')})".replace(": )", ")"))
    return "the card could not be fetched; addresses tried: " + "; ".join(parts)


def unavailable_reason(code: str, detail: str | None = None) -> dict:
    text = UNAVAILABLE_REASONS[code]
    return {"code": code, "text": f"{text}: {detail}" if detail and detail != text else text}


CONCLUSIVE = ("match", "mismatch", "preimage_withheld")
R2_CHECKED_ON_CURRENT_CARD = "checked on current card"
R2_CARD_NO_PREIMAGE = "card no longer carries the preimage"


def card_carries_preimage(body: bytes, facts: dict) -> bool:
    """Whether a card carries a preimage of its own (download link or visible text, readable or
    not), or the program's statement that it is withheld. Revision 45 cards carry neither."""
    return extract_preimage(body).get("code") != "no_preimage_link" or bool(facts.get("withheld_statement"))


def _r2_on_card(root: Path, store: Archive, manifest: dict, card: dict, body: bytes, facts: dict,
                ledger_hash: str | None, ledger_source: str | None, use_manual: bool) -> dict:
    """R2 on one stored copy of a card: {"r2", "checked_at", "card", "note"}."""
    pre = extract_preimage(body)
    method = pre.get("method")
    if pre.get("bytes") is None and use_manual:
        manual = [p for p in manifest.get("preimages", []) if p.get("method") == "manual download"]
        if manual:
            pre = {"bytes": store.read_bytes(manual[-1]["stored_at"])}
            method = "manual download (card had no readable preimage)"
    r2 = r2_check(pre.get("bytes"), ledger_hash, facts["printed_hash"], method,
                  withheld=facts.get("withheld_statement"))
    if (r2["outcome"] == "unavailable" and pre.get("code") == "no_preimage_link" and ledger_hash
            and facts["printed_hash"] and facts["printed_hash"] != ledger_hash):
        # A card that carries no preimage but prints a hash other than the committed hash: a mismatch
        # on the current card, never hidden behind "unavailable" or an earlier result.
        r2.update(outcome="mismatch", mismatch_basis="the hash printed on the card differs from the committed hash")
    if r2["outcome"] == "preimage_withheld":
        r2["withheld_statement_card"] = {"stored_at": card["stored_at"], "sha256": card["sha256"]}
    if r2["outcome"] == "unavailable":
        code = "no_ledger_hash" if not ledger_hash else pre.get("code", "no_preimage_link")
        detail = NO_HASH_DETAIL if code == "no_ledger_hash" and ledger_source and not \
            _lists_hashes(root, ledger_source) else pre.get("error")
        r2["unavailable_reason"] = unavailable_reason(code, detail)
    return {"r2": r2, "checked_at": card.get("fetched_utc"), "card": card["stored_at"], "note": pre.get("note")}


NO_HASH_DETAIL = ("the ledger lists findings by identifier, not by hash, and neither our earlier captures of "
                  "the ledger nor the hash printed on the card give a committed hash for this finding")


def write_verifications(root: Path, revealed: dict[str, str | None], ledger_source: str,
                        hash_sources: dict[str, dict] | None = None,
                        hash_first_listed: dict[str, dict] | None = None) -> dict[str, dict]:
    """(Re)write cards/<ID>/verification.json for every revealed finding that has a
    card folder. Deterministic. Returns finding ID -> {"outcome", "card_url", "hash", ...}.
    hash_sources: finding ID -> {"ledger", "captured_utc"}, the ledger capture each hash comes
    from. hash_first_listed: commitment hash -> {"ledger", "captured_utc"}, used when the
    ledger gives no hash for a finding: the hash printed on its card counts only if one of our
    captures of the ledger listed it."""
    hash_sources = hash_sources or {}
    hash_first_listed = hash_first_listed or {}
    store = Archive(root, area="cards")
    out: dict[str, dict] = {}
    base = Path(root) / "cards"
    for d in sorted(p for p in base.glob("*") if p.is_dir()) if base.exists() else []:
        fid = d.name
        manifest = store.load_json(_manifest_rel(fid))
        if manifest is None or fid not in revealed:
            continue
        ledger_hash = revealed[fid]
        source = hash_sources.get(fid)
        rec = {"schema_version": 1, "program": config.PROGRAM, "finding_id": fid, "hash": ledger_hash,
               "ledger_source": (source or {}).get("ledger") or ledger_source}
        if source:
            rec["ledger_hash_captured_utc"] = source["captured_utc"]
        fetches = manifest.get("fetches", [])
        if not fetches:
            attempts = (manifest.get("unavailable") or [{}])[-1].get("attempts", [])
            r2 = r2_check(None, ledger_hash, None)
            r2["unavailable_reason"] = unavailable_reason(
                "card_not_fetched", fetch_failure_text(attempts).split("; ", 1)[-1] if attempts else None)
            rec.update(card=None, r2=r2, hash_checked_at=None,
                       card_facts=None, notes=["No copy of the card could be fetched; see MANIFEST.json."],
                       r2_status_now=None, r2_last_conclusive_at=None, r2_last_conclusive_card=None)
        else:
            card = fetches[-1]
            body = store.read_bytes(card["stored_at"])
            facts = parse_card(body)
            notes = []
            listed = hash_first_listed.get(facts["printed_hash"] or "")
            if not ledger_hash and listed:
                # The ledger gives no hash for this finding; the card's printed hash was listed in
                # one of our earlier captures of the ledger, so it is the committed hash.
                ledger_hash = facts["printed_hash"]
                source = {"ledger": listed["ledger"], "captured_utc": listed["captured_utc"],
                          "basis": "printed on the finding card"}
                rec.update(hash=ledger_hash, ledger_source=listed["ledger"],
                           ledger_hash_captured_utc=listed["captured_utc"],
                           ledger_hash_basis=("the hash printed on the finding card, listed in our capture of "
                                              f"ledger.json at {listed['captured_utc']}"))
            if patch_before_discovery(facts["dates"]):
                notes.append(f"The card's 'Patch released' date ({facts['dates']['patch_released_date']}) is "
                             f"earlier than its 'Discovered or logged' date "
                             f"({facts['dates']['discovered_or_logged_date']}).")
            if facts["missing_parts"]:
                notes.append("Parts not found on the card: " + ", ".join(facts["missing_parts"]) + ".")
            carries = card_carries_preimage(body, facts)
            # R2 on the current card. A card that carries no preimage of its own (revision 45 cards)
            # is not checked against our stored manual download: that check belongs to the card that
            # carried the preimage, and is found below among the earlier copies.
            cur = _r2_on_card(root, store, manifest, card, body, facts, ledger_hash, ledger_source,
                              use_manual=carries)
            printed_conflict = bool(ledger_hash and facts["printed_hash"] and facts["printed_hash"] != ledger_hash)
            if cur["r2"]["outcome"] in CONCLUSIVE:
                chosen, status = cur, R2_CHECKED_ON_CURRENT_CARD
            elif printed_conflict:
                chosen, status = cur, None  # never carry an earlier result past a hash that differs now
            else:
                # Never replace a conclusive result with "unavailable": keep the last conclusive
                # result from an earlier stored copy of the card, with its date and card file.
                chosen, status = cur, None
                for older in reversed(fetches[:-1]):
                    if not older.get("stored_at") or not store.exists(older["stored_at"]):
                        continue
                    ob = store.read_bytes(older["stored_at"])
                    prev = _r2_on_card(root, store, manifest, older, ob, parse_card(ob), ledger_hash,
                                       ledger_source, use_manual=True)
                    if prev["r2"]["outcome"] in CONCLUSIVE:
                        chosen = prev
                        status = R2_CARD_NO_PREIMAGE if not carries else None
                        rec["r2_current_card"] = cur["r2"]
                        notes.append(f"The current card ({card['stored_at']}) carries no preimage; the result "
                                     f"is the last conclusive check, on {older['stored_at']}."
                                     if not carries else
                                     f"The current card ({card['stored_at']}) could not be checked; the result "
                                     f"is the last conclusive check, on {older['stored_at']}.")
                        break
            conclusive = chosen["r2"]["outcome"] in CONCLUSIVE
            rec.update(
                card={"stored_at": card["stored_at"], "sha256": card["sha256"],
                      "fetched_utc": card.get("fetched_utc"), "url": card.get("final_url") or card.get("url"),
                      "source": card.get("source", "fetched")},
                r2=chosen["r2"],
                hash_checked_at=chosen["checked_at"],
                card_facts=facts, notes=notes,
                r2_status_now=status,
                r2_last_conclusive_at=chosen["checked_at"] if conclusive else None,
                r2_last_conclusive_card=chosen["card"] if conclusive else None)
            if chosen.get("note"):
                rec["notes"].append(chosen["note"])
            if chosen["r2"]["outcome"] == "unavailable":
                rec["card_hints"] = card_hints(body)
        rec["public_records"] = ("Rules R3, R4, R5 and R7 for this finding are in data/verification.json "
                                 "(raw responses under records/).")
        store.save_json(f"cards/{fid}/verification.json", rec)
        url = (rec.get("card") or {}).get("url")
        out[fid] = {"outcome": rec["r2"]["outcome"], "card_url": url, "hash": rec["hash"],
                    "r2_status_now": rec.get("r2_status_now"),
                    "r2_last_conclusive_at": rec.get("r2_last_conclusive_at"),
                    "r2_last_conclusive_card": rec.get("r2_last_conclusive_card"),
                    "card_fetched_utc": (rec.get("card") or {}).get("fetched_utc"),
                    "hash_source": ({"ledger": rec["ledger_source"],
                                     "captured_utc": rec.get("ledger_hash_captured_utc")}
                                    if rec.get("ledger_hash_captured_utc") else None),
                    "unavailable_reason": rec["r2"].get("unavailable_reason"),
                    "withheld_statement": rec["r2"].get("withheld_statement")}
    return out


def _lists_hashes(root: Path, ledger_rel: str) -> bool:
    try:
        return any(isinstance(e, dict) and e.get("hash")
                   for e in json.loads((Path(root) / ledger_rel).read_bytes()))
    except (OSError, ValueError):
        return True  # cannot tell: keep the general reason


def card_tally(checks: dict[str, dict], revealed: dict[str, str]) -> dict:
    t = {"revealed": len(revealed), "with_card_folder": len(checks), "match": 0, "mismatch": 0,
         "preimage_withheld": 0, "unavailable": 0, "not_checked": len(set(revealed) - set(checks))}
    for c in checks.values():
        t[c["outcome"]] = t.get(c["outcome"], 0) + 1
    return t


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
