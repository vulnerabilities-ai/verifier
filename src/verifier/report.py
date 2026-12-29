"""The weekly review report (reports/YYYY-MM-DD-weekly.md).

Written by deterministic templates from the files in data/; no language model
writes any part of it. Each item that differs from the program's own figures
is phrased "The dashboard states X. Public records show Y." (or, where both
figures are the program's own, names both sources), with links and as-of
dates, and marked as needing human review. The wording guard checks every
line except verbatim quotations of the program (lines starting with ">").
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from .later_receipts import _checks, day_manifests, final_raw_result, run_items
from .store import Archive
from .build.phase3 import DATED_BEFORE_TEXT, INTERVAL_NOTE
from .wording import check_text

REPORT_HEADING = "## Needs human review"


def _rows(root: Path, name: str) -> list[dict]:
    return json.loads((Path(root) / "data" / f"{name}.json").read_text(encoding="utf-8"))["rows"]


def _archive_raw_results(root: Path) -> tuple[list[str], list[str]]:
    """(differences, identical_after_decompression): each Archive receipt's raw-copy result after
    every later note. Differences are real mismatches, or mismatches not yet resolved."""
    diff, same = [], []
    a = Archive(root)
    for day, rel in day_manifests(a):
        m = a.load_json(rel)
        seen = set()
        for rid, name, ts, rc, where, ntype in _checks(m):
            if (rid, name, ts) in seen:
                continue
            seen.add((rid, name, ts))
            result, method = final_raw_result(m, rid, name, ts)
            if result == "match_after_decoding":
                same.append(f"{day} {name} ({method})")
            elif result == "mismatch":
                d = rc.get("diagnostic") or {}
                summ = d.get("difference_summary")
                diff.append(f"{day} {name}" + (f" ({summ})" if summ else " (not yet diagnosed)"))
    return diff, same


def ghsa_line(summary: dict) -> str:
    g = summary.get("ghsa_ids") or {}
    glob, repo = g.get("global_database", {}), g.get("repository_advisory", {})
    return (f"- GHSA IDs on revealed findings: {g.get('total', 0)}. In GitHub's global advisory database: "
            f"{glob.get('exists', 0)}. With no entry there (confirmed without the token): "
            f"{glob.get('not_in_global_database', 0)}; of these, found as the repository's own advisory: "
            f"{repo.get('exists', 0)}, not found there: {repo.get('not_found', 0)}, no repository known: "
            f"{repo.get('no_repository_known', 0)}, not readable: {repo.get('lookup_unreadable', 0)}.")


def interval_section(summary: dict) -> list[str]:
    """The interval lines of the weekly report, checked by the wording guard including the
    interval-only words. Observed intervals, not compliance determinations."""
    ic = summary["interval_comparisons"]
    L = ["Intervals from the cards' dates (rule R5; descriptive only):", ""]
    names = {"days_report_to_patch": "report to patch", "days_patch_to_reveal": "patch to reveal",
             "days_report_to_reveal": "report to reveal"}
    for k, label in names.items():
        c = ic[k]
        L.append(f"- {label}: {c['with_dates']} findings with both dates; {c['within_from_zero']} within "
                 f"{c['reference_days']} days, {c['above']} above {c['reference_days']} days, "
                 f"{c['dated_before_earlier_named_event']} {DATED_BEFORE_TEXT}.")
    m = ic["days_report_to_merge"]
    L += [f"- report to fix merge: {m['with_dates']} findings with both dates; "
          f"{m['dated_before_earlier_named_event']} {DATED_BEFORE_TEXT}.",
          "- Findings reported on or after 2027-01-01, left out of the three comparisons above: "
          + ", ".join(f"{label} {ic[k].get('left_out_reported_on_or_after_2027_01_01') or 0}"
                      for k, label in names.items()) + ".",
          f"- {INTERVAL_NOTE}",
          f"- Reference days come from {summary['policy_source'] or 'the policy page (no dated copy yet)'} "
          "and, for 135 days, from the program's April post.", ""]
    check_text("\n".join(L), "weekly report, intervals", intervals=True)
    return L


LEDGER_BY_ID_SENTENCE = "Findings are now listed by identifier instead of a hash."


def _visible_text(html_bytes: bytes) -> str:
    import html as _html
    t = html_bytes.decode("utf-8", errors="replace")
    t = re.sub(r"<script.*?</script\b[^>]*>|<style.*?</style\b[^>]*>", " ", t, flags=re.S | re.I)
    return re.sub(r"\s+", " ", _html.unescape(re.sub(r"<[^>]+>", " ", t)))


def ledger_format_item(root: Path, summary: dict, g: dict) -> str | None:
    """When our latest ledger capture lists findings by ID (no commitment hashes): the program's
    own sentence, quoted only if it appears verbatim on the dashboard we captured with the first
    such ledger, then the counts as found. Neutral wording; no reason is given."""
    if summary.get("ledger_lists_hashes") is not False:
        return None
    from .build.sources import Sources
    src = Sources(root)
    first = next((r for r in src.runs if not src.ledger_lists_hashes(r.files["ledger.json"]["stored_at"])), None)
    if first is None:
        return None
    quote = None
    dash = first.files.get("dashboard.html", {}).get("stored_at")
    if dash and LEDGER_BY_ID_SENTENCE in _visible_text(src.bytes_of(dash)):
        quote = LEDGER_BY_ID_SENTENCE
    revision = src.load_json_file(first.files["payload.json"]["stored_at"]).get("revision")
    parts = []
    if quote:
        parts.append(f"The program's dashboard (revision {revision}, our capture of "
                     f"{first.fetched('ledger.json')[:10]}) states:\n\n   > {quote}\n\n  ")
    last = summary.get("last_ledger_with_hashes_captured_utc")
    if last:
        parts.append(f"Ledger entries listed with commitment hashes, in our capture of {last[:10]}: "
                     f"{summary['last_ledger_with_hashes_entries']:,}. ")
    parts.append(f"Ledger entries listed by ID, from our capture of {first.fetched('ledger.json')[:10]}: "
                 f"{summary['ledger_entries']:,}. ")
    parts.append(f"The dashboard's data file states {g['reported_claimed']:,} reported to maintainers and "
                 f"{g['patched_claimed']:,} patched (revision {g['revision']}).")
    return "".join(parts)


def r2_lines(ver: list[dict], summary: dict, hc: Counter) -> list[str]:
    """R2 counts as "last conclusive check, date", and, once the cards no longer carry the preimage,
    a plain statement of that."""
    dates = sorted({r["r2_last_conclusive_at"][:10] for r in ver if r.get("r2_last_conclusive_at")})
    when = (f"checked {dates[0]}" if len(dates) == 1 else
            f"checked between {dates[0]} and {dates[-1]}" if dates else "no conclusive check yet")
    lines = [f"- Revealed findings checked against their finding cards (rule R2): {len(ver)}. "
             f"Last conclusive check per finding ({when}): hash matches {hc.get('match', 0)}, "
             f"hash mismatches {hc.get('mismatch', 0)}, preimage withheld by the program "
             f"{hc.get('preimage_withheld', 0)}. No conclusive check yet: card or preimage could not be fetched "
             f"or read {hc.get('unavailable', 0)}, not checked {hc.get('not_checked', 0)}."]
    no_pre = [r for r in ver if r.get("r2_status_now") == "card no longer carries the preimage"]
    if no_pre:
        lines.append(f"- At revision {summary.get('revision')}, the program's finding cards no longer show the "
                     f"commitment hash, the committed date or the preimage in their provenance section. Cards "
                     f"fetched by us that no longer carry the preimage: {len(no_pre)}. Their hash results above are "
                     f"the last conclusive check, on the earlier copy of each card we hold.")
    return lines


def weekly_report(root: Path, run_date: str, sample: bool = False) -> str:
    root = Path(root)
    snaps, gaps = _rows(root, "snapshots"), _rows(root, "gaps")
    ver = _rows(root, "verification")
    summary = _rows(root, "summary")[0]
    mism, same = _archive_raw_results(root)
    ours = [s for s in snaps if s["source_kind"] == "our_capture"]
    latest = ours[-1]
    g = [x for x in gaps if x["source_kind"] == "our_capture"][-1]
    hc = Counter(r["hash_check"] for r in ver)
    title = "Sample lookups (5 findings)" if sample else "Weekly review report"
    L = [f"# {title}, {run_date}", "",
         "Generated by deterministic code from the files in `data/`. No language model wrote any part of this "
         "report. Quotations of the program's own words are marked with a bar and attributed.", "",
         "## Summary", "",
         f"- Latest snapshot in our captures: revision {latest['revision']}, as of {latest['as_of_utc']}, "
         f"first captured by us {latest['first_seen_by_us']}.",
         *r2_lines(ver, summary, hc),
         f"- Public-record lookups (rules R3 and R4), per finding: "
         + ", ".join(f"{k} {v}" for k, v in summary["lookups"].items()) + ".",
         f"- Identifiers found in public records: " + ", ".join(f"{k} {v}" for k, v in summary["ids_exist"].items()) + ".",
         ghsa_line(summary),
         f"- Fix merged into the default branch: " + ", ".join(f"{k} {v}" for k, v in summary["fix_merged"].items()) + ".",
         *([f"- Fixes not checked, by reason (read from the card): "
            + "; ".join(f"{v}: {k}" for k, v in summary["fix_check_reasons"].items()) + "."]
           if summary.get("fix_check_reasons") else []),
         *([f"- Card fix or advisory links that are not a commit or pull request, by kind (not checked as the "
            f"fix): " + "; ".join(f"{k} {v}" for k, v in summary["fix_links_not_checked_by_type"].items()) + "."]
           if summary.get("fix_links_not_checked_by_type") else []),
         f"- Internet Archive copies identical to ours after decompression: {len(same)}"
         + (f" ({'; '.join(same[:10])}{'; ...' if len(same) > 10 else ''})" if same else "") + ".",
         f"- Fully checked: {summary['checked_n']} of {summary['checked_of']}. A finding is fully checked when "
         "its hash check is conclusive (match, mismatch or preimage withheld), its identifiers are confirmed in "
         "public records or it has none, and whether its fix was merged has been determined.", ""]
    L += interval_section(summary)

    items = []
    if summary["program_revealed_count"] != summary["revealed"]:
        items.append(f"The dashboard's data file states {summary['program_revealed_count']} revealed findings. "
                     f"The dashboard's ledger lists {summary['revealed']} entries in the revealed tier. Both "
                     f"figures are recorded as found (revision {latest['revision']}).")
    for label, claimed, itemized, what in (
            ("patched", g["patched_claimed"], g["patched_itemized"], "ledger entries flagged fixed in response"),
            ("CVE records", g["cves_claimed"], g["cves_itemized"], "unique CVE IDs on ledger entries"),
            ("GitHub Security Advisories", g["ghsas_claimed"], g["ghsas_itemized"], "unique GHSA IDs on ledger entries"),
            ("reported to maintainers", g["reported_claimed"], g["reported_flagged_in_ledger"],
             "ledger entries flagged disclosed")):
        if claimed != itemized:
            items.append(f"The dashboard states {claimed} {label}. Its published ledger itemizes {itemized} "
                         f"({what}), revision {g['revision']}.")
    item = ledger_format_item(root, summary, g)
    if item:
        items.append(item)
    for r in ver:
        fid = r["finding_id"]
        if r["ids_exist"] == "not_found":
            missing = [i for i, d in r["ids_exist_detail"].items() if "exists" not in d.values()]
            items.append(f"The dashboard lists {', '.join(missing)} for {fid}. Public records show no record for "
                         f"{'it' if len(missing) == 1 else 'them'} in the GitHub Advisory Database or NVD.")
        if r["fix_merged"] == "no":
            items.append(f"The dashboard lists a fix for {fid} ({r['fix_url']}). Public records show it is not "
                         f"merged into the project's default branch. {r['notes'] or ''}".strip())
        for note in (r["notes"] or "").split(". "):
            if note.startswith("The ledger names project"):
                items.append(f"{fid}: {note.rstrip('.')}.")
        if r["lookup_status"] in ("lookup_unreadable", "rate_limited", "network_error", "github_refused_token"):
            items.append(f"Lookups for {fid} are incomplete ({r['lookup_status']}): {r['notes'] or 'see records/'}.")
    if mism:
        items.append(f"The Internet Archive's raw copy differed from ours {len(mism)} time(s), with the byte "
                     "comparison unresolved or showing a real content difference: "
                     + "; ".join(mism[:10]) + ("; ..." if len(mism) > 10 else "")
                     + ". The diagnostic for each is in that day's MANIFEST.json.")
    L += [REPORT_HEADING, "", f"{len(items)} item(s). Each needs a person to read the evidence before anything "
          "is said about it.", ""]
    L += [f"{n}. {t}" for n, t in enumerate(items, 1)]

    withheld = [r for r in ver if r["hash_check"] == "preimage_withheld"]
    if withheld:
        L += ["", "## Preimages withheld by the program", "",
              "These are not mismatches and not errors. Each card says the preimage is withheld; its words:", ""]
        for r in withheld:
            L += [f"- {r['finding_id']}, quoted from the program's finding card:", "",
                  f"> {r['withheld_statement']}", ""]
    L += ["", "## Evidence", "",
          "- Published tables: `data/` (column meanings in `data/schema/`).",
          "- Finding cards and per-card checks: `cards/<finding ID>/`.",
          "- Public-record responses as received: `records/` (sources and terms in `records/README.md`).",
          "- Raw captures and Internet Archive receipts: `captures/`.", ""]
    text = "\n".join(L)
    check_text(text, "weekly report")
    return text


def top_section(report: str, path: str) -> str:
    """The part of the report used as the pull request description."""
    head, sep, rest = report.partition(REPORT_HEADING)
    count = rest.strip().splitlines()[0] if sep else ""
    return head + (f"{REPORT_HEADING}\n\n{count} The full list is in `{path}`.\n" if sep else "")
