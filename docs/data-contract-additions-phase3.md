# Data contract additions, phase 3

These additions apply on top of R-B (file 02), R-E (file 02) and `docs/data-contract-additions-phase2.md`. Where they differ, this file wins. The general rules are unchanged:
- every file comes in two forms, CSV and JSON, in the contract shape (summary is JSON only);
- empty values are `null` in JSON and empty in CSV, and are never shown as 0 or "none";
- lists are JSON arrays (JSON text in CSV);
- column names are program-neutral, and the program's own field names appear only as `source_field` in `data/schema/`.

All files below are real, built by the pipeline. They change only through a reviewed pull request.

## 1. A new hash-check state: `preimage_withheld`

`hash_check` (in `commitments` and `verification`) can now be:

| Value | Meaning | Page guidance |
| --- | --- | --- |
| `match` | The preimage hashes to the ledger hash. | "Commitment matches". |
| `mismatch` | It does not. Recorded as a fact. | Neutral wording. Never "error" or "failure". |
| `preimage_withheld` (new) | The program's own finding card says the preimage is withheld. `withheld_statement` holds the card's sentence, verbatim. | Show the quote, attributed: "The program's finding card states: '...'". Never call it a mismatch or an error. |
| `unavailable` | The card or its preimage could not be fetched or read. The reason is in the card's `verification.json` and the review. | "Could not be checked". |
| `not_checked` | No card checked yet. | A dash. |
| `not_applicable` | The commitment is not revealed (commitments only). | Hide. |

Today: 232 `match`, 5 `preimage_withheld`, 0 others.

## 2. verification (one row per revealed finding)

This file has the R-B columns, with neutral names (`finding_id`, `severity_model`). Additions:

| Field | Meaning | Example |
| --- | --- | --- |
| `r2_status_now` | **New.** `checked on current card` or `card no longer carries the preimage` (the card as fetched last has no preimage and no withheld statement; `hash_check` is then the last conclusive result, from an earlier copy of the card). Empty when neither applies. See section 10. | `card no longer carries the preimage` |
| `r2_last_conclusive_at` | **New.** When the card copy behind the last conclusive R2 result was fetched. `hash_checked_at` has the same value. | `2026-11-10T21:05:12Z` |
| `r2_last_conclusive_card` | **New.** The stored card file that result was run against. | `cards/ANT-2026-87DJGDRB/card.T210512Z.html` |
| `ledger_hash_source` | **New.** Our stored copy of the ledger the `hash` comes from, a path under `captures/`. See section 9. | `captures/2026/11/08/ledger.json` |
| `ledger_hash_captured_utc` | **New.** When we captured that ledger. | `2026-12-07T07:58:31Z` |
| `withheld_statement` | Only for `preimage_withheld`: the card's sentence, verbatim. It is a quotation of the program. | "The preimage for this commitment is withheld: ..." |
| `ids_exist` | `verified` (every ID has an entry in the GitHub global advisory database, NVD, or the repository's own advisory), `not_found` (in neither the GitHub Advisory Database nor NVD, both read), `not_applicable` (no IDs), `rate_limited`, `github_refused_token`, `no_repository_known`, `lookup_unreadable` or `not_checked`. (R-B had only `verified` and `not_checked`.) | `verified` |
| `ids_exist_detail` | Per ID and source (`github` = the global database, `nvd`, `repository_advisory`): `exists`, `not_found`, `not_in_global_database` (GitHub's global advisory database has no entry for this ID), `no_repository_known`, or the lookup status. | `{"GHSA-85fq-fc5f-7j7g": {"github": "not_in_global_database", "repository_advisory": "exists"}}` |
| `nvd_published` | Date NVD published the record. | `2026-06-25` |
| `fix_merged` | `yes`, `no`, `not_checked` (the card links no GitHub fix commit or pull request, or it was not looked up yet; see `fix_check_reason`), `not_applicable`, `rate_limited`, `github_refused_token` or `lookup_unreadable`. (R-B had `yes`, `no`, `not_checked` and `not_applicable`.) | `yes` |
| `fix_check_reason` | **New.** Only when `fix_merged` is `not_checked`: why, in plain words, read from the finding card's own links. Empty otherwise. The values are listed in section 8. | `the card's links are not GitHub commits or pull requests (it links GitHub, but not to a commit or pull request)` |
| `fix_link_type_not_checked` | **New.** When the card's fix or advisory section gives a link that is not a GitHub commit or pull request (and none that is): its kind. One of `GitHub release tag`, `GitHub repository advisory`, `GitHub advisory`, `NVD page`, `other`. That link is not checked as the fix; `notes` says so with the address. | `GitHub release tag` |
| `fix_merge_base` | The branch the fix's pull request was merged into. | `master` |
| `cvss_github_v31_score`, `cvss_github_v40_score` | The GitHub advisory's CVSS 3.1 and 4.0 scores. **Empty when GitHub has none, never 0.0.** | `7.5`, `6.3` |
| `cvss_github_entries` | Every CVSS entry in the GitHub advisory with a vector string (field, version, score, vector). | |
| `cvss_nvd_primary_v31_score`, `severity_nvd_primary_v31` | NIST's own CVSS 3.1 score and severity in the NVD record (type Primary, source `nvd@nist.gov`). | `7.5`, `HIGH` |
| `cvss_nvd_primary_v40_score`, `severity_nvd_primary_v40` | NIST's own CVSS 4.0 score and severity. | (empty for wolfSSL) |
| `cvss_nvd_cna_v31_score`, `severity_nvd_cna_v31`, `cvss_nvd_cna_v31_source` | The reporting authority's CVSS 3.1 score, severity and identifier as shown in the NVD record (type Secondary). Filled only when exactly one such entry exists; if several, empty (all are in `cvss_nvd_entries`). | `3.1`, `LOW`, `cve@gitlab.com` (Wireshark) |
| `cvss_nvd_cna_v40_score`, `severity_nvd_cna_v40`, `cvss_nvd_cna_v40_source` | The same for CVSS 4.0. | `6.3`, `MEDIUM`, `facts@wolfssl.com` (wolfSSL) |
| `cvss_nvd_entries` | Every CVSS entry in the NVD record, any version (including 3.0 or 2.0 if present), each with score, severity, source and type. | |
| `cwe_github`, `cwe_nvd` | CWE IDs from each source (lists). | `["CWE-125"]` |
| `advisory_review_status` | GitHub's `reviewed` or `unreviewed`. | `unreviewed` |
| `advisory_packages` | Packages the GitHub advisory names, as `ecosystem:name`. | |
| `repo_advisory_repository`, `repo_advisory_published`, `repo_advisory_severity`, `repo_advisory_cve_id`, `repo_advisory_cwes`, `repo_advisory_cvss_v31_score`, `repo_advisory_cvss_v40_score`, `repo_advisory_state`, `repo_advisory_read_with` | For a GHSA ID that GitHub's global advisory database has no entry for: the repository's own security advisory (repository taken from the card's links). **A separate source.** Never merge it with the GitHub global-database columns. CVSS is empty when absent, never 0.0. `read_with` is `token` or `no token`. | `jetty/jetty.project`, `2026-09-16`, `high`, `CVE-2026-19204`, `["CWE-770","CWE-789"]`, (empty), `8.7`, `published`, `token` |
| `lookup_status` | `ok` (every lookup read), `no_identifiers` (the finding has no CVE or GHSA ID, so there was nothing to look up; not the same as `ok`), `rate_limited` (resumes next run), `no_repository_known` (a GHSA ID has no global entry and the card links no repository), `github_refused_token` (GitHub answered HTTP 403 "Resource not accessible by integration" for the built-in token; not a rate limit; the exact message is in `notes`), `lookup_unreadable` (reason in `notes`), `network_error` or `not_checked`. | `ok` |
| `label_hash_check`, `label_ids_exist`, `label_fix_merged`, `label_dates`, `label_intervals`, `label_severity` | The verification label for each metric, from METHODOLOGY. | `Independently verified` |
| `notes` | Plain notes: differences between the ledger and public records (recorded, not judged), lookup reasons, card notes. | |

**Notes on the existing columns:**
- **`severity_github`** is the API's value. GitHub's website shows `medium` as "Moderate", so the page may show it that way, attributed to GitHub.
- **Severities from different sources are never merged into one.**
- **`days_report_to_patch`, `days_patch_to_reveal`, `days_report_to_reveal` and `days_report_to_merge`** are descriptive. **Never label a row "overdue", "late" or "in violation"**, and never colour a row by them. The comparison with the policy references is published only as counts, in `summary.interval_comparisons`.
- **`checked`** means "fully checked". It is `yes` only when all three hold:
  - the hash check is conclusive (`match`, `mismatch` or `preimage_withheld`);
  - the identifiers are confirmed in public records, or there are none (`ids_exist` is `verified` or `not_applicable`);
  - the fix's merge status was determined (`fix_merged` is `yes` or `no`).

  A finding whose fix was not checked is never fully checked. This drives "N of 237 fully checked", which is 0 of 237 until the first real lookups.

### CVSS columns: old names and new names

The first version of this file had one CVSS score per source. It is replaced by one column per CVSS version, because a single column hid the other version: wolfSSL has both 4.0 (6.3, medium) and 3.1 (7.5; NVD says HIGH).

| Old column (removed) | New columns |
| --- | --- |
| `cvss_github_score` + `cvss_github_version` | `cvss_github_v31_score`, `cvss_github_v40_score` (the version is in the name), plus `cvss_github_entries` |
| `cvss_nvd_score` + `cvss_nvd_version` | NIST's own: `cvss_nvd_primary_v31_score`, `cvss_nvd_primary_v40_score`. Reporting authority's: `cvss_nvd_cna_v31_score`, `cvss_nvd_cna_v40_score`, with `cvss_nvd_cna_v31_source` and `cvss_nvd_cna_v40_source`. Plus `cvss_nvd_entries` |
| `severity_nvd` | `severity_nvd_primary_v31`, `severity_nvd_primary_v40`, `severity_nvd_cna_v31`, `severity_nvd_cna_v40` |
| `cvss_nvd_v31_score`, `cvss_nvd_v40_score`, `severity_nvd_v31`, `severity_nvd_v40`, `cvss_nvd_v31_source`, `cvss_nvd_v40_source` (only in the first draft of this change, never merged) | replaced by the primary and cna columns above, so that no entry is chosen over another |
| `severity_github` | unchanged: GitHub's own stated severity |
| severity file `source` = `nvd` | `nvd_primary_v31`, `nvd_primary_v40`, `nvd_cna_v31`, `nvd_cna_v40` |

**Page guidance:**
- Show each version and source separately. Never pick one score as "the" score, and never average.
- An empty value means the source has no score for that version. Show a dash, never 0.0.
- Label NVD scores by who gave them: "NIST (NVD)" for the primary columns, and the reporting authority named in the `_source` column for the cna columns. Show them side by side, never as one score.

## 3. severity (new file)

There is one row per month of reveal, source and severity: the R7 count matrix.

| Field | Meaning | Example |
| --- | --- | --- |
| `program` | As everywhere. | `anthropic-cvd` |
| `month` | Month of the card's reveal date. | `2026-08` |
| `source` | `model`, `firm`, `maintainer`, `github` (GitHub's stated severity), `nvd_primary_v31` or `nvd_primary_v40` (NIST's own CVSS entry in NVD), `nvd_cna_v31` or `nvd_cna_v40` (the reporting authority's entry in NVD). | `maintainer` |
| `severity` | That source's own rating, lower-cased. `not_available` when the source has none. | `low` |
| `count` | Revealed findings. | `12` |

**Page guidance:** show the sources side by side, and never add them together.

## 4. summary (JSON only, one row)

This file has the R-B fields. Additions and clarifications:

| Field | Meaning | Today |
| --- | --- | --- |
| `revision` | The program's revision. | `40` |
| `hash_matches`, `hash_mismatches`, `hash_preimage_withheld` | From the last conclusive R2 result per finding (section 10). | `232`, `0`, `5` |
| `hash_card_no_preimage` | **New.** Revealed findings whose card, as fetched last, no longer carries the preimage. | `237` |
| `hash_checked_at_latest` | **New.** The latest fetch time of a card copy behind any finding's last conclusive R2 result. | `2026-11-10T21:08:13Z` |
| `ledger_lists_hashes` | **New.** Whether our latest capture of the program's ledger lists commitment hashes. See section 9. | `false` |
| `ledger_entries` | **New.** Entries in our latest capture of the ledger, as found. | `5072` |
| `last_ledger_with_hashes_captured_utc` | **New.** When we captured the last ledger that listed commitment hashes. | `2026-12-07T07:58:31Z` |
| `last_ledger_with_hashes_entries` | **New.** Entries in that ledger, as found. | `7349` |
| `revealed` | Ledger entries in the revealed tier (our count). | `237` |
| `program_revealed_count` | The revealed count in the program's own data file. **Both are shown as found; neither is "correct".** | `235` |
| `withdrawn`, `withdrawal_reasons` | Aliases of the by-status view, as the contract's names. | `419` |
| `withdrawn_by_flag`, `withdrawal_reasons_by_flag` | The flag view. | `415` |
| `withdrawn_by_status`, `withdrawal_reasons_by_status` | The status view (`none` when an entry has no reason). | `419` |
| `merged`, `merged_with_target` | Status merged, and how many name a target. | `1654`, `2` |
| `hash_preimage_withheld`, `hash_unavailable`, `hash_not_checked` | Counts of those states. | `5`, `0`, `0` |
| `reported_total`, `patched_lab_count`, `fixed_itemized` | The numerators and denominators of the shares below. | `5087`, `629`, `217` |
| `revealed_share_of_reported_pct` | revealed ÷ reported_total × 100. This is "findings with a record we can check". | `4.66` |
| `itemized_share_of_reported_pct` | **An exact alias of `revealed_share_of_reported_pct`** (the contract's name). | `4.66` |
| `fixed_itemized_share_of_patched_claimed_pct` | fixed_itemized ÷ patched_lab_count × 100. | `34.5` |
| `fixed_itemized_share_of_reported_pct` | fixed_itemized ÷ reported_total × 100. | `4.27` |
| `checked_n`, `checked_of` | Fully checked findings, and all revealed findings. Fully checked means: hash check conclusive (match, mismatch or preimage_withheld), identifiers confirmed or none, and fix_merged `yes` or `no`. | `0`, `237` |
| `ghsa_ids` | GHSA IDs on revealed findings: `total`; per global-database status (`exists`, `not_in_global_database`, ...); and, for those looked up there, per repository-advisory status (`exists`, `not_found`, `no_repository_known`, ...). | |
| `cvss_scores_present` | For each CVSS column, how many findings have a score. Absent scores are empty, never 0.0. | |
| `fix_merged`, `ids_exist`, `lookups` | Counts of verification rows per value. `lookups` counts `no_identifiers` separately from `ok`. | |
| `fix_check_reasons` | **New.** For findings whose `fix_merged` is `not_checked`: how many have each `fix_check_reason` (the plain reason text is the key). | `{"the card links no fix commit or pull request (the card has no outside links)": 28}` |
| `fix_links_not_checked_by_type` | **New.** How many findings have each `fix_link_type_not_checked`. | `{"GitHub release tag": 4, "GitHub repository advisory": 3, "NVD page": 2}` |
| `interval_comparisons` | For each interval, the reference in days (`reference_days`), the rows with both dates (`with_dates`), and counts. **New:** `within_from_zero` (0 days up to and including the reference) and `dated_before_earlier_named_event` (fewer than 0 days: dated before the earlier-named event). `within_from_zero` + `above` + `dated_before_earlier_named_event` = `with_dates`. `within` is kept for compatibility: at or under the reference, including the intervals dated before the earlier-named event. Report to fix merge has no reference, so only `with_dates` and **new** `dated_before_earlier_named_event`. | `{"reference_days": 45, "with_dates": 229, "within": 46, "above": 183, "within_from_zero": 45, "dated_before_earlier_named_event": 1}` |
| `policy_source` | Our dated copy of the policy page the references come from. | |

**More on `interval_comparisons`:**
- **The references:** 90 for report to patch, 45 for patch to reveal (both from the policy), and 135 for report to reveal (from the program's April post).
- **Descriptive only.** Use "within", "above" and "dated before the earlier-named event", with the note "Observed intervals, not compliance determinations." Never "overdue", "late", "violation", "early" or "error", and do not give a reason why a pair of dates is in that order.
- **Show `within_from_zero`, not `within`.** `within` is kept only for compatibility.

## 5. programs (CSV + JSON; R-E file 02)

- **Columns:** as in R-E: `program`, `name`, `operator`, `status`, `per_finding_record`, `publishes_summary`, `as_of`.
- **Today:** the maintainer's seven rows.
- **How it is kept:** by hand in `data/programs-manual.csv`. The build fills in only anthropic-cvd's `status` ("Dashboard last updated YYYY-MM-DD (revision N)") and `as_of` from the latest snapshot, so they never go stale.
- **Not published:** `programs-manual.csv` is the hand-kept source. Pages read `programs.json`.

## 6. Where the website gets the files

- **The citation address.** GitHub Pages mirrors `data/` from main after each reviewed merge. The address is `https://vulnerabilities-ai.github.io/verifier/data/...`.
- **The website's own copy.** **The website must not fetch from Pages while it runs.** Each reviewed website export bundles its own copy from `site-data.zip`, which holds:
  - the published files under `data/` (the website's data-files folder);
  - `MANIFEST.sha256.json`, with each file's SHA-256 and the source commit.
- **Where to find the zip:** on the Pages site (`site-data.zip`), and attached to each Publish run.
- **NVD notice.** Pages showing NVD-derived values must carry: *This product uses data from the NVD API but is not endorsed or certified by the NVD.*

## 7. GHSA IDs with no entry in GitHub's global advisory database

When GitHub refuses the workflow's token for a global advisory, the same request without the token tells whether the database has the ID. A 404 there gives `not_in_global_database`, which pages should show as the plain statement: **"GitHub's global advisory database has no entry for this ID."**

Such an ID can still exist as the repository's own security advisory. It is then confirmed through the `repo_advisory_*` columns, which are a separate source.

**Page guidance:**
- Show the repository advisory under its own heading, for example "Repository advisory (owner/repo)".
- Never fill the GitHub global-database fields from it.
- `no_repository_known` means the card links no GitHub repository, so the repository advisory could not be looked up. Show it as "could not be checked".

## 8. Why a fix was not checked (`fix_check_reason`)

When `fix_merged` is `not_checked`, `fix_check_reason` gives the reason, read only from the links printed on the finding card. "Outside links" means every web link on the card that leaves the program's own site (anthropic.com).

| Reason (exact text) | When |
|---|---|
| the card links no fix commit or pull request (the card has no outside links) | The card has no outside links at all. |
| the card links no fix commit or pull request (its only outside links are NVD records) | Every outside link is an NVD record. |
| the card has no separate fix link; its advisory link is a GitHub commit, which is not used as the fix link | The card has no fix section link, and the link under its ADVISORY heading is a GitHub commit. That commit is **not** checked as the fix. |
| the card's fix link is not a GitHub commit or pull request; its advisory link is a GitHub commit, which is not used as the fix link | As above, but the card also has a fix link of another kind. |
| the card has no fix or advisory link that is a GitHub commit or pull request; it links a GitHub commit or pull request only in its text, which is not used as the fix link | For example, the card's analysis names an earlier fix that it calls incomplete. |
| the card's links are not GitHub commits or pull requests (it links GitHub, but not to a commit or pull request) | The card links GitHub (for example a release tag, a repository advisory, a global advisory, a source file or the repository itself), but no commit or pull request anywhere. |
| the card's fix link is not on GitHub | The card links nothing on GitHub, and its fix section links another host (for example GitLab). These are not looked up. |
| the card's links are not GitHub commits or pull requests | The card has outside links, none on GitHub and not only NVD, and no fix link elsewhere. |
| the card links a GitHub fix, which has not been looked up yet | A GitHub commit or pull request is linked but no lookup has been made yet. |
| no copy of the finding card is available | No card could be fetched. |
| the card's links were not recorded when it was read | The card's stored reading has no list of links (not expected after a rebuild). |

**The note on links not checked.** When the card's fix or advisory section gives a link that is not a commit or pull request, `notes` names its kind, for example: *"The card's advisory link is a GitHub release tag, not a commit or pull request; it was not checked as the fix: https://github.com/libjxl/libjxl/releases/tag/v0.12.0."* (This replaces the earlier note "Fix address (not on GitHub, not checked)", which was wrong for GitHub links.)

**We never infer a fix commit from a GitHub advisory or an NVD reference, or from a commit the card does not give as its fix link.** A reference there is not shown as the fix. That may be added later as a separate, labelled column.

**Page guidance:** show the reason next to "Fix merged: not checked", and show `summary.fix_check_reasons` and `summary.fix_links_not_checked_by_type` as small tables of counts.

## 9. Ledger without commitment hashes (revision 45 on)

- **Since revision 45 the ledger no longer lists commitment hashes.** The program lists findings by identifier. Its dashboard says: *"Findings are now listed by identifier instead of a hash."* At revision 45 the dashboard states "Last updated 2026-12-05 01:38 UTC". We first captured this format on 2026-12-08.
- **Checks of revealed findings use hashes from the last ledger we captured that listed them** (captured 2026-12-07). `verification.ledger_hash_source` and `verification.ledger_hash_captured_utc` name that capture.
- **Our earlier ledger captures are the only commitment record we hold.**
- **`commitments`** keeps its rows by the hashes listed through revision 44; revealed findings' fields follow the latest ledger, by finding ID.
- **`commitments.status_ledger_captured_utc`** (**new**, time) names the ledger capture each row's status comes from: `2026-12-08T07:43:47Z` (our first capture of the ledger by ID) for the 237 revealed findings, and `2026-12-07T07:58:31Z` (our last capture of a ledger listing the row's hash) for all other rows. Entries listed before revision 45 cannot be matched with entries listed by ID: the earlier entries that were not revealed have no ID, and the entries listed by ID have no hash.
- **Summary counts come from the latest ledger by ID; commitments table statuses come from the ledger named on each row.**
- **Page guidance:** show `summary.ledger_entries` and `summary.last_ledger_with_hashes_entries` as found, side by side, with the program's sentence quoted. Do not describe the difference between the two counts or give a reason for the change.

## 10. Hash checks when the cards no longer carry the preimage (revision 45 on)

- **What the cards show.** At revision 45 the program's finding cards no longer show the commitment hash, the committed date or the preimage in their provenance section. Our weekly run of 2026-12-13 fetched such a copy of every revealed finding's card.
- **The rule.** A conclusive R2 result (`match`, `mismatch` or `preimage_withheld`) is never replaced by `unavailable`. When the card as fetched last carries no preimage, `hash_check` is the last conclusive result from an earlier copy of that card; `hash_checked_at` and `r2_last_conclusive_at` give that copy's fetch time, and `r2_last_conclusive_card` names the file.
- **A changed hash is still flagged.** If the current card carries a preimage that does not hash to the committed hash, or prints a hash other than the committed one, the result is a `mismatch` on the current card, and no earlier result is carried forward.
- **`generated_utc`** is never earlier than the card copies the build reads.
- **Page guidance:** show hash results as "last conclusive check" with its date, and show `r2_status_now` beside it.

