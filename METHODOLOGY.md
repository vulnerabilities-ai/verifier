# Methodology

Pinned definitions for this repository. They are copied from the build spec (`docs/pipeline-build-spec-v1.md`) and the data contract (`docs/design-handoff/`). If a definition changes, the change is dated here and logged in CORRECTIONS.md.

## What the pipeline never does

- Label a commitment or finding "overdue", "late" or "in violation". It reports intervals against the policy defaults and nothing more.
- State or imply intent, competence or motive.
- Use an Anthropic model to make a determination about Anthropic data. Hashes, counts and lookups run as deterministic code with tests.
- Publish a derived result about a specific finding without it passing through the weekly review pull request.
- Modify or delete a raw capture.

## R1. Capture (built in phase 1)

- **Source.** The base address is `https://red.anthropic.com/2026/cvd/`. Each run captures the dashboard page, `data/payload.json`, `data/ledger.json`, `about/index.html` and `archive/index.html`.
- **Conduct.**
  - The pipeline identifies itself with the User-Agent `vulnerabilities.ai-verifier/1.0 (+https://github.com/vulnerabilities-ai/verifier; verifier@vulnerabilities.ai)`.
  - It waits at least one second between requests to the same host.
  - It reads robots.txt for every host it touches before fetching anything: red.anthropic.com, www.anthropic.com (the monthly policy copy) and web.archive.org (Save Page Now). If any robots.txt disallows a path the run needs, the run stops before fetching and opens an issue for the maintainer to decide. A missing robots.txt (HTTP 404) means everything is allowed. A robots.txt that cannot be read (a server error) stops the run.
- **What is recorded.** The bytes are stored exactly as served. For each file, MANIFEST.json records:
  - the requested and final address and the HTTP status;
  - the ETag, Last-Modified and Content-Type, plus all response headers;
  - the size and the SHA-256;
  - the actual UTC fetch time. The scheduled cron time is never assumed, because scheduled runs can start late.
- **All or nothing.** The five files are fetched and validated before anything is written. A non-200 status, an empty file, invalid JSON or a page that is not HTML fails the run loudly, and nothing is stored except a log row.
- **Store only when changed.** If a file's bytes are identical (same SHA-256) to a copy already in the archive, the file is not saved again, and `stored_at` points to the existing copy. If a file changes more than once in one UTC day, later copies get a time suffix such as `payload.T142301Z.json`.
- **Internet Archive.** See the section below. An Archive problem never fails the run when the capture itself succeeded.
- **Capture log.** `captures/capture-log.csv` gets one row per run, whatever the outcome. Statuses:
  - `ok` (capture stored and an Archive receipt for every file asked about);
  - `archive-pending` (capture stored; at least one Archive receipt is still missing, so the run is green with a warning);
  - `ok-archive-failed` (used only by runs on November 8 and 9, 2026, before this rule changed);
  - `ok-with-errors` (the main capture is kept, but the backfill or policy copy failed);
  - `failed`;
  - `stopped-robots`;
  - `failed-test` and `passed-test`, for deliberate test runs with a different address. Test runs store nothing except the log row and never contact the Internet Archive.
- **Integrity.** `python -m verifier audit` checks that every stored file matches the SHA-256 in its manifest, and that every raw file is listed in a manifest. It runs on every pull request.

### Internet Archive receipts

The receipts are an outside check on our own fetch times. Our own archive does not depend on them.

- **What is saved.** Each run asks Save Page Now to save the dashboard page, `data/ledger.json` and `data/payload.json`, the files that hold the commitment hashes. Requests are at least 20 seconds apart. The pipeline uses authenticated Save Page Now when the repository secrets `IA_ACCESS_KEY` and `IA_SECRET_KEY` exist, and anonymous mode otherwise. The mode is recorded. The keys are never written or printed. The keys are sent only over https to `web.archive.org` and `archive.org`. If the Archive redirects a request anywhere else (another host or port, or from https to http), the keys are removed before the redirect is followed. The pipeline also refuses to send them to any other address in the first place.
- **Retries.** Requests that fail are retried in rounds after 1, 3 and 10 minutes, within a 30-minute budget. HTTP 429 is recorded as "Archive busy". Every attempt is recorded with its time and outcome.
- **Availability check.** After any failed or ambiguous request, the pipeline asks the Archive's availability API (`archive.org/wayback/available`) whether a snapshot dated at or after our fetch exists, and records the answer. This matters because a request can fail on our side while the Archive still makes the capture. On November 8, 2026, a snapshot was created two seconds after a request that returned an error.
- **Raw-copy check.** For every receipt, the pipeline fetches the Archive's raw copy (the `id_` form of the snapshot address, which serves the bytes as captured) and compares its SHA-256 with ours. It records `match`, `match_after_decoding`, `mismatch` or `unavailable`, plus the Archive's hash. `match_after_decoding` means the Archive delivered the same content encoded (for example gzip-compressed): after decompression it is identical to ours, and the method is recorded. A `mismatch` is a real content difference, or a difference not yet diagnosed. It is recorded as a fact, not judged; for example, the Archive may have captured a different version of the page.
- **Mismatch diagnostic.** When the bytes differ, the pipeline adds detail. If the diagnostic finds the Archive's copy identical to ours after decoding, the result is `match_after_decoding`, with the method. Otherwise it stays `mismatch`. Earlier records that say `mismatch` are never edited: when their diagnostic shows they are identical after decoding, a later note (`later-raw-reclassification`) records `match_after_decoding` and the method. The diagnostics so far all show gzip compression (ledger.json on Nov 9 and 10, payload.json on Nov 9, dashboard.html and ledger.json on Nov 11).
  - **Saved copy.** The Archive's raw bytes are saved under `captures/archive-raw/YYYY/MM/DD/`, never overwriting anything. Identical bytes already saved are referenced instead.
  - **What is recorded:** both sizes; the first differing byte position; whether both parse as JSON and are semantically identical; and whether the difference is only line endings, only whitespace, or only an encoding (byte-order mark, gzip, deflate, Brotli where available, Latin-1 or Windows-1252). A one-word summary sums it up.
  - **Earlier mismatches.** Those recorded before the diagnostic existed are diagnosed by a later run, as an appended `archive-raw-diagnostic` note.
  - **A diagnostic that could not reach the Archive** (for example, a timeout) does not count as done, and a later run tries it again.
  - **From a copy we already store.** If the Archive's bytes with exactly the SHA-256 recorded in the mismatch are already stored under `captures/archive-raw/` (for example, from a later receipt of another snapshot), the diagnostic is made from that copy, with no request to the Archive and whatever the record's age. Equal SHA-256 means equal bytes. The note names the stored copy.
- **Reused snapshots.** Save Page Now often returns an existing recent snapshot instead of making a new one. This happened on October 30, 2026 and in the November 8 and 9 runs. The pipeline records the timestamp exactly as returned. When it is earlier than our fetch, the receipt is marked `reused_existing_snapshot` with a negative `seconds_after_our_fetch`. A reused snapshot shows what the Archive held at its own timestamp. It is not a copy of our fetch, and the raw-copy check shows whether the bytes are the same.
- **Receipt window.** A snapshot found through the availability API counts as a receipt for our fetch only if it is dated no more than 24 hours after our fetch.
- **Later receipts.** Each run looks back 7 days for earlier runs still waiting for a receipt and asks the availability API again. It also retries raw-copy checks that were unavailable. Anything found is appended to that day's MANIFEST.json under `appended_notes`, with the date it was found. What was already written is never changed. Notes written from 2026-11-10 have the type `later-archive-receipt` (or `later-raw-check`); notes written earlier keep the type they were recorded with, because raw records are never edited, and the code reads both.
- **When it alerts.** An Archive problem alone never fails a run. An issue opens only if the capture itself failed, or if there has been no Archive receipt at all for 3 consecutive capture days. Later receipts count.

### Backfill of Anthropic's own archive

On the first run, the pipeline copies Anthropic's three dated snapshots (`snapshots/2026-05-22-1027`, `2026-08-26-1155`, `2026-10-02-1947`) under `captures/anthropic-archive/<label>/`. For each one it copies the index page, every `.json` file the page links to inside the same snapshot folder, and `data/payload.json` and `data/ledger.json` if present. Each manifest records Anthropic's snapshot label (`anthropic_snapshot_label`) and our own fetch time (`our_fetch_utc`) as separate fields.

**These are copies of Anthropic's own archive.** Our fetch time is when we copied them. It is not evidence of when we first saw anything, and these files are excluded from first-seen.

### Disclosure policy page

Once a month, the pipeline saves a dated copy of `https://www.anthropic.com/coordinated-vulnerability-disclosure` under `captures/policy/YYYY-MM/`, because the policy can change (rule R5).

## First seen by us

**Definition.** The UTC fetch time of the earliest daily capture (`captures/YYYY/MM/DD/`) whose stored files contain a hash, taken from that capture's manifest. Captures are daily, so the resolution is about a day.

**What counts as evidence, strongest first:**

1. **Our capture.** The raw bytes, their SHA-256 and the fetch time in the manifest, all committed to this public repository. The git commit date is an independent, though not tamper-proof, timestamp.
2. **A matching Internet Archive receipt.** A snapshot dated at or after our fetch, and within 24 hours of it, whose raw copy has the same SHA-256 as our file. This is an outside, third-party record that those exact bytes were public by the snapshot's time.
3. **A non-matching or reused receipt.** This shows only what the Archive held at its own timestamp. It supports the first-seen time only if the hash in question also appears in the Archive's copy. That check belongs to later phases, and is never assumed.

**What never counts:**
- the backfill copies under `captures/anthropic-archive/`;
- Anthropic's own dates (for example `committed_at`), which are Lab-reported;
- the cron time a run was scheduled for.

Our archive begins with a manual capture on October 30, 2026, whose exact fetch time and headers were not recorded.

## Phase 2: tables, cards and rule R2

The published tables in `data/` are rebuilt by `python -m verifier build` from `captures/` and `cards/`. The build is deterministic: the same archive and git history give the same files, and `generated_utc` is the latest capture time used, not the clock. The column definitions are in `data/schema/`, and the additions to the design team's data contract are in `docs/data-contract-additions-phase2.md`.

- **Snapshots.** A snapshot is either a distinct version of the program's data file in our own daily captures, or our copy of one of the program's own archived snapshots (`source_kind`). Copies of the program's archive never count as first-seen evidence.
- **First seen by us** (see above) is computed per hash from our own captures only. `first_seen_basis` also states the earliest independent evidence available at build time:
  - the GitHub commit time of the capture that first contained the hash (the first commit that introduced those exact bytes, read from the full git history; "not available" in a shallow or missing checkout);
  - the earliest Internet Archive snapshot of a `ledger.json` containing the hash, when one exists. When its raw copy is identical to ours after decompression, the text says "the Internet Archive's copy is identical to ours after decompression (gzip)". Only when the check is unavailable, or shows a real or undiagnosed mismatch, does the text say the byte comparison is unresolved.
- **Events** are the changes between consecutive snapshots in our own captures, dated by our capture time. Changes in copies of the program's archive are not events. Changes to the project, bug class or IDs of entries that are not revealed are never listed.
- **Withdrawals** are published in three views (by flag, by status, and by reason across all entries), with counts only. None is an error (see Known quirks).
- **Redaction.** No published file shows the project, bug class, finding ID or advisory IDs of an entry that is not revealed.

### Rule R2: commitment hashes (finding cards)

- **Which cards.** Cards are fetched only for revealed findings with no card yet, and known cards are re-checked every 30 days. Addresses tried, in order: `findings/<ID>.html`, `findings/<ID>/`, `findings/<ID>`. If none works, the attempts are recorded and the card is `unavailable`.
- **Fetch rules.** The same as for captures: robots.txt read first, at most one request per second, store-only-when-changed. Raw cards are never edited, and a changed card is stored as a new time-suffixed copy.
- **The preimage** comes from the card's download link (`data:` address, percent-decoded UTF-8). The fallback is the visible preimage text, re-serialized canonically: sorted keys, no whitespace between tokens, UTF-8, non-ASCII left unescaped (escaping it changes the hash).
- **The check.** SHA-3-512 of the preimage is compared with the ledger hash (from our latest capture that lists hashes; see "Ledger without commitment hashes" below) and with the hash printed on the card. The pipeline records the raw-bytes match, the canonical-rebuild match, and the outcome `match`, `mismatch` or `unavailable`, with its inputs.
- **When the card no longer carries the preimage (revision 45 on).** At revision 45 the program's finding cards no longer show the commitment hash, the committed date or the preimage in their provenance section. A conclusive result (`match`, `mismatch` or `preimage_withheld`) is never replaced by `unavailable`: when the card as fetched last carries no preimage and no withheld statement, the result is the last conclusive check, run again from the raw files on the earlier copy of the card we hold, with that copy's fetch time and file (`r2_last_conclusive_at`, `r2_last_conclusive_card`; `r2_status_now` says "card no longer carries the preimage"). If the current card carries a preimage that does not hash to the committed hash, or prints a hash other than the committed one, the result is a `mismatch` on the current card, and no earlier result is carried forward. Summary counts (`hash_matches`, `hash_mismatches`, `hash_preimage_withheld`) use the last conclusive result per finding, and `generated_utc` is never earlier than the card copies the build reads.
- **`cards/<ID>/verification.json`** also records the card's timeline as printed, the severities by source, and the links. When the patch date is earlier than "Discovered or logged", it adds a neutral note (quirk 6).
- **Unavailable results** always carry a plain reason, in `verification.json` (`r2.unavailable_reason`, with a code and words) and in the review pull request. The reasons:
  - the card could not be fetched (each address tried is listed);
  - the card has no preimage download link and no visible preimage text;
  - the download link could not be read (for example, base64 content that does not decode);
  - the visible preimage text is not valid JSON.

  A base64 `data:` link is decoded before hashing.
- **Review before main.** Card results reach main only through the weekly review pull request. The fetched raw cards are committed to the review branch even when the rebuild, tests or audit fail afterwards, so fetched evidence is never lost. The pull request title then says "checks failed", and its description begins with what failed. If the rebuild failed, `data/` and the cards' `verification.json` are left as they are on main.

## Phase 3: public records, intervals, severities, report and publishing

### Ledger without commitment hashes (revision 45 on)

- **What changed.** Since revision 45 (the dashboard states "Last updated 2026-12-05 01:38 UTC" at revision 45; first captured by us on 2026-12-08), the program's ledger no longer lists commitment hashes. It lists findings by identifier. The program's dashboard says: "Findings are now listed by identifier instead of a hash."
- **Where the hashes for checks come from.** Checks of revealed findings use the hashes from the last ledger we captured that listed them (captured 2026-12-07). Each verification row names that stored ledger (`ledger_hash_source`) and when we captured it (`ledger_hash_captured_utc`).
- **Our record.** Our earlier ledger captures are the only commitment record we hold. They are kept unedited under `captures/`, each with its SHA-256 in that day's manifest.
- **Findings revealed later.** A finding that no ledger listing hashes pairs with a hash is checked against the hash printed on its card, but only if one of our captures of the ledger listed that hash; the row names that capture. Otherwise the check is `unavailable`, with a plain reason.
- **Tables.** The commitments table keeps its rows by the hashes listed through revision 44. For revealed findings, its fields come from the latest ledger, matched by finding ID. Each row names the ledger capture its status comes from (`status_ledger_captured_utc`): for revealed findings, our first capture of the latest ledger by ID (2026-12-08); for all other rows, our last capture of a ledger listing the row's hash (2026-12-07). Entries listed in the ledgers before revision 45 cannot be matched with entries listed by ID: the earlier entries that were not revealed have no ID, and the entries listed by ID have no hash. Summary counts come from the latest ledger by ID; commitments table statuses come from the ledger named on each row. Events between ledgers that list findings by ID compare revealed findings by ID, on the fields both entries have. Entries that are not revealed get no per-entry events, as before.
- **The weekly report** states the program's sentence, quoted, and the counts as found: entries with hashes in our last capture that listed them, entries by ID in our first capture that lists them, and the dashboard's headline counts for reported and patched.

### R2: preimages withheld by the program

When a finding card says the preimage is withheld (a paragraph the program marks `preimage-withheld-banner`), the result is `preimage_withheld`. We quote the card's sentence verbatim, decoding only HTML entities, and attribute it to the card (its stored path and SHA-256). This is neither a mismatch nor an error. `unavailable` is kept for real fetch or read failures. On 2026-11-10, five cards were in this state: ANT-2026-7DG11TPA, A5580GNM, BRQZSDGZ, CN7KX43N and VS18SA90. When a card is re-checked and later carries the preimage, the hash is checked as usual.

### R3 and R4: public records

- **What is looked up.** For each CVE and GHSA ID on a revealed finding's ledger entry or card:
  - the GitHub Advisory Database (global advisories API), by GHSA ID and by CVE ID;
  - NVD (CVE API 2.0).
- **CVE IDs from the card.** A finding's `cve_ids` in `verification` include related CVEs that its finding card cites, for example CVE-2021-26031 on ANT-2026-HHD77M82. So the number of distinct CVE IDs in `verification` can be higher than `gaps.cves_itemized`, which counts only the ledger's own `cve_ids` and `corrected_cve_ids`.
- **What is recorded for R3:**
  - whether the record exists;
  - published and updated dates;
  - severity, and CVSS version and score;
  - CWE and GitHub's review status;
  - references and credits.

  The ledger's project and bug class are compared with the advisory's source and CWE, and differences are recorded without judgement.
- **R4: fix merged.** From the card's fix commit and pull request links, using GitHub's repository, commit, pull request and compare endpoints. "Fix merged" means the fix's pull request is merged into the project's default branch, or the commit is on the default branch. The date is the pull request's merge time. Only a GitHub commit in the card's fix section, or a GitHub pull request in its fix or advisory section, is checked as the fix. Anything else is recorded `not_checked`:
  - A commit under the card's advisory heading is not used as the fix link, and neither is a commit or pull request that the card mentions only in its text (for example, an earlier fix it calls incomplete).
  - When the fix or advisory section gives another kind of link, `fix_link_type_not_checked` names its kind (GitHub release tag, GitHub repository advisory, GitHub advisory, NVD page, or other). `notes` then says, for example: "The card's advisory link is a GitHub release tag, not a commit or pull request; it was not checked as the fix: <address>."
  - Every `not_checked` row has a `fix_check_reason`, read only from the links printed on the finding card. The reasons:
    - the card has no outside links;
    - its only outside links are NVD records;
    - it has no separate fix link and its advisory link is a GitHub commit;
    - it links a GitHub commit or pull request only in its text;
    - it links GitHub, but not a commit or pull request;
    - its fix is on another host;
    - its links are elsewhere;
    - a GitHub fix is linked but not yet looked up;
    - no card is available.
  - The summary and the weekly report count findings per reason and per link kind.
  - We do not infer a fix commit from a GitHub advisory's or NVD record's references, or from a commit the card does not give as its fix: such a link may be the fix, a related change or something else, and reading it as the fix would be a guess.
- **Storage.** Raw responses are kept under `records/` exactly as received, with every attempt in a MANIFEST. `records/README.md` names each source and its published terms. The maintainer will have counsel confirm those terms.
- **Exemption from robots.txt (the maintainer's decision, 2026-11-10).** Exactly two documented APIs are exempt: `api.github.com` and `services.nvd.nist.gov`. Their robots.txt files are written for web crawlers, not for API clients, so the pipeline follows their published API rules instead:
  - GitHub is used with the workflow's built-in token, within its rate limits;
  - NVD is used at one request every 8 seconds, without a key unless the maintainer approves one. NVD limits by address, and GitHub's runner addresses are shared, so on HTTP 429 the pipeline waits 35 seconds and retries up to 3 times before recording `rate_limited`. Rate-limited lookups go first on the next run. (The first full run met 429s at 5 requests per 30 seconds; the maintainer changed this on 2026-11-12.)
  - both receive the identifying User-Agent;
  - no new secret is used without asking the maintainer.

  Every other host (red.anthropic.com, www.anthropic.com, the Internet Archive) keeps the robots.txt check, and a test proves it.
- **GitHub refusing the token.** Some global advisories return HTTP 403 with the message "Resource not accessible by integration", while thousands of requests remain, so it is not a rate limit. This is recorded as `github_refused_token`, with GitHub's exact message. It does not stop other lookups, and a finding with it is not fully checked. The Verify workflow's `diagnose_403` input runs a diagnostic for up to 5 such IDs ("auto" picks the first 5 in sorted order). For each, it tries the same request without the Authorization header, one per 70 seconds and stopping at the first rate-limit response, and the repository advisory endpoint (`/repos/{owner}/{repo}/security-advisories/{ghsa_id}`) with the token. Raw responses go under `records/diagnostic/`, and outcomes go into a report on the `review/diagnose-403` branch. It uses only api.github.com, with no new host and no new secret.
- **No global-database entry.** The `diagnose_403` run of 2026-11-12 showed what the refusals mean. For all 5 IDs tried, the same global-advisory request without the token returned 404 "Not Found". So a 403 on the global advisory means GitHub's global advisory database has no entry for that ID. Since then:
  - **Confirming the absence.** Each refused ID is confirmed with the request without the token, one per 70 seconds, stopping at the first rate-limit answer and resuming on the next run (at most 45 minutes of such requests per run). A 404 there is recorded as `not_in_global_database`: "GitHub's global advisory database has no entry for this ID", with both responses as evidence. Until that confirmation has been made, the status stays `github_refused_token`.
  - **The repository's own advisory.** For those IDs, the pipeline looks up the repository's own security advisory (`/repos/{owner}/{repo}/security-advisories/{ghsa_id}`) with the token. The repository comes from the finding card's GitHub links. When several findings carry the same ID, every repository their cards link is looked up (until 2026-11-13 only the first finding's was used, so an ID shared with a card that links no repository was never looked up). If the token is refused there too, the same request is made without the token.
    - A repository advisory that returns 200 counts as the identifier existing in public records, and counts as confirmed for "fully checked". It is published as its own source in the `repo_advisory_*` columns (published, severity, CVE, CWEs, CVSS by version, state), never merged with the global-database fields.
    - If it can be read by neither route, the result is `lookup_unreadable`, with the exact responses.
    - If the card links no GitHub repository, the result is `no_repository_known`.
  - **Where the responses go.** The requests without the token are stored as separate records (`records/github/advisories-unauthenticated/`, and `.../security-advisories/<ID>/unauthenticated/`), so it is always clear which request carried the token.
- **Order of lookups, and no repeats.** Each run makes progress on what is unfinished before anything else, and does not repeat what is finished:
  - Lookups stopped by a rate limit go first, then lookups never made, failed or unreadable.
  - A lookup with a conclusive answer is not asked again for 7 days (the weekly refresh). Conclusive means found, not found, or the token refused. After 7 days it is refreshed, after all unfinished ones.
  - A request without the token that has been answered is not repeated for 30 days.
  - Requests without the token are ordered finding by finding, the findings needing the fewest requests first. A finding's global confirmation and repository advisory are asked together, so each request moves a finding towards complete. (Until 2026-11-13 they went in alphabetical order, global confirmations before any repository advisory. Run 43323868973 spent its 45 minutes on global confirmations and completed none of the 13 findings waiting for these lookups.)
  - The 45-minute budget for requests without the token is never exceeded, and what is left is asked first on the next run.
  - Each run starts from main. If the previous review pull request is not merged yet, its lookups (`records/` only) are carried over from the review branch, provided main's `records/` has not changed since. They are not requested again (`scripts/carry_over_records.sh`).
- **Rate limits.** The pipeline reads GitHub's rate-limit headers and spreads calls over the time remaining. It stops cleanly when fewer than 50 requests remain, or when GitHub answers that the limit is reached. Lookups not made are recorded `rate_limited`, the run does not fail, and the next run starts with them.
- **Tolerance.** A response with an unexpected shape, a missing field, a body that is not JSON, or an unexpected status never stops the run. It is kept as received, and the result is `lookup_unreadable` with a plain reason. Before the first full run, a `sample_only` run looks up 5 findings (wolfSSL first) so the real response shapes can be checked.
- **NVD notice.** *This product uses data from the NVD API but is not endorsed or certified by the NVD.*

### Fully checked

A finding counts as **fully checked** only when all three hold:
- its hash check is conclusive (`match`, `mismatch` or `preimage_withheld`);
- its identifiers are confirmed in public records, or it has none (`ids_exist` is `verified` or `not_applicable`);
- whether its fix was merged has been determined (`fix_merged` is `yes` or `no`).

A finding whose fix was not checked (`not_checked`, including findings whose card links no GitHub fix commit or pull request), or whose lookups were rate-limited or unreadable, is never counted as fully checked. A finding with no CVE or GHSA identifiers has `lookup_status` `no_identifiers`, not `ok`, because there was nothing to look up. The summary's `checked_n` of `checked_of` uses this definition. On 2026-11-10, before the first real lookups, it is 0 of 237.

### R5: intervals

- **The intervals.** From each card's timeline:
  - report = "Sent to maintainer";
  - patch = "Patch released";
  - reveal = "Publicly revealed";
  - merge = the R4 merge date.

  The days published are report to patch, patch to reveal, report to reveal, and report to merge.
- **The comparison.** Each interval is compared with a reference:
  - 90 days for report to patch, and 45 days for patch to reveal, from the policy page as we captured it on 2026-11-08 (`captures/policy/2026-11/policy.html`; the page states "Last updated Mar 6, 2026"). `policy_source` names that copy, pinned by its SHA-256, so a newer capture of the page does not change the attribution by itself. Our capture of 2026-12-01 (`captures/policy/2026-12/policy.html`; the page states "Last updated Nov 20, 2026") sets different timelines for vulnerabilities reported on or after January 1, 2027. The reference days are unchanged, and findings reported on or after 2027-01-01 are left out of the three comparisons; `left_out_reported_on_or_after_2027_01_01` in each comparison, and the weekly report, give how many;
  - 135 days for report to reveal, from the program's April post.

  The comparison is published only as counts, per interval:
  - within the reference: 0 days up to and including the reference (`within_from_zero`);
  - above the reference (`above`);
  - dated before the earlier-named event: fewer than 0 days (`dated_before_earlier_named_event`).

  These three add up to the findings with both dates. A finding missing either date is not counted. The signed day count for each finding is published unchanged. The older count `within` (at or under the reference, including the intervals dated before the earlier-named event) is kept for compatibility. Report to fix merge has no reference, so only its findings with both dates and those dated before the earlier-named event are counted. These are observed intervals, not compliance determinations: no finding is ever labelled overdue or in violation.

### CVSS scores: by version and by source

CVSS scores are published per version and per source, never merged into one and never chosen between.
- **GitHub.** `cvss_github_v31_score` and `cvss_github_v40_score` come from the advisory's `cvss_severities` (and `cvss`). `severity_github` is GitHub's own stated severity field, not derived from a score.
- **NVD.** An NVD record can hold more than one entry per version: NIST's own analysis (type Primary, source `nvd@nist.gov`) and the reporting authority's score (type Secondary). They are published in separate columns, so nothing is chosen between them:
  - **NIST's own:** `cvss_nvd_primary_v31_score` and `severity_nvd_primary_v31`, and `cvss_nvd_primary_v40_score` and `severity_nvd_primary_v40`.
  - **The reporting authority's:** `cvss_nvd_cna_v31_score`, `severity_nvd_cna_v31` and `cvss_nvd_cna_v31_source`, and the same for 4.0. A reporting-authority column is filled only when exactly one Secondary entry exists for that version. If there are several, it stays empty.
  - **Every** entry (any version, including 3.0 or 2.0 if present) is kept in `cvss_nvd_entries`, and every GitHub entry in `cvss_github_entries`, so nothing is hidden.
- **Absent means empty, never 0.0.** GitHub sends `{"vector_string": null, "score": 0.0}` for a version it has no score for. An object or entry without a vector string is a placeholder: it is absent, never a score of 0.0. A test checks that every published CVSS value has a matching entry with a vector string.

### R7: severity by source

Model, firm and maintainer severities come from the card. GitHub's stated severity, and the severities of NIST's own and the reporting authority's CVSS 3.1 and 4.0 entries in NVD, come from R3. They are never merged. `data/severity.csv` is the monthly count matrix (month of reveal × source × severity), with sources `model`, `firm`, `maintainer`, `github`, `nvd_primary_v31`, `nvd_primary_v40`, `nvd_cna_v31` and `nvd_cna_v40`.

### The weekly report and the wording guard

`reports/YYYY-MM-DD-weekly.md` is written by deterministic templates. No language model writes any part of it.

- **Needs human review.** Every difference from the program's own figures is listed there, written "The dashboard states X. Public records show Y.", with links and as-of dates. Where both figures come from the program, both sources are named; for example, its data file states 235 revealed and its ledger lists 237, and both are recorded as found.
- **The wording guard.** The build fails if our own text says "overdue", "late" or "violation", or states intent, competence or motive. Our own text means the report, the review pull request text, and published text fields. Verbatim quotations of the program are marked as quotes and exempt.

### Published files and where they go

- **Files.** `verification`, `severity`, `summary` (JSON only) and `programs` join the phase 2 files. Their columns are in `data/schema/` and `docs/data-contract-additions-phase3.md`.
- **Programs.** `programs` is kept by hand in `data/programs-manual.csv`, except anthropic-cvd's status and as_of, which come from the latest snapshot.
- **Publishing.** After each merge to main that changes `data/`, the Publish workflow:
  - mirrors `data/` to GitHub Pages, the public citation address;
  - builds `site-data.zip` (the files plus a SHA-256 manifest), which is attached to the run.

  The website bundles its own reviewed copy from the zip, and never fetches from Pages while it runs. Only merged data is published.

## Verification labels

- **Lab-reported:** only the lab says it, and we record it.
- **Corroborated:** a second public source agrees. This is not independent confirmation.
- **Independently verified:** we checked it ourselves against primary public records.

| Metric | Definition | Label |
| --- | --- | --- |
| Candidates | Anthropic's count of model-flagged items before triage | Lab-reported |
| Disclosed | Findings Anthropic says it sent to maintainers | Lab-reported, corroborated where a public advisory exists |
| Patched, lab count | Anthropic's "to our knowledge" figure | Lab-reported |
| Commitment recorded | The hash is present in the published ledger | Independently verified, with our first-seen time |
| Commitment matches | SHA-3-512 of the published preimage equals the ledger hash | Independently verified |
| Public ID exists | A CVE or GHSA record with that ID exists | Independently verified |
| Fix merged | The fix commit or pull request is merged into the default branch (R4) | Independently verified |
| Report, patch and reveal dates | Dates on Anthropic's finding card | Lab-reported |
| Intervals | Differences between those dates, and to the merge date | Lab-reported dates, merge date independently verified |
| Severity by source | Each source's own rating, never merged | Each source's own |
| Itemized share | Itemized divided by claimed, computed from published files | Independently verified computation |

## Published column names

Published data uses program-neutral names (approved by the maintainer on November 5, 2026), and every published file except `programs` starts with a `program` column (`anthropic-cvd` for this program). Anthropic's own field names stay unchanged in raw captures, cards and preimages, because the committed bytes must never change.

| Anthropic's source field | Published column |
| --- | --- |
| ant_id | finding_id |
| hash_or_ant_id (events) | hash_or_finding_id |
| claude_severity | model_severity |
| severity_claude (verification) | severity_model |
| anthropic_fix_rate_pct (snapshots) | program_fix_rate_pct |
| anthropic_revealed_count (snapshots) | program_revealed_count |

### Snapshot row (from payload.json)

| Published column | Source in payload.json |
| --- | --- |
| candidates | headline.analyzed |
| reviewed_by_firms | headline.triaged |
| confirmed_valid | headline.verified |
| true_positive_pct | headline.tpr_pct |
| reported_after_triage | headline.confirmed_reported |
| reported_without_review | headline.reported_without_review |
| reported_total | headline.disclosed |
| acknowledged | headline.acknowledged |
| patched_lab_count | headline.fixed_in_response |
| advisories, cves, ghsas | headline.advisories, headline.cves, headline.ghsas |
| projects_reported | project_count |
| ledger_entries | number of entries in ledger |
| revealed_entries | ledger entries whose reveal_tier is revealed |
| severity_agreement_n, severity_exact_agreement_pct, severity_within_one_band_pct | severity_matrix.n_vendor, exact_pct_vendor, within_one_pct_vendor |
| program_fix_rate_pct | fix_rate_pct (fixed of revealed, not of all disclosed; never published without that denominator) |
| program_revealed_count | revealed.count |

The `as_of_utc` field is shortened to whole seconds, as the data contract requires. The exact value stays in the raw capture.

## Known quirks (recorded, not fixed)

These were found in the October 30, 2026 capture of the October 2 snapshot (revision 35). Each becomes a test.

- **Revealed count.** 237 ledger entries are in the revealed tier, but the payload's revealed count is 235.
- **Disclosed.** 6,154 ledger entries are flagged disclosed, against a headline of 6,157.
- **Withdrawals are three valid views, and none is an error.** The phase 2 data records all three:
  - by the withdrawn flag: 243 entries (duplicate 83);
  - by status: 246 entries, which are the flagged 243 plus 3 with reason `report_withdrawn` and no flag;
  - counting the reason field across all entries, including the 2 with status `merged`: duplicate shows 85.
- **Fix rate.** `fix_rate_pct` (92.8) is 218 fixed of 235 revealed. It is not a fix rate for all disclosed findings.
- **Break in the time series.** Date conventions changed at the August 26, 2026 update (Pacific to UTC), and the card label "Reported to tracker" became "Discovered or logged". The time series is marked as broken at that point.
