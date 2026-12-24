# Corrections

Published data is never changed silently. Every correction is dated here, with what changed, why, and the commit. Git history keeps every earlier version, except that the history was re-published on 2026-12-01 (see below).

| Date (UTC) | What changed | Why | Commit |
| --- | --- | --- | --- |
| 2026-12-24 | `summary.policy_source` now names the copy of the policy page the 90- and 45-day references were taken from (`captures/policy/2026-11/policy.html`, which states "Last updated Mar 6, 2026"). It had named the newest capture (`captures/policy/2026-12/policy.html`, "Last updated Nov 20, 2026"). The three interval comparisons now leave out findings reported on or after 2027-01-01 (none so far). No reference day, count or percentage changed. | The newest copy sets different timelines for vulnerabilities reported on or after January 1, 2027, so it is not the source of the reference days. | Handoff C-2026-12-24-REV45-1 (branch `claude/rev45-followups`) |
| 2026-12-01 | Repository history re-published. Personal identifiers were removed from commit author fields and from the wording of some provenance notes. No captured data, hash or figure changed. Commit signatures and old pull request numbers did not carry over. | To remove the maintainer's personal identifiers from the public record. | Whole history |
