"""Security hardening: link classification by parsed host (CodeQL alert 3), and script/style end
tags with spaces or attributes (CodeQL alerts 1 and 2). All addresses and pages here are INVENTED
test inputs."""

import unittest
from pathlib import Path

from verifier.build.phase3 import _last_updated
from verifier.r2 import is_ghsa_link, is_nvd_link, parse_card
from verifier.report import _visible_text

ROOT = Path(__file__).resolve().parents[1]


class NvdLinks(unittest.TestCase):
    def test_real_host_is_classified(self):
        self.assertTrue(is_nvd_link("https://nvd.nist.gov/vuln/detail/CVE-2026-12340"))
        self.assertTrue(is_nvd_link("https://NVD.nist.gov/vuln/detail/CVE-2026-12340"))  # hosts are case-insensitive

    def test_look_alike_or_contained_string_is_not(self):
        for u in ("https://nvd.nist.gov.evil.example/vuln/detail/CVE-2026-1",  # look-alike host
                  "https://evilnvd.nist.gov.example/x",
                  "https://evil.example/nvd.nist.gov/vuln/detail/CVE-2026-1",  # only in the path
                  "https://evil.example/?next=https://nvd.nist.gov/",           # only in the query
                  "https://evil.example/#nvd.nist.gov",                         # only in the fragment
                  "https://nvd.nist.gov@evil.example/x",                        # user info, other host
                  "not a url nvd.nist.gov"):
            self.assertFalse(is_nvd_link(u), u)


class GhsaLinks(unittest.TestCase):
    def test_real_host_and_path_are_classified(self):
        self.assertTrue(is_ghsa_link("https://github.com/advisories/GHSA-q349-x427-xg3w"))

    def test_look_alike_or_contained_string_is_not(self):
        for u in ("https://github.com.evil.example/advisories/GHSA-aaaa-bbbb-cccc",  # look-alike host
                  "https://gist.github.com/advisories/GHSA-aaaa-bbbb-cccc",        # other host
                  "https://evil.example/github.com/advisories/GHSA-aaaa-bbbb-cccc",  # only in the path
                  "https://evil.example/?u=github.com/advisories/GHSA-aaaa-bbbb-cccc",
                  "https://github.com@evil.example/advisories/GHSA-aaaa-bbbb-cccc",
                  "https://github.com/owner/repo/security/advisories/GHSA-aaaa-bbbb-cccc",  # repository advisory
                  "https://github.com/advisoriesx/GHSA-aaaa-bbbb-cccc"):
            self.assertFalse(is_ghsa_link(u), u)

    def test_parse_card_uses_the_host_checks(self):
        card = ('<html><body>'
                '<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-1">a</a>'
                '<a href="https://nvd.nist.gov.evil.example/vuln/detail/CVE-2026-2">b</a>'
                '<a href="https://evil.example/nvd.nist.gov/x">c</a>'
                '<a href="https://github.com/advisories/GHSA-aaaa-bbbb-cccc">d</a>'
                '<a href="https://github.com.evil.example/advisories/GHSA-dddd-eeee-ffff">e</a>'
                '<a href="https://evil.example/github.com/advisories/GHSA-gggg-hhhh-iiii">f</a>'
                '</body></html>').encode()
        links = parse_card(card)["links"]
        self.assertEqual(links["nvd"], ["https://nvd.nist.gov/vuln/detail/CVE-2026-1"])
        self.assertEqual(links["ghsa"], ["https://github.com/advisories/GHSA-aaaa-bbbb-cccc"])


class EndTags(unittest.TestCase):
    PAGE = ("<html><head><script>var s = 'Last updated Jan 1, 2000';</script >"
            "<style>.x{content:'Last updated Feb 2, 2001'}</style foo>"
            "<SCRIPT type='x'>Last updated Mar 3, 2002</SCRIPT\n>"
            "</head><body><p>Last updated Mar 6, 2026</p></body></html>")

    def test_report_strips_script_and_style_with_spaced_or_attributed_end_tags(self):
        text = _visible_text(self.PAGE.encode())
        self.assertNotIn("Jan 1, 2000", text)
        self.assertNotIn("Feb 2, 2001", text)
        self.assertNotIn("Mar 3, 2002", text)
        self.assertIn("Last updated Mar 6, 2026", text)

    def test_policy_date_ignores_script_and_style_with_such_end_tags(self):
        self.assertEqual(_last_updated(self.PAGE.encode()), "Mar 6, 2026")

    def test_plain_end_tags_still_match(self):
        page = b"<script>Last updated Jan 1, 2000</script><p>Last updated Mar 6, 2026</p>"
        self.assertEqual(_last_updated(page), "Mar 6, 2026")
        self.assertNotIn("Jan 1, 2000", _visible_text(page))

    def test_real_policy_copy_unchanged(self):
        page = (ROOT / "captures/policy/2026-11/policy.html").read_bytes()
        self.assertEqual(_last_updated(page), "Mar 6, 2026")


class Files(unittest.TestCase):
    def test_security_policy_and_cooldown(self):
        sec = (ROOT / "SECURITY.md").read_text()
        self.assertTrue(sec.startswith("# Security policy\n\n## Reporting a vulnerability\n"))
        self.assertIn('choose "Report a vulnerability"', sec)
        dep = (ROOT / ".github/dependabot.yml").read_text()
        self.assertIn("  - package-ecosystem: github-actions\n", dep)
        self.assertIn("    cooldown:\n      default-days: 7\n", dep)


if __name__ == "__main__":
    unittest.main()
