import unittest

from permesso.report.html import render

DOC = {
    "version": "0.1.0",
    "host": "demo.local",
    "ports": [80],
    "started_at": "2026-11-26T01:00:00+00:00",
    "finished_at": "2026-11-26T01:00:05+00:00",
    "authorization": {"owner": "owner@example.com", "scope": "host",
                      "issued_at": "2026-11-26T00:00:00+00:00",
                      "expires_at": "2026-12-26T00:00:00+00:00"},
    "summary": "Scan of demo.local found 0 critical, 1 high...",
    "counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFO": 0},
    "skipped": [{"adapter": "nuclei", "reason": "nuclei not found on PATH."}],
    "errors": [],
    "findings": [
        {"id": "SEC-1", "title": "Expired cert <script>alert(1)</script>",
         "severity": "HIGH", "source": "passive", "target": "https://demo.local",
         "category": "tls", "evidence": "<img src=x onerror=alert(2)>",
         "remediation": "Renew.", "references": ["https://example.com/a"],
         "metadata": {"t": "<b>"}},
        {"id": "SEC-2", "title": "Missing header", "severity": "MEDIUM",
         "source": "passive", "target": "http://demo.local", "category": "headers",
         "evidence": "", "remediation": "", "references": [], "metadata": {}},
    ],
}


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.html = render(DOC)

    def test_provenance_defaults_for_legacy_docs(self):
        # DOC has no issuer/scheme/key_id: must render as self · HMAC
        self.assertIn("Consent issuer", self.html)
        self.assertIn("self · HMAC", self.html)

    def test_provenance_ed25519_third_party(self):
        doc = dict(DOC)
        doc["authorization"] = dict(DOC["authorization"], **{
            "issuer": "nullaosta", "scheme": "ed25519", "key_id": "abc123def456",
        })
        out = render(doc)
        self.assertIn("nullaosta · Ed25519 · key abc123def456", out)

    def test_contains_target_and_counts(self):
        self.assertIn("demo.local", self.html)
        self.assertIn("HIGH 1", self.html)
        self.assertIn("Checks skipped", self.html)
        self.assertIn("nuclei not found on PATH", self.html)

    def test_evidence_is_escaped(self):
        self.assertNotIn("<script>alert(1)</script>", self.html)
        self.assertIn("&lt;script&gt;", self.html)
        self.assertNotIn("<img src=x", self.html)

    def test_references_rendered(self):
        self.assertIn('href="https://example.com/a"', self.html)


class UsedNoticeTests(unittest.TestCase):
    """The checks actually used are shown above the skipped ones."""

    def test_used_notice_lists_checks_in_english(self):
        out = render({**DOC, "used": ["passive", "testssl"]})
        self.assertIn("Checks run", out)
        self.assertIn("passive", out)
        self.assertIn("testssl", out)

    def test_used_notice_in_italian(self):
        out = render({**DOC, "used": ["passive"]}, {"language": "it"})
        self.assertIn("Controlli eseguiti", out)

    def test_used_notice_precedes_the_skipped_notice(self):
        doc = {**DOC, "used": ["passive"],
               "skipped": [{"adapter": "wordpress",
                            "reason": "WordPress non rilevato (test)"}]}
        out = render(doc)
        self.assertLess(out.index("Checks run"), out.index("Checks skipped"))

    def test_legacy_document_without_used_renders_no_block(self):
        out = render(DOC)
        self.assertNotIn("Checks run", out)

    def test_used_names_are_escaped(self):
        out = render({**DOC, "used": ["<script>alert(1)</script>"]})
        self.assertIn("&lt;script&gt;", out)
        self.assertNotIn("<script>alert(1)</script>", out)

    def test_notice_items_are_well_formed(self):
        """Regression: a refactor once dropped the closing </li> from
        skipped items (browsers auto-close, but report consumers like
        the PDF renderer should get well-formed HTML)."""
        doc = {**DOC, "used": ["passive"],
               "skipped": [{"adapter": "wordpress",
                            "reason": "WordPress non rilevato (test)"}]}
        out = render(doc)
        self.assertEqual(out.count("<li>"), out.count("</li>"))


if __name__ == "__main__":
    unittest.main()
