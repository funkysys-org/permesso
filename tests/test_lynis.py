"""lynis adapter tests — the report parser must be honest.

Lynis installed but never run (no report) and an unrecognized report
are RECORDED skips, never silent zero-finding audits.
"""
import os
import tempfile
import types
import unittest
from pathlib import Path

from permesso.adapters.lynis import LynisAdapter

REPORT = (
    "# lynis report\n"
    "hardening_index=62\n"
    "warning[]=SSH-7408|Enable protocol 2\n"
    "warning[]=CRYP-7902|Weak cipher\n"
    "suggestion[]=SSH-7480|Use strong MACs\n"
    "suggestion[]=FILE-6363|Check permissions\n"
)


class LynisAdapterTest(unittest.TestCase):
    def setUp(self):
        self.adapter = LynisAdapter()
        self._cwd = os.getcwd()
        # clean cwd: the adapter also looks at ./lynis-report.dat
        self._tmp = tempfile.mkdtemp(dir=os.path.expanduser("~"),
                                     prefix="lynis-test-")
        os.chdir(self._tmp)
        self.addCleanup(os.chdir, self._cwd)
        self.spec = types.SimpleNamespace(host="srv.example.com",
                                          ports=[22],
                                          base_urls=lambda: [])

    def _report(self, body: str) -> str:
        p = Path(self._tmp) / "lynis-report.dat"
        p.write_text(body)
        return str(p)

    def test_no_report_is_a_visible_skip(self):
        findings = self.adapter.run(self.spec, {})
        self.assertEqual(len(findings), 0)
        self.assertIn("report lynis non trovato", self.adapter.skip_reason)

    def test_findings_parsed(self):
        findings = self.adapter.run(
            self.spec, {"lynis_report": self._report(REPORT)})
        self.assertEqual(self.adapter.skip_reason, "")
        titles = [f.title for f in findings]
        self.assertTrue(any("hardening index: 62" in t for t in titles))
        self.assertEqual(sum("Lynis warning" in t for t in titles), 2)
        self.assertEqual(
            sum("hardening suggestion" in t for t in titles), 2)

    def test_low_index_is_high_severity(self):
        findings = self.adapter.run(
            self.spec, {"lynis_report": self._report("hardening_index=40\n")})
        idx = [f for f in findings if "hardening index" in f.title][0]
        self.assertEqual(idx.severity.name, "HIGH")

    def test_unrecognized_report_is_a_visible_skip(self):
        findings = self.adapter.run(
            self.spec, {"lynis_report": self._report("total garbage\n")})
        self.assertEqual(len(findings), 0)
        self.assertIn("non riconosciuto", self.adapter.skip_reason)


if __name__ == "__main__":
    unittest.main()
