"""nuclei adapter tests — the failure path is the point.

A dead nuclei (missing templates, broken install) exits non-zero with
empty stdout: the adapter must RAISE so the pipeline's error channel
records it — never report a silent zero-finding scan.
"""
import json
import os
import shutil
import stat
import tempfile
import types
import unittest
from pathlib import Path

from permesso.adapters.nuclei import NucleiAdapter

FINDING = ("{\"template-id\": \"xss-reflected\", "
           "\"matched-at\": \"http://t:80/?q=1\", "
           "\"info\": {\"name\": \"Reflected XSS\", \"severity\": \"high\", "
           "\"tags\": [\"xss\"], "
           "\"reference\": [\"https://cve.example\"]}}")


def _fake_nuclei(home: Path, body: str, rc: int) -> str:
    d = home / "fakebin"
    d.mkdir(exist_ok=True)
    script = d / "nuclei"
    script.write_text("#!/bin/sh\nprintf '%s' '" + body + "'\nexit " +
                      str(rc) + "\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(d)


class NucleiAdapterTest(unittest.TestCase):
    def setUp(self):
        self._home = Path(tempfile.mkdtemp(dir=os.path.expanduser("~"),
                                           prefix="nuclei-test-"))
        self.addCleanup(shutil.rmtree, self._home, ignore_errors=True)
        self.adapter = NucleiAdapter()
        self.spec = types.SimpleNamespace(
            host="t", ports=[80],
            base_urls=lambda: ["http://t:80"])
        self._old_path = os.environ.get("PATH")
        os.environ["PATH"] = _fake_nuclei(self._home, "", 0) + \
            os.pathsep + (self._old_path or "")

        def _restore():
            os.environ["PATH"] = self._old_path or ""
        self.addCleanup(_restore)

    def test_findings_parsed(self):
        os.environ["PATH"] = _fake_nuclei(self._home, FINDING, 0) + \
            os.pathsep + (self._old_path or "")
        findings = self.adapter.run(self.spec, {})
        self.assertEqual(len(findings), 1)
        f = list(findings)[0]
        self.assertEqual(f.title, "Reflected XSS")
        self.assertEqual(f.severity.name, "HIGH")
        self.assertEqual(f.category, "vuln")
        self.assertEqual(f.metadata["template-id"], "xss-reflected")
        self.assertEqual(f.references, ["https://cve.example"])

    def test_dead_nuclei_raises_not_silent_zero(self):
        """Regression: rc!=0 + empty stdout used to be swallowed as a
        clean zero-finding scan (the class of bug production keeps
        finding). It must raise into the pipeline error channel."""
        os.environ["PATH"] = _fake_nuclei(
            self._home, "", 1) + os.pathsep + (self._old_path or "")
        with self.assertRaises(RuntimeError) as cm:
            self.adapter.run(self.spec, {})
        self.assertIn("nuclei exit 1", str(cm.exception))

    def test_nonzero_with_output_still_parses(self):
        # nuclei may exit non-zero after partial output; keep the lines
        os.environ["PATH"] = _fake_nuclei(self._home, FINDING, 1) + \
            os.pathsep + (self._old_path or "")
        findings = self.adapter.run(self.spec, {})
        self.assertEqual(len(findings), 1)

    def test_clean_target_zero_findings_is_valid(self):
        findings = self.adapter.run(self.spec, {})  # rc 0, no output
        self.assertEqual(len(findings), 0)

    def test_unavailable_hint_documents_setup_step(self):
        os.environ["PATH"] = "/nonexistent"
        ok, reason = self.adapter.available()
        self.assertFalse(ok)
        self.assertIn("nuclei not found on PATH", reason)
        self.assertIn("update-templates", reason)


if __name__ == "__main__":
    unittest.main()
