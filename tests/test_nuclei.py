"""nuclei adapter tests — profiles, failure path and evidence.

A dead nuclei (missing templates, broken install) exits non-zero with
empty stdout: the adapter must RAISE so the pipeline's error channel
records it — never report a silent zero-finding scan.
"""
import json
import os
import shlex
import shutil
import stat
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from permesso import __version__
from permesso.adapters.nuclei import NucleiAdapter

FINDING = ("{\"template-id\": \"xss-reflected\", "
           "\"matched-at\": \"http://t:80/?q=1\", "
           "\"info\": {\"name\": \"Reflected XSS\", \"severity\": \"high\", "
           "\"tags\": [\"xss\"], "
           "\"reference\": [\"https://cve.example\"]}}")

RICH_FINDING = json.dumps({
    "template-id": "CVE-2024-1234",
    "matched-at": "http://t:80/login",
    "matcher-name": "cve-2024-1234-xss",
    "extracted-results": ["payload"],
    "ip": "1.2.3.4",
    "timestamp": "2026-12-09T12:00:00Z",
    "curl-command": "curl -s http://t:80/login",
    "info": {
        "name": "Example CVE",
        "severity": "high",
        "tags": ["cve", "xss"],
        "reference": ["https://cve.example"],
        "classification": {
            "cve-id": ["CVE-2024-1234"],
            "cwe-id": ["CWE-79"],
            "cvss-score": 7.5,
            "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        },
    },
})


def _fake_nuclei(home: Path, body: str, rc: int) -> str:
    d = home / "fakebin"
    d.mkdir(exist_ok=True)
    (d / "calls.log").unlink(missing_ok=True)
    (d / "out.jsonl").write_text(body)
    script = d / "nuclei"
    script.write_text(
        "#!/bin/sh\n"
        f"echo CALL >> {shlex.quote(str(d / 'calls.log'))}\n"
        f"for a in \"$@\"; do printf '%s\\n' \"$a\" >> "
        f"{shlex.quote(str(d / 'calls.log'))}; done\n"
        f"cat {shlex.quote(str(d / 'out.jsonl'))}\n"
        f"exit {rc}\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(d)


def _invocations(home: Path) -> list[list[str]]:
    log = home / "fakebin" / "calls.log"
    if not log.exists():
        return []
    calls: list[list[str]] = []
    current: list[str] | None = None
    for line in log.read_text().splitlines():
        if line == "CALL":
            current = []
            calls.append(current)
        elif current is not None:
            current.append(line)
    return calls


class NucleiAdapterTest(unittest.TestCase):
    def setUp(self):
        self._home = Path(tempfile.mkdtemp(dir=os.path.expanduser("~"),
                                           prefix="nuclei-test-"))
        self.addCleanup(shutil.rmtree, self._home, ignore_errors=True)
        self.adapter = NucleiAdapter()
        self.spec = types.SimpleNamespace(
            host="t", ports=[80, 443],
            base_urls=lambda: ["http://t:80", "https://t:443"])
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

    def test_safe_profile_is_default_and_uses_one_invocation(self):
        self.adapter.run(self.spec, {})
        calls = _invocations(self._home)
        self.assertEqual(len(calls), 1)
        args = calls[0]
        self.assertEqual(args[args.index("-u") + 1],
                         "http://t:80,https://t:443")
        for flag in ("-jsonl", "-silent", "-no-color", "-duc", "-ni", "-dr",
                     "-omit-raw", "-omit-template"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("-rl") + 1], "20")
        self.assertEqual(args[args.index("-c") + 1], "10")
        self.assertEqual(args[args.index("-mhe") + 1], "10")
        self.assertEqual(args[args.index("-timeout") + 1], "10")
        self.assertEqual(args[args.index("-retries") + 1], "1")
        self.assertEqual(args[args.index("-severity") + 1],
                         "low,medium,high,critical")
        self.assertIn(
            f"User-Agent: Permesso/{__version__} "
            "(+https://permesso.funkysys.org)", args)

    def test_deep_profile_keeps_safety_and_all_severities(self):
        self.adapter.run(self.spec, {"nuclei_profile": "deep"})
        args = _invocations(self._home)[0]
        self.assertNotIn("-severity", args)
        self.assertEqual(args[args.index("-rl") + 1], "40")
        self.assertEqual(args[args.index("-c") + 1], "20")
        self.assertEqual(args[args.index("-timeout") + 1], "12")
        self.assertIn("-ni", args)
        self.assertIn("-dr", args)

    def test_unknown_profile_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown nuclei profile"):
            self.adapter.run(self.spec, {"nuclei_profile": "aggressive"})

    def test_rich_evidence_is_preserved_without_raw_traffic(self):
        os.environ["PATH"] = _fake_nuclei(
            self._home, RICH_FINDING, 0) + os.pathsep + (self._old_path or "")
        f = list(self.adapter.run(self.spec, {}))[0]
        self.assertEqual(f.metadata["matcher-name"], "cve-2024-1234-xss")
        self.assertEqual(f.metadata["extracted-results"], ["payload"])
        self.assertEqual(f.metadata["ip"], "1.2.3.4")
        self.assertEqual(f.metadata["curl-command"],
                         "curl -s http://t:80/login")
        self.assertEqual(f.metadata["cve-id"], ["CVE-2024-1234"])
        self.assertEqual(f.metadata["cwe-id"], ["CWE-79"])
        self.assertEqual(f.metadata["cvss-score"], 7.5)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
                      f.references)
        self.assertNotIn("request", f.metadata)
        self.assertNotIn("response", f.metadata)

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


class NucleiProfileCliTests(unittest.TestCase):
    def _run_scan(self, extra):
        from permesso import cli
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        captured = {}

        def fake_run(spec, key, opts):
            captured.update(opts)
            return None, {"counts": {}, "findings": [], "skipped": []}

        argv = ["scan", "--target", "example.com",
                "--key-path", str(tmp / "key"),
                "--auth-dir", str(tmp / "auth"),
                "--out", str(tmp / "out.html"),
                "--json", str(tmp / "scan.json")] + extra
        with mock.patch("permesso.cli.run_scan", side_effect=fake_run), \
             mock.patch("permesso.cli.load_branding", return_value={}), \
             mock.patch("permesso.cli.render", return_value="<html>"):
            rc = cli.main(argv)
        self.assertEqual(rc, 0)
        return captured

    def test_cli_defaults_to_safe(self):
        self.assertEqual(self._run_scan([])["nuclei_profile"], "safe")

    def test_cli_passes_deep_profile(self):
        self.assertEqual(
            self._run_scan(["--nuclei-profile", "deep"])["nuclei_profile"],
            "deep")


if __name__ == "__main__":
    unittest.main()
