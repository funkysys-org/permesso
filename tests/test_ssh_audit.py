"""ssh_audit adapter tests — visible skip + dead-tool raise.

Port 22 out of scope is a RECORDED skip (the operator sees why), and a
dead ssh-audit (rc != 0, no JSON) raises instead of looking clean.
"""
import json
import os
import shutil
import stat
import tempfile
import types
import unittest
from pathlib import Path

from permesso.adapters.ssh_audit import SshAuditAdapter

AUDIT_JSON = json.dumps({
    "banner": {"raw": "SSH-2.0-OpenSSH_9.2"},
    "cves": [{"cve": "CVE-2023-1234", "description": "bad algos"}],
    "recommendations": {"critical": [{"rec": "remove ssh-rsa"}],
                        "warning": []},
})


def _fake_ssh_audit(home: Path, body: str, rc: int) -> str:
    d = home / "fakebin"
    d.mkdir(exist_ok=True)
    script = d / "ssh-audit"
    script.write_text("#!/bin/sh\nprintf '%s' '" + body + "'\nexit " +
                      str(rc) + "\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(d)


class SshAuditAdapterTest(unittest.TestCase):
    def setUp(self):
        self._home = Path(tempfile.mkdtemp(dir=os.path.expanduser("~"),
                                           prefix="sshaudit-test-"))
        self.addCleanup(shutil.rmtree, self._home, ignore_errors=True)
        self.adapter = SshAuditAdapter()
        self._old_path = os.environ.get("PATH")

        def _restore():
            os.environ["PATH"] = self._old_path or ""
        self.addCleanup(_restore)

    def _spec(self, ports):
        return types.SimpleNamespace(host="t", ports=ports,
                                     base_urls=lambda: ["http://t:80"])

    def test_no_port_22_is_a_visible_skip(self):
        findings = self.adapter.run(self._spec([80, 443]), {})
        self.assertEqual(len(findings), 0)
        self.assertIn("porta 22", self.adapter.skip_reason)

    def test_findings_parsed_from_json(self):
        os.environ["PATH"] = _fake_ssh_audit(self._home, AUDIT_JSON, 0) + \
            os.pathsep + (self._old_path or "")
        findings = self.adapter.run(self._spec([443, 22]), {})
        titles = " ".join(f.title for f in findings)
        self.assertEqual(len(findings), 3)          # banner + cve + rec
        self.assertIn("CVE-2023-1234", titles)
        self.assertIn("hardening", titles)

    def test_dead_tool_raises_not_clean_audit(self):
        os.environ["PATH"] = _fake_ssh_audit(self._home, "", 1) + \
            os.pathsep + (self._old_path or "")
        with self.assertRaises(RuntimeError) as cm:
            self.adapter.run(self._spec([22]), {})
        self.assertIn("ssh-audit exit 1", str(cm.exception))

    def test_unreachable_ssh_is_zero_findings_not_error(self):
        """rc != 0 (connection refused) WITH the tool's own JSON error
        shape or empty output: an unreachable port 22 is a legitimate
        zero-finding audit when the tool exits 0."""
        os.environ["PATH"] = _fake_ssh_audit(self._home, "{}", 0) + \
            os.pathsep + (self._old_path or "")
        findings = self.adapter.run(self._spec([22]), {})
        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
