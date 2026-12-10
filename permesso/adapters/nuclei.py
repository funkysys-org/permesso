"""nuclei adapter (MIT, https://github.com/projectdiscovery/nuclei)."""
from __future__ import annotations

import json

from .. import __version__
from ..findings import Finding, FindingSet, Severity
from .base import Adapter

USER_AGENT = f"Permesso/{__version__} (+https://permesso.funkysys.org)"

# Two explicit profiles. safe is the customer default: bounded request
# rate, no OAST callbacks, no redirect following, no informational
# template noise. deep keeps every severity but the same safety rails.
PROFILES = {
    "safe": {
        "severity": "low,medium,high,critical",
        "rate_limit": 20,
        "concurrency": 10,
        "max_host_error": 10,
        "timeout": 10,
        "retries": 1,
    },
    "deep": {
        "severity": None,
        "rate_limit": 40,
        "concurrency": 20,
        "max_host_error": 10,
        "timeout": 12,
        "retries": 1,
    },
}


class NucleiAdapter(Adapter):
    NAME = "nuclei"

    def available(self) -> tuple[bool, str]:
        if self.which("nuclei"):
            return True, ""
        return False, (
            "nuclei not found on PATH. Install it from "
            "https://github.com/projectdiscovery/nuclei/releases "
            "(MIT), then run `nuclei -update-templates` ONCE as setup — "
            "never inside a scan window."
        )

    def run(self, target, opts: dict) -> FindingSet:
        out = FindingSet()
        profile_name = str(opts.get("nuclei_profile") or "safe")
        if profile_name not in PROFILES:
            raise ValueError(
                f"unknown nuclei profile {profile_name!r} "
                f"(choose: {', '.join(sorted(PROFILES))})")
        profile = PROFILES[profile_name]
        urls = target.base_urls()
        if not urls:
            return out
        timeout = int(opts.get("adapter_timeout", 600))
        cmd = [
            "nuclei", "-u", ",".join(urls),
            "-jsonl", "-silent", "-no-color", "-duc",
            "-ni",          # no OAST callbacks to third-party servers
            "-dr",          # never follow redirects off the target
            "-timeout", str(profile["timeout"]),
            "-retries", str(profile["retries"]),
            "-rl", str(profile["rate_limit"]),
            "-c", str(profile["concurrency"]),
            "-mhe", str(profile["max_host_error"]),
            "-omit-raw", "-omit-template",
            "-H", f"User-Agent: {USER_AGENT}",
        ]
        if profile["severity"]:
            cmd += ["-severity", profile["severity"]]
        rc, stdout, stderr = self.run_cmd(cmd, timeout=timeout)
        if rc != 0 and not stdout.strip():
            # a dead nuclei (missing templates, bad install) must NEVER
            # look like a clean scan — surface the failure to the
            # pipeline's error channel instead of silence
            raise RuntimeError(
                f"nuclei exit {rc}: {(stderr or stdout).strip()[-300:]}")
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = rec.get("info", {}) or {}
            if not isinstance(info, dict):
                info = {}
            classification = info.get("classification", {}) or {}
            if not isinstance(classification, dict):
                classification = {}
            cves = self._string_list(classification.get("cve-id"))
            cwes = self._string_list(classification.get("cwe-id"))
            refs = self._refs(info.get("reference"))
            for cve in cves:
                url = f"https://nvd.nist.gov/vuln/detail/{cve}"
                if url not in refs:
                    refs.append(url)
            sev = Severity.parse(str(info.get("severity", "info")))
            out.add(Finding(
                title=str(info.get("name") or rec.get("template-id",
                                                       "nuclei finding")),
                severity=sev, source=self.NAME,
                target=str(rec.get("matched-at") or urls[0]),
                category="vuln",
                evidence=str(rec.get("matched-at", "")),
                references=refs,
                metadata={
                    "template-id": rec.get("template-id", ""),
                    "tags": self._string_list(info.get("tags")),
                    "matcher-name": str(rec.get("matcher-name", "")),
                    "extracted-results": self._string_list(
                        rec.get("extracted-results")),
                    "ip": str(rec.get("ip", "")),
                    "timestamp": str(rec.get("timestamp", "")),
                    "curl-command": str(rec.get("curl-command", "")),
                    "cve-id": cves,
                    "cwe-id": cwes,
                    "cvss-score": classification.get("cvss-score"),
                    "cvss-metrics": str(
                        classification.get("cvss-metrics", "")),
                },
            ))
        return out

    @staticmethod
    def _string_list(value) -> list[str]:
        if isinstance(value, list):
            return [str(v) for v in value]
        if isinstance(value, str) and value:
            return [v.strip() for v in value.split(",") if v.strip()]
        return []

    @staticmethod
    def _refs(reference) -> list[str]:
        if isinstance(reference, list):
            return [str(r) for r in reference]
        if isinstance(reference, str) and reference:
            return [reference]
        return []