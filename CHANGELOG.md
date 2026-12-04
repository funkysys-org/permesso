# Changelog

## 0.5.0 — 2026-12-04

- **`permesso remediation --json scan.json --out plan.html`** — prioritized
  remediation plans from any stored scan JSON: findings are deduped across
  ports, then mapped by deterministic, offline rules to work packages with
  priority (P0–P3), effort, owner, steps, stack-aware code snippets (Apache
  vs nginx hint taken from the banner evidence), verification commands and
  acceptance criteria — each listing the finding IDs it clears. Findings no
  rule covers are never dropped: they land in an explicit "investigate"
  package and a coverage section (skipped adapters, scan notes). EN/IT
  chrome, brandable like the report, stdlib-only, zero target contact.
- **`permesso scan --remediation`** — write the plan next to the report in
  one run (path derived from --out: report.html → report-remediation.html).
- **Fix: `--lang` drives the report chrome again** — branding.load()
  pre-fills `language` from DEFAULTS, so the `setdefault` in the scan
  command never fired and `scan --lang it` rendered English chrome while
  0.3.0 claimed otherwise. The CLI flag now explicitly wins.
- 20 new tests (tests/test_remediation.py); suite at 81. Live-validated
  against a real WordPress site scan (20 findings → 14 unique → 4 packages,
  full coverage, zero unmatched).

## 0.4.0 — 2026-11-27

- **WordPress adapter (built-in, MIT-clean — no WPScan, no license):**
  fingerprint + core version, plugin enumeration (HTML references plus
  popular slugs via readme.txt, with the live popular list from
  api.wordpress.org and a bundled fallback), theme references, REST user
  enumeration, exposed debug.log, content-verified wp-config backups.
- **`wpvuln.py`** — client for the wpvulnerability.net database (data CC0 1.0):
  operator-aware version matching (PHP version_compare semantics), severity
  from CVSS, references preserved; >3 matches aggregate into one readable
  finding (worst severity + top references). API failures degrade to an INFO
  note, never a silent pass.
- Writer: WordPress-specific meanings (users/debug.log/config/version), EN+IT.
- doctor: wordpress row (built-in). 61 tests; e2e verified against a live
  wpvulnerability.net call.

## 0.3.0 — 2026-11-26

- **`--validate`** — non-destructive finding validation: passive findings
  re-confirmed by an independent second observation (transients flagged);
  tool findings marked by source evidence; ✓ badge in reports. No payloads,
  no active exploitation — that stays a separate, deliberate decision.
- **`permesso portal`** — static client portal / agency console from scan
  history: target index, per-target trend, drift, report links (zero deps).
- **`permesso pdf report.html`** — PDF export via wkhtmltopdf or headless
  Chromium (external process); clear install hint when absent.
- `--lang` now drives the report chrome too (not just the finding text).

## 0.2.1 — 2026-11-26

- First PyPI release (Trusted Publishing via publish-pypi.yml).
- Docs: PyPI install in quickstart and landing hero terminal.

## 0.2.0 — 2026-11-26

- **`permesso monitor`** — continuous mode: scan + history
  (`~/.permesso/history/<host>/`) + automatic drift against the previous run;
  exit 10 when new CRITICAL/HIGH findings appear. Cron/CI-ready.
- **Plain-language writer v2** — per-finding meanings (HSTS, CSP, cookies,
  clickjacking, banner/CVE matching, certificate states) in EN and IT,
  replacing generic category text.
- **Release workflows** (distribution/): nightly monitor run for GitHub
  Actions; PyPI publish on tags via Trusted Publishing (inactive until the
  publisher is registered on PyPI).
- Drift fix: same-second reruns no longer overwrite the baseline they diff
  against; history pruned to the last 20 runs.

## 0.1.1 — 2026-11-26

- `permesso doctor` — environment check + copy-paste install recipes per
  adapter (linux/macos, user-level); lynis correctly flagged server-side.
- Skip reasons no longer truncated in CLI output.

## 0.1.0 — 2026-11-26

- First MVP: HMAC-signed authorization gate, passive adapter (stdlib only),
  nuclei/testssl/ssh-audit/lynis adapters (external processes), rule-based
  triage + LLM hook, brandable EN/IT HTML reports, JSON output.
