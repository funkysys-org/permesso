# Changelog

## Unreleased

## 0.8.0 — 2026-12-10

- **nuclei: `safe` and `deep` profiles.** The adapter now runs all
  configured URLs in one invocation, identifies itself with a
  `Permesso/<version>` User-Agent, disables OAST callbacks and redirect
  following, bounds request rate/concurrency, and keeps raw
  request/response bodies out of the scan JSON. `safe` (default) skips
  informational templates; `deep` keeps every severity. Findings carry
  matcher, extracted results, IP, CVE/CWE and CVSS metadata when Nuclei
  provides them. Select with `permesso scan --nuclei-profile safe|deep`.
- **Nullaosta split.** The consent authority moved to its own public
  repository, [funkysys-org/nullaosta](https://github.com/funkysys-org/nullaosta).
  `service/`, the Nullaosta-only `docker-compose.yml`, and the
  service-side tests were removed from this repository. The `permesso`
  CLI/core and the `permesso-scan` artifact format are unchanged. Tag
  `v0.7.0` remains the last tree that bundled the service.
- **Repository split.** The hosted multi-tenant panel and its cloud
  operations moved to the private `con-permesso` product. This public
  repository now contains the open-source CLI and authorization core;
  the panel consumes the public `permesso` release as a pinned
  dependency.

## 0.7.0 — 2026-12-09

- **core: open-core contracts for con-permesso.** Public
  `canonical_json()`, `expires_at()`/`is_expired()` helpers,
  `SCAN_SCHEMA_VERSION`, and `REMOTE_ADAPTERS`/`IMPORT_ADAPTERS`.
  Nullaosta signs with the public canonical JSON; the panel delegates
  consent expiry and adapter catalog to the core. No behavior change;
  contract tests added.

- **panel: public site + legal/GDPR pages.** Anonymous visitors get a
  marketing home (product, how it works, checks, live plan prices) while
  authenticated users keep the dashboard. New public FAQ, privacy,
  cookie policy, terms and DPA pages, all IT/EN, with legal identity
  fields driven by `LEGAL_*` env placeholders. Technical cookie notice
  (`pp_cookie_notice`, 180 days), public sitemap/robots and localized
  404. No analytics or profiling cookies.

- **panel: IT/EN interface.** Tenant language (`tenants.lang`) drives
  UI, reports and email; anonymous/platform users use a validated
  `pp_lang` cookie. Language switch with local-only redirects, server
  badges and flash messages translated, worker notifications localized,
  static key-coverage test.

- **panel: plan prices updated.** Base is now €6/mese and Pro
  €12/mese to match the Stripe sandbox prices; checkout still uses
  the env-configured Price IDs.

- **panel worker: hermetic scanner invocation (root cause of the
  "flaky" real-scan test).** The worker launched `permesso` via PATH;
  any ambient CLI of a different version (an old pipx/system install)
  verifies consent artifacts with old logic and fails scans with a
  spurious "Authorization signature mismatch" — which read as an
  intermittent test failure in foreign sandboxes. The worker now runs
  `[sys.executable, "-m", "permesso.cli", ...]` — the exact
  interpreter and package the panel imported. Proven: the full suite
  passes 175/175 twice with a stale 0.5.0 CLI forced first on PATH
  (the environment that failed deterministically before).

- **panel: delete a target from the web UI.** The target detail
  page gains a "Zona pericolosa" with an Elimina target button
  (confirm dialog). Deletion removes the target together with its
  consents and scan history; cross-tenant deletes are a 404; a
  queued/running scan blocks the delete with an explicit message
  (no orphan worker writes). Same tenant guard as create/scan.

- **panel: target delete/enqueue race closed.** The busy check
  moved inside `delete_target`'s lock (returns `deleted` /
  `not_found` / `busy`), and `create_scan` now refuses a target
  deleted between the route guard and the enqueue (honest 404
  instead of an orphan row). Orphan scans are invisible in the
  platform view (the INNER JOIN on targets) — pinned by a test.

- **panel: admin CRUD for tenants and users.** Tenant cards gain
  rename and delete (one transaction cascades users, sessions,
  targets, consents, scans; blocked while scans are active). User
  rows gain email/role edit, one-time password reset and delete
  (sessions removed with the user). Guards: the last admin of a
  tenant cannot be deleted; platform users are not manageable from
  the tenant admin surface (403 — no privilege changes or lockouts);
  duplicate emails refused.

- **panel: admin follow-ups from review.** The last admin of a
  tenant can no longer be demoted either (symmetric with the delete
  guard); `set_user_password` refuses platform users at store level
  too; the one-time temporary password no longer travels in the URL
  — it rides an httponly short-lived cookie consumed on first render
  (no history/access-log leak) and `/admin` is `Cache-Control:
  no-store`.

- **ops: backup cron + legacy data migration.** `ops/backup.sh`
  snapshots both SQLite DBs with the online backup API, archives
  the data dirs (including `nullaosta.seed`), verifies the archive,
  mode 600, rotates (default 14); `ops/permesso-backup.cron` runs it
  daily at 03:17. `ops/migrate_platform_data.sh` moves a legacy
  `platform/data` into `panel/data` (refuses overwrite, no-op when
  absent). `ops/README.md` documents install, restore and
  migration. Tested: DB/seed/manifest survive backup+restore,
  rotation keeps N, migration copies and refuses re-run.

- **ops: review follow-ups (4 minors).** Backups now fail loud when
  a database is missing; rotation rejects `KEEP<1` and handles
  whitespace in the backup dir path; the legacy migration writes to
  a temp file and renames atomically (a crash can't leave a torn DB
  at the final path). `ops/test_ops.sh` covers all four edges plus
  the happy path (10 checks, all green).

- **panel: Stripe billing (Checkout + webhook).** Hosted Checkout and
  Customer Portal; no card data touches the panel. The signed webhook
  is the source of truth: `checkout.session.completed` activates
  base/pro, subscription updates change the plan, deletion returns
  the tenant to `free`. Events are idempotent; tenants with an active
  subscription cannot be deleted until billing is cancelled. Prices
  and limits come from the plan registry; Stripe keys/price IDs are
  env-only.

- **panel: schedule event history.** Every schedule transition
  (queued, retry, pauses, notifications, scan done/failed, saved/off)
  is recorded in `schedule_events` and shown in the target's
  Monitoraggio card. Startup recovery records the failed scan too.
  Events cascade with targets/tenants.

- **panel: schedule retries and pause notifications.** A due run that
  finds a scan already active retries after 5 minutes instead of
  skipping to the next slot. Quota exhaustion, missing/expired consent
  and plan downgrades pause the schedule and email tenant users (SMTP)
  with the reason and a link; the pause is visible in the UI.

- **panel: startup recovery for orphaned scans.** On boot, scans left
  in `running` by a previous panel process are marked `failed` with a
  clear reason; `queued` and `done` rows are untouched. This prevents
  scheduler `skipped_active` loops and target-delete lockouts after a
  restart.

- **panel: expired consent is a first-class state.** The target page
  shows an "autorizzazione scaduta" badge with the real expiry date
  (the template previously read a non-existent column), hides the
  scan button and offers renewal; manual enqueue is refused with a
  clear message; the worker fails expired scans before invoking the
  CLI. Scheduled scans already paused on expiry.

- **panel: scheduled monitoring.** Per-target daily/weekly/monthly
  schedules (Europe/Rome, stored UTC) run through the existing worker
  queue, with plan-gated cadences (free manual, base weekly, pro/pilot
  all), quota/consent/plan checks, at most one catch-up run after
  downtime, and visible pause/skip statuses. Target page card +
  home next-run column; schedules cascade with targets/tenants.

- **panel: plans become commercial tiers.** The `Plan` registry now
  carries price and limits: `free` €0 (1 target, 5 scans/month),
  `base` €10 (5/50), `pro` €19 (20/200), `pilot` internal/unlimited.
  New tenants default to `free`; existing tenants keep their plan.
  Target creation and scan enqueue enforce the limits (Lynis imports
  don't consume scan quota); `/admin` shows the price list and
  `/` shows current usage.

- **panel: subscription tiers.** `free` (passive, testssl), `base`
  (+ nuclei) and `pro` (+ wordpress) join `pilot` in the plan
  registry. Admin selectors, form validation and the worker's
  scan-time clamp pick them up automatically; new tenants still
  default to `pilot` until billing writes the paid plan.

- **consent: email approval flow v2.** The email is now
  self-sufficient: it carries the DNS TXT record (when applicable)
  and a one-time link; approval happens on the consent page (POST),
  never by opening the link (mail scanners pre-open links), and no
  longer requires re-typing the address. Explicit deny, resend and
  cancel; distinct expired/used/invalid pages; the panel shows the
  real delivery state, mirrors refused/expired/cancelled instead of
  staying "pending", and auto-refreshes while waiting.

## 0.6.7 — 2026-12-07

- **report: well-formed skipped items.** A refactor in 0.6.6 dropped
  the closing `</li>` from skipped-check items in the HTML notice —
  invisible in browsers (they auto-close), but report consumers like
  the PDF renderer deserve well-formed markup. Restored, with a
  regression test asserting the notice lists balance.

## 0.6.6 — 2026-12-07

- **report: which checks actually ran.** The scan result now records
  `used` alongside `skipped`/`errors` — the three partition the
  selected adapters exactly. A check that runs but declines its target
  (e.g. the wordpress adapter on a non-WordPress site) is a skip with
  a reason, never a silent pass: "nothing found" can no longer be
  confused with "never looked". The HTML report shows a
  "Checks run (N)" / "Controlli eseguiti (N)" notice above the skipped
  block; the CLI prints a `used: ...` line; legacy result documents
  render unchanged.

## 0.6.5 — 2026-12-07

- **lynis adapter: honest skips + a dedup data-loss fix.** (a) lynis
  installed but never run (no `lynis-report.dat`) and an unrecognized
  report used to produce a SILENT zero-finding audit; both are now
  recorded skips with the exact remedy ("esegui 'lynis audit system'
  sul server…") via the runtime-skip channel. (b) REAL bug found by
  the new adapter tests: findings dedupe on
  (source, title, target), so the generic titles "Lynis warning" /
  "Lynis hardening suggestion" COLLAPSED multiple distinct findings
  into one — distinct lynis warnings were silently dropped. Titles now
  carry the lynis test id ("Lynis warning: SSH-7408"), unique and
  more readable. First lynis test module (4 tests).

## 0.6.4 — 2026-12-07

- **Port-scope consent: the grantor authorizes specific ports — and the
  gate enforces them.** `authorize --ports 80,443,22` (and the nullaosta
  consent flow, whose page now SHOWS the ports) signs a `ports` list
  into the authorization payload. `verify()` takes the scan's requested
  ports and refuses anything outside the authorized set, naming both
  ("does not cover port(s) 22 — authorized: 80,443"). Artifacts without
  a `ports` field (issued before this version) stay open, so nothing
  breaks on upgrade. Widening the list after signing breaks the
  signature, as always.
- **ssh_audit adapter: visible skip + dead-tool honesty.** Port 22 not
  in the target is now a RECORDED skip ("porta 22 non tra le porte del
  target") via the runtime-skip channel — never a silent no-op; and an
  ssh-audit that dies (rc != 0, no output) raises into the error
  channel instead of looking like a clean audit. First ssh_audit test
  module (4 tests).

## 0.6.3 — 2026-12-07

- **Fixed: a dead nuclei looked like a clean scan.** The adapter ignored
  nuclei's exit code: a broken install or a missing template database
  (exit != 0, empty output) produced a silent zero-finding scan — the
  exact class of silent failure production keeps finding. The adapter
  now raises into the pipeline's error channel when nuclei fails with no
  output (partial output with a non-zero exit is still parsed — findings
  are findings). First dedicated nuclei test module covers: parsed
  findings, dead-binary raise, partial-output parse, clean-zero (valid),
  and the unavailable hint.
- The install hint now documents the one-time `nuclei -update-templates`
  setup step (never inside a scan window).

## 0.6.2 — 2026-12-07

- **Fixed: the wordpress adapter reported floods of false positives on
  non-WordPress sites** (live finding on a production scan). The
  fingerprint accepted weak signals — a bare `200` from
  `/wp-login.php` (any catch-all route serves one) and the *word*
  `wp-content` appearing anywhere in page text — then enumerated, and
  `debug.log` was flagged on any non-empty `200`. Now:
  - the fingerprint demands strong, content-signed markers (meta
    generator, same-origin `wp-content`/`wp-includes` asset URLs, login
    form, REST `wp/v2`, feed generator);
  - non-WP targets are **declined visibly**: a new runtime-skip channel
    (`adapter.skip_reason`) records "WordPress non rilevato" in the
    report's skipped-checks section, the CLI and scan.json — never as
    finding noise, never silent;
  - every probe validates content signatures (readme.txt needs "Stable
    tag", debug.log needs PHP diagnostic lines with wp- paths, REST
    users need WP-shaped JSON, readme.html needs "WordPress").
- Report label for skipped checks generalized (reasons are per-check
  now, not only missing tools).

## 0.6.1 — 2026-12-05

- **Fixed: binary key material was being `strip()`ed on load — silent
  corruption of ~1 key in 20.** Any first/last byte of a key file holding
  a whitespace value (0x09–0x0D, 0x20 — perfectly valid key bytes) was
  removed on read, in: the HMAC key file, the Ed25519 seed/public-key
  files, the pinned authority keys, and the issuer seed of the nullaosta
  service. Symptoms: an apparently random "Authorization signature
  mismatch" after a restart, or a consent service whose key id changed
  between restarts. Found by a flaky test, root-caused empirically, and
  pinned by a deterministic regression test with crafted boundary bytes.
  If your key was among the unlucky ~5% (or you saw a signature mismatch
  after upgrading across restarts), re-run `permesso keygen` (and
  `authorize`); all other keys keep verifying untouched.

## 0.6.0 — 2026-12-04

- **Ed25519 authorization gate (Phase 1 of the consent-authority upgrade,
  "nullaosta"-ready).** `permesso keygen --scheme ed25519` creates a local
  Ed25519 keypair (RFC 8032, pure stdlib — the core stays dependency-free);
  `authorize` signs with it and `verify` accepts two schemes:
  - `hmac` (default, unchanged) — self-use, and every authorization written
    by permesso ≤ 0.5.0 still verifies untouched;
  - `ed25519` — signed by a separate consent authority whose public key the
    user pins with `permesso authority add <pubkey-file> --name <authority>`
    (`permesso authority list` shows what is pinned). An authorization from
    an unpinned issuer aborts the scan with exit 2 **before any packet**,
    with the exact `authority add` command to fix it.
  Why: HMAC is symmetric, so the operator can always self-issue — fine for
  your own assets, worthless as third-party consent evidence. Ed25519
  separates the issuer (private key, the authority) from the verifier
  (pinned public key): permesso verifies authorizations it could never
  forge. The report and scan JSON now carry consent provenance
  (`issuer · scheme · key id`) in the authorization section.
  Implementation notes: `permesso/ed25519.py` is pinned by the RFC 8032 §7.1
  test vectors AND by bidirectional OpenSSL cross-verification in the test
  suite; signature length/point-encoding/non-canonical-S are all rejected.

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
