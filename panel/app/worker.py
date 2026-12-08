"""Scan worker: runs queued scans with the real permesso CLI.

Isolation model (Phase A): each scan gets a throwaway HOME — the signed
authorization is written to <home>/.permesso/authorizations/<target>.auth.json
and the issuer's pinned public key to <home>/.permesso/trusted-authorities/
— then `permesso scan` runs as a subprocess with that HOME. permesso's own
gate does the verification; the platform never implements crypto itself.
The subprocess runs with a hard timeout. Adapter sets are per-target
(selected in the web UI) with a panel-wide default (SCAN_ADAPTERS).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading

from permesso import ed25519
from permesso import history

from . import consent_state
from . import i18n
from . import mailer
from . import plans
from . import schedules as schedule_math
from .store import utcnow


class Worker:
    def __init__(self, store, issuer_pubkey: bytes, base_url: str,
                 scan_timeout: int = 600, poll_seconds: float = 2.0,
                 adapters: str = "passive,wordpress,testssl"):
        self.store = store
        self.issuer_pubkey = issuer_pubkey
        self.base_url = base_url.rstrip("/")
        self.scan_timeout = scan_timeout
        self.adapters = adapters
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        import logging
        self._log = logging.getLogger("permesso.panel.worker")

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="scan-worker")
        self._thread.start()
        self._log.info("scan worker started (poll=%.1fs, timeout=%ss, "
                       "issuer=%s)", self.poll_seconds, self.scan_timeout,
                       "pinned" if self.issuer_pubkey else "NOT-PINNED")

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        import time
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception as exc:                    # noqa: BLE001
                self._log.exception("worker tick failed: %s", exc)
            time.sleep(self.poll_seconds)

    def _tick(self) -> None:
        self._schedule_tick()
        row = self.store.next_queued_scan()
        if not row:
            return
        self._log.info("scan %s picked (target row %s)", row["id"],
                       row["target_id"])
        try:
            self._run(row)
            self._log.info("scan %s done", row["id"])
        except Exception as exc:                 # noqa: BLE001
            self._log.exception("scan %s failed", row["id"])
            self.store.fail_scan(row["id"], f"{type(exc).__name__}: {exc}")
            self._mark_schedule_for_scan(row, "failed")

    # -- scheduled monitoring -------------------------------------------
    def _schedule_tick(self, now_iso: str | None = None) -> None:
        """Enqueue due schedules (one catch-up run max per schedule)."""
        now_iso = now_iso or utcnow()
        now_dt = dt.datetime.fromisoformat(now_iso)
        for sched in self.store.due_schedules(now_iso):
            try:
                if sched["cadence"] not in schedule_math.CADENCES:
                    self.store.mark_schedule(
                        sched["id"], "paused_plan", last_run_at=now_iso,
                        enabled=False)
                    self._log_sched(sched, "paused_plan",
                                    "cadenza non valida")
                    tenant = self.store.tenant(sched["tenant_id"])
                    target = self.store.target(sched["tenant_id"],
                                               sched["target_id"])
                    if tenant and target:
                        self._notify_schedule(sched, tenant, target,
                                              "paused_plan")
                    continue
                next_iso = schedule_math.compute_next_run(
                    sched["cadence"], sched["hour"], sched["minute"],
                    sched["weekday"], sched["day_of_month"], after=now_dt)
                if not self.store.claim_schedule(
                        sched["id"], sched["next_run_at"], next_iso):
                    continue
                self._run_schedule(sched, now_iso)
            except Exception:                       # noqa: BLE001
                self._log.exception("schedule %s failed", sched["id"])

    def _run_schedule(self, sched, now_iso: str) -> None:
        tenant = self.store.tenant(sched["tenant_id"])
        target = self.store.target(sched["tenant_id"],
                                   sched["target_id"])
        if not tenant or not target:
            self.store.mark_schedule(
                sched["id"], "target_missing", last_run_at=now_iso,
                enabled=False)
            self._log_sched(sched, "target_missing")
            return
        if not plans.allows_cadence(tenant["plan"], sched["cadence"]):
            self.store.mark_schedule(
                sched["id"], "paused_plan", last_run_at=now_iso,
                enabled=False)
            self._log_sched(
                sched, "paused_plan",
                f"piano {tenant['plan']} non include {sched['cadence']}")
            self._notify_schedule(sched, tenant, target, "paused_plan")
            return
        consent = self.store.consent_for_target(
            sched["tenant_id"], sched["target_id"])
        if not self._consent_valid(consent, now_iso):
            self.store.mark_schedule(
                sched["id"], "paused_consent", last_run_at=now_iso,
                enabled=False)
            self._log_sched(sched, "paused_consent")
            self._notify_schedule(sched, tenant, target,
                                  "paused_consent")
            return
        _, scan_limit = plans.limits_for(tenant["plan"])
        if scan_limit is not None and \
                self.store.scan_count_for_month(tenant["id"]) >= scan_limit:
            used = self.store.scan_count_for_month(tenant["id"])
            self.store.mark_schedule(
                sched["id"], "paused_quota", last_run_at=now_iso,
                enabled=False)
            self._log_sched(
                sched, "paused_quota",
                f"{used}/{scan_limit} scansioni nel mese")
            self._notify_schedule(sched, tenant, target, "paused_quota")
            return
        if self.store.active_scan_for_target(
                sched["tenant_id"], sched["target_id"]):
            retry = (dt.datetime.fromisoformat(now_iso)
                     + dt.timedelta(
                         minutes=schedule_math.RETRY_ACTIVE_MINUTES)
                     ).astimezone(dt.timezone.utc).isoformat(
                         timespec="seconds")
            self.store.mark_schedule(
                sched["id"], "skipped_active", last_run_at=now_iso,
                next_run_at=retry)
            self._log_sched(sched, "retry_active",
                            f"nuovo tentativo {retry}")
            return
        sid = self.store.create_scan(sched["tenant_id"],
                                     sched["target_id"])
        if sid is None:
            self.store.mark_schedule(
                sched["id"], "target_missing", last_run_at=now_iso,
                enabled=False)
            self._log_sched(sched, "target_missing")
            return
        self.store.mark_schedule(
            sched["id"], "queued", last_run_at=now_iso)
        self._log_sched(sched, "queued", f"scan {sid}")

    def _mark_schedule_for_scan(self, scan_row, status: str) -> None:
        sched = self.store.schedule_for_target(
            scan_row["tenant_id"], scan_row["target_id"])
        if sched:
            self.store.mark_schedule(sched["id"], status)
            self.store.log_schedule_event(
                sched["tenant_id"], sched["target_id"],
                "scan_done" if status == "done" else "scan_failed",
                f"scan {scan_row['id']}", sched["id"])

    def _log_sched(self, sched, event: str, detail: str = "") -> None:
        self.store.log_schedule_event(
            sched["tenant_id"], sched["target_id"], event, detail,
            sched["id"])

    def _notify_schedule(self, sched, tenant, target,
                         status: str) -> None:
        url = f"{self.base_url}/targets/{target['id']}"
        sent = failed = 0
        for user in self.store.users_of_tenant(tenant["id"]):
            try:
                if mailer.send_schedule_notice(
                        user["email"], tenant["name"], target["host"],
                        status, url, lang=tenant["lang"]):
                    sent += 1
                else:
                    failed += 1
            except Exception:                       # noqa: BLE001
                failed += 1
                self._log.exception(
                    "schedule notice failed for %s", user["email"])
        self.store.log_schedule_event(
            tenant["id"], target["id"], "notified",
            i18n.translate("{sent} inviate, {failed} non inviate",
                           tenant["lang"], sent=sent, failed=failed),
            sched["id"])

    @staticmethod
    def _consent_valid(consent, now_iso: str) -> bool:
        if not consent or consent["status"] != "authorized" \
                or not consent["artifact"]:
            return False
        try:
            json.loads(consent["artifact"])
        except (ValueError, TypeError):
            return False
        try:
            now = dt.datetime.fromisoformat(now_iso)
        except (ValueError, TypeError):
            now = None
        return not consent_state.is_expired(consent, now)

    # ------------------------------------------------------------------
    def _run(self, scan_row) -> None:
        tenant = self.store.tenant(scan_row["tenant_id"])
        target = self.store.target(scan_row["tenant_id"], scan_row["target_id"])
        consent = self.store.consent_for_target(scan_row["tenant_id"],
                                                scan_row["target_id"])
        if not (tenant and target and consent and consent["status"] == "authorized"):
            self.store.fail_scan(scan_row["id"],
                                 "target has no valid authorization")
            return
        if not self._consent_valid(consent, utcnow()):
            self.store.fail_scan(scan_row["id"],
                                 "authorization missing or expired")
            self._mark_schedule_for_scan(scan_row, "failed")
            return
        counts, drift, report_html, scan_json = self._scan(
            scan_row, tenant, target, consent)
        self.store.finish_scan(scan_row["id"], counts, drift,
                               report_html, json.dumps(scan_json))
        self._mark_schedule_for_scan(scan_row, "done")
        self._maybe_alert(tenant, target, scan_row, drift)

    def _scan(self, scan_row, tenant, target, consent):
        workdir = tempfile.mkdtemp(prefix=f"scan-{scan_row['id']}-")
        home = pathlib.Path(workdir) / "home"
        auth_dir = home / ".permesso" / "authorizations"
        trust_dir = home / ".permesso" / "trusted-authorities"
        auth_dir.mkdir(parents=True)
        trust_dir.mkdir(parents=True)
        # nuclei's template database lives at a fixed image path (fetched
        # at build, the disclosed setup step); each scan's throwaway
        # HOME gets a symlink so nuclei finds it at its default location
        tpl_dir = os.environ.get("NUCLEI_TEMPLATES_DIR", "")
        if tpl_dir and os.path.isdir(tpl_dir):
            (home / "nuclei-templates").symlink_to(
                tpl_dir, target_is_directory=True)
        (auth_dir / f"{target['host']}.auth.json").write_text(consent["artifact"])
        kid = ed25519.fingerprint(self.issuer_pubkey)
        (trust_dir / f"{kid}.pub").write_bytes(self.issuer_pubkey)
        out_html = pathlib.Path(workdir) / "report.html"
        out_json = pathlib.Path(workdir) / "scan.json"
        # per-target tool selection (web UI); NULL falls back to the
        # panel default (SCAN_ADAPTERS); the tenant's plan has the last
        # word (a downgraded plan silently re-enforces what it no
        # longer includes — defense in depth)
        selected = target["adapters"] or self.adapters
        adapters = plans.clamp(selected, tenant["plan"])
        if adapters != selected:
            self._log.info(
                "scan %s: tools clamped to plan '%s': %s (was %s)",
                scan_row["id"], tenant["plan"], adapters, selected)
        # Hermetic CLI: run the scanner with the SAME interpreter and package
        # the panel imported — never an ambient `permesso` from PATH.
        # A stale system CLI (e.g. an old pipx install) verifies consent
        # artifacts with old logic and fails scans with a spurious
        # "Authorization signature mismatch".
        cmd = [
            sys.executable, "-m", "permesso.cli", "scan",
            "--target", target["host"],
            "--ports", target["ports"] or "80,443",
            "--adapters", adapters,
            "--plain-language",
            "--lang", tenant["lang"] or "it",
            "--out", str(out_html),
            "--json", str(out_json),
        ]
        env = dict(os.environ, HOME=str(home))
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=self.scan_timeout, env=env,
                              cwd=workdir)
        if proc.returncode not in (0, 10):
            raise RuntimeError(f"permesso exit {proc.returncode}: "
                                f"{(proc.stderr or proc.stdout)[-300:]}")
        scan_doc = json.loads(out_json.read_text())
        counts = scan_doc.get("counts", {})
        prev_json = self.store.previous_scan_json(
            scan_row["tenant_id"], scan_row["target_id"], scan_row["id"])
        drift = None
        if prev_json:
            d = history.diff(json.loads(prev_json), scan_doc)
            drift = {
                "added": len(d["added"]), "resolved": len(d["resolved"]),
                "kept": d["kept"],
                "new_critical": sum(1 for f in d["added"]
                                     if f.get("severity") == "CRITICAL"),
                "new_high": sum(1 for f in d["added"]
                                 if f.get("severity") == "HIGH"),
            }
        report_html, scan_doc_json = out_html.read_text(), scan_doc
        # the throwaway workdir (signed artifact + pinned key + HOME)
        # is consumed into the store and must not linger on disk
        import shutil
        shutil.rmtree(workdir, ignore_errors=True)
        return counts, drift, report_html, scan_doc_json

    def _maybe_alert(self, tenant, target, scan_row, drift) -> None:
        if not drift:
            return
        if not (drift.get("new_critical") or drift.get("new_high")):
            return
        url = f"{self.base_url}/scans/{scan_row['id']}"
        for user in self.store.users_of_tenant(tenant["id"]):
            mailer.send_alert(user["email"], tenant["name"], target["host"],
                              url, drift.get("new_critical", 0),
                              drift.get("new_high", 0), lang=tenant["lang"])
