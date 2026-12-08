"""SQLite store for the platform: tenants, users, targets, consents, scans.

Multitenant discipline: every query takes the tenant id explicitly —
cross-tenant reads are a bug, not a misconfiguration.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import secrets
import sqlite3
import threading

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    lang TEXT NOT NULL DEFAULT 'it',
    plan TEXT NOT NULL DEFAULT 'free',   -- tool/limits gate: plans.py
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,                -- NULL => platform admin
    email TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL,            -- 'platform' | 'admin' | 'member'
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    host TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    ports TEXT NOT NULL DEFAULT '80,443',
    adapters TEXT,                    -- NULL => panel default (SCAN_ADAPTERS)
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, host)
);
CREATE TABLE IF NOT EXISTS consents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    consent_url TEXT NOT NULL,
    operator_secret TEXT NOT NULL,
    txt_name TEXT,
    txt_value TEXT,
    status TEXT NOT NULL,          -- 'pending' | 'authorized' | 'failed'
    artifact TEXT,                 -- the signed .auth.json (stored as text)
    created_at TEXT NOT NULL,
    authorized_at TEXT
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,          -- queued | running | done | failed
    origin TEXT NOT NULL DEFAULT 'worker',  -- 'worker' | 'import' (lynis)
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    counts TEXT,
    drift TEXT,
    report TEXT,                   -- report HTML (self-contained)
    scan_json TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_id TEXT NOT NULL UNIQUE,
    cadence TEXT NOT NULL,          -- daily | weekly | monthly
    hour INTEGER NOT NULL DEFAULT 3,
    minute INTEGER NOT NULL DEFAULT 0,
    weekday INTEGER NOT NULL DEFAULT 0,   -- 0=Monday (weekly)
    day_of_month INTEGER NOT NULL DEFAULT 1,  -- 1-28 (monthly)
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at TEXT,               -- UTC ISO; NULL = not scheduled
    last_run_at TEXT,
    last_status TEXT,               -- queued | skipped_* | paused_*
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_schedules_due
    ON schedules(enabled, next_run_at);
CREATE TABLE IF NOT EXISTS schedule_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    schedule_id TEXT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_schedule_events_target
    ON schedule_events(tenant_id, target_id, ts);
CREATE TABLE IF NOT EXISTS billing_customers (
    tenant_id TEXT PRIMARY KEY,
    customer_id TEXT,
    subscription_id TEXT,
    price_id TEXT,
    status TEXT,
    current_period_end TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS billing_events (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    received_at TEXT NOT NULL
);
"""


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return secrets.token_hex(6)


class Store:
    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.executescript(_SCHEMA)
            # migration for live databases created before per-target
            # adapter selection (CREATE TABLE IF NOT EXISTS never adds
            # columns to an existing table)
            cols = {r["name"] for r in
                    self.db.execute("PRAGMA table_info(targets)")}
            if "adapters" not in cols:
                self.db.execute("ALTER TABLE targets ADD COLUMN adapters TEXT")
            tcols = {r["name"] for r in
                     self.db.execute("PRAGMA table_info(tenants)")}
            if "plan" not in tcols:
                self.db.execute(
                    "ALTER TABLE tenants ADD COLUMN plan TEXT NOT NULL"
                    " DEFAULT 'pilot'")
            scols = {r["name"] for r in
                     self.db.execute("PRAGMA table_info(scans)")}
            if "origin" not in scols:
                self.db.execute(
                    "ALTER TABLE scans ADD COLUMN origin TEXT NOT NULL"
                    " DEFAULT 'worker'")
            ccols = {r["name"] for r in
                     self.db.execute("PRAGMA table_info(consents)")}
            if "emailed" not in ccols:
                self.db.execute(
                    "ALTER TABLE consents ADD COLUMN emailed INTEGER"
                    " NOT NULL DEFAULT 0")
            if "note" not in ccols:
                self.db.execute("ALTER TABLE consents ADD COLUMN note TEXT")
            self.db.commit()

    def x(self, sql: str, params=()) -> sqlite3.Cursor:
        """Execute with lock; writes are committed immediately.

        Regression: x() used to never commit — every write sat in an open
        transaction, invisible to any other connection (a live-HTTP driver
        with a second connection caught it; the TestClient-based tests
        could not, they share the store's own connection).
        """
        with self._lock:
            cur = self.db.execute(sql, params)
            head = sql.strip().upper()
            if head.startswith(("INSERT", "UPDATE", "DELETE")):
                self.db.commit()
            return cur

    # -- tenants / users ------------------------------------------------
    def create_tenant(self, name: str, lang: str = "it",
                      plan: str = "free") -> str:
        tid = new_id()
        self.x("INSERT INTO tenants (id,name,lang,plan,created_at)"
               " VALUES (?,?,?,?,?)",
               (tid, name, lang, plan, utcnow()))
        return tid

    def set_tenant_plan(self, tenant_id: str, plan: str) -> None:
        self.x("UPDATE tenants SET plan=? WHERE id=?", (plan, tenant_id))

    def set_tenant_lang(self, tenant_id: str, lang: str) -> None:
        if lang in ("it", "en"):
            self.x("UPDATE tenants SET lang=? WHERE id=?", (lang, tenant_id))

    def tenant(self, tid: str):
        return self.x("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()

    def tenants(self):
        return self.x("SELECT * FROM tenants ORDER BY created_at").fetchall()

    def rename_tenant(self, tenant_id: str, name: str) -> bool:
        with self._lock:
            row = self.db.execute("SELECT id FROM tenants WHERE id=?",
                                  (tenant_id,)).fetchone()
            if not row:
                return False
            self.db.execute("UPDATE tenants SET name=? WHERE id=?",
                            (name, tenant_id))
            self.db.commit()
            return True

    def delete_tenant(self, tenant_id: str) -> str:
        """Delete a tenant and everything it owns (users, sessions,
        targets, consents, scans). 'deleted' | 'not_found' | 'busy'
        (a scan is queued/running — let it finish first)."""
        with self._lock:
            row = self.db.execute("SELECT id FROM tenants WHERE id=?",
                                  (tenant_id,)).fetchone()
            if not row:
                return "not_found"
            busy = self.db.execute(
                "SELECT 1 FROM scans WHERE tenant_id=?"
                " AND status IN ('queued','running') LIMIT 1",
                (tenant_id,)).fetchone()
            if busy:
                return "busy"
            billing = self.db.execute(
                "SELECT status FROM billing_customers WHERE tenant_id=?",
                (tenant_id,)).fetchone()
            if billing and billing["status"] in (
                    "active", "trialing", "past_due"):
                return "billing_active"
            uids = [r["id"] for r in self.db.execute(
                "SELECT id FROM users WHERE tenant_id=?",
                (tenant_id,)).fetchall()]
            if uids:
                marks = ",".join("?" * len(uids))
                self.db.execute(
                    f"DELETE FROM sessions WHERE user_id IN ({marks})",
                    uids)
            self.db.execute("DELETE FROM scans WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM consents WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM schedules WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM schedule_events WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM billing_customers WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM targets WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM users WHERE tenant_id=?",
                            (tenant_id,))
            self.db.execute("DELETE FROM tenants WHERE id=?", (tenant_id,))
            self.db.commit()
            return "deleted"

    def create_user(self, email: str, pw_hash: str, role: str,
                    tenant_id: str | None) -> str:
        uid = new_id()
        self.x("INSERT INTO users (id,tenant_id,email,pw_hash,role,created_at)"
               " VALUES (?,?,?,?,?,?)",
               (uid, tenant_id, email.strip().lower(), pw_hash, role, utcnow()))
        return uid

    def user_by_email(self, email: str):
        return self.x("SELECT * FROM users WHERE email=?",
                      (email.strip().lower(),)).fetchone()

    def user(self, uid: str):
        return self.x("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

    def users_of_tenant(self, tenant_id: str):
        return self.x("SELECT * FROM users WHERE tenant_id=? ORDER BY created_at",
                      (tenant_id,)).fetchall()

    def user(self, user_id: str):
        return self.x("SELECT * FROM users WHERE id=?",
                      (user_id,)).fetchone()

    def update_user(self, user_id: str, email: str, role: str) -> str:
        """'updated' | 'not_found' | 'forbidden' | 'email_taken' |
        'bad_role' | 'last_admin'. Platform users are not tenant
        users: managing them from the tenant admin surface would
        allow privilege changes and lockouts, so they are refused."""
        if role not in ("admin", "member"):
            return "bad_role"
        email = email.strip().lower()
        with self._lock:
            row = self.db.execute(
                "SELECT id, role, tenant_id FROM users WHERE id=?",
                (user_id,)).fetchone()
            if not row:
                return "not_found"
            if row["role"] == "platform":
                return "forbidden"
            if row["role"] == "admin" and row["tenant_id"] \
                    and role == "member":
                n = self.db.execute(
                    "SELECT COUNT(*) AS n FROM users"
                    " WHERE tenant_id=? AND role='admin'",
                    (row["tenant_id"],)).fetchone()["n"]
                if n <= 1:
                    return "last_admin"
            clash = self.db.execute(
                "SELECT id FROM users WHERE email=? AND id != ?",
                (email, user_id)).fetchone()
            if clash:
                return "email_taken"
            self.db.execute("UPDATE users SET email=?, role=? WHERE id=?",
                            (email, role, user_id))
            self.db.commit()
            return "updated"

    def set_user_password(self, user_id: str, pw_hash: str) -> str:
        """'updated' | 'not_found' | 'forbidden' (platform users are
        not tenant users — the route guards too, this is the
        store-level twin so future callers can't forget)."""
        with self._lock:
            row = self.db.execute(
                "SELECT id, role FROM users WHERE id=?",
                (user_id,)).fetchone()
            if not row:
                return "not_found"
            if row["role"] == "platform":
                return "forbidden"
            self.db.execute("UPDATE users SET pw_hash=? WHERE id=?",
                            (pw_hash, user_id))
            self.db.commit()
            return "updated"

    def delete_user(self, user_id: str) -> str:
        """'deleted' | 'not_found' | 'last_admin' (the tenant's only
        admin — deleting it would lock the tenant out of its own
        administration). Sessions go with the user."""
        with self._lock:
            row = self.db.execute("SELECT * FROM users WHERE id=?",
                                  (user_id,)).fetchone()
            if not row:
                return "not_found"
            if row["role"] == "platform":
                return "forbidden"
            if row["role"] == "admin" and row["tenant_id"]:
                n = self.db.execute(
                    "SELECT COUNT(*) AS n FROM users"
                    " WHERE tenant_id=? AND role='admin'",
                    (row["tenant_id"],)).fetchone()["n"]
                if n <= 1:
                    return "last_admin"
            self.db.execute("DELETE FROM sessions WHERE user_id=?",
                            (user_id,))
            self.db.execute("DELETE FROM users WHERE id=?", (user_id,))
            self.db.commit()
            return "deleted"

    # -- sessions -------------------------------------------------------
    def create_session(self, user_id: str, days: int = 7) -> str:
        token = secrets.token_urlsafe(32)
        th = __import__("hashlib").sha256(token.encode()).hexdigest()
        exp = (dt.datetime.now(dt.timezone.utc)
               + dt.timedelta(days=days)).isoformat(timespec="seconds")
        self.x("INSERT INTO sessions (token_hash,user_id,created_at,expires_at)"
               " VALUES (?,?,?,?)", (th, user_id, utcnow(), exp))
        return token

    def user_for_session(self, token: str):
        th = __import__("hashlib").sha256(token.encode()).hexdigest()
        row = self.x("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
        if not row:
            return None
        if dt.datetime.now(dt.timezone.utc) > dt.datetime.fromisoformat(row["expires_at"]):
            self.x("DELETE FROM sessions WHERE token_hash=?", (th,))
            return None
        return self.user(row["user_id"])

    def drop_session(self, token: str) -> None:
        th = __import__("hashlib").sha256(token.encode()).hexdigest()
        self.x("DELETE FROM sessions WHERE token_hash=?", (th,))

    # -- targets --------------------------------------------------------
    def create_target(self, tenant_id: str, host: str, label: str,
                      ports: str, adapters: str | None = None) -> str:
        tid = new_id()
        self.x("INSERT INTO targets (id,tenant_id,host,label,ports,adapters,"
               " created_at) VALUES (?,?,?,?,?,?,?)",
               (tid, tenant_id, host.strip().lower(), label, ports,
                adapters, utcnow()))
        return tid

    def set_target_adapters(self, tenant_id: str, target_id: str,
                            adapters: str) -> None:
        self.x("UPDATE targets SET adapters=? WHERE tenant_id=? AND id=?",
               (adapters, tenant_id, target_id))

    def targets(self, tenant_id: str):
        return self.x("SELECT * FROM targets WHERE tenant_id=? ORDER BY created_at",
                      (tenant_id,)).fetchall()

    def target_count(self, tenant_id: str) -> int:
        return self.x("SELECT COUNT(*) AS n FROM targets WHERE tenant_id=?",
                      (tenant_id,)).fetchone()["n"]

    def target(self, tenant_id: str, target_id: str):
        return self.x("SELECT * FROM targets WHERE tenant_id=? AND id=?",
                      (tenant_id, target_id)).fetchone()

    def delete_target(self, tenant_id: str, target_id: str) -> str:
        """Delete a target and everything attached to it (consents,
        scans). Returns 'deleted', 'not_found' (not this tenant's
        target) or 'busy' (a scan is queued/running — deleting would
        orphan the worker's writes). The existence check, the busy
        check and the deletes share one lock section: a concurrent
        enqueue cannot slip between them."""
        with self._lock:
            row = self.db.execute(
                "SELECT id FROM targets WHERE tenant_id=? AND id=?",
                (tenant_id, target_id)).fetchone()
            if not row:
                return "not_found"
            busy = self.db.execute(
                "SELECT 1 FROM scans WHERE tenant_id=? AND target_id=?"
                " AND status IN ('queued','running') LIMIT 1",
                (tenant_id, target_id)).fetchone()
            if busy:
                return "busy"
            self.db.execute(
                "DELETE FROM scans WHERE tenant_id=? AND target_id=?",
                (tenant_id, target_id))
            self.db.execute(
                "DELETE FROM consents WHERE tenant_id=? AND target_id=?",
                (tenant_id, target_id))
            self.db.execute(
                "DELETE FROM schedules WHERE tenant_id=? AND target_id=?",
                (tenant_id, target_id))
            self.db.execute(
                "DELETE FROM schedule_events WHERE tenant_id=? AND target_id=?",
                (tenant_id, target_id))
            self.db.execute(
                "DELETE FROM targets WHERE tenant_id=? AND id=?",
                (tenant_id, target_id))
            self.db.commit()
            return "deleted"

    # -- consents -------------------------------------------------------
    def create_consent(self, tenant_id: str, target_id: str, request_id: str,
                       consent_url: str, operator_secret: str,
                       txt_name: str | None, txt_value: str | None,
                       emailed: bool = False) -> str:
        cid = new_id()
        self.x("INSERT INTO consents (id,tenant_id,target_id,request_id,"
               " consent_url,operator_secret,txt_name,txt_value,status,"
               " emailed,created_at) VALUES (?,?,?,?,?,?,?,?, 'pending',?,?)",
               (cid, tenant_id, target_id, request_id, consent_url,
                operator_secret, txt_name, txt_value, 1 if emailed else 0,
                utcnow()))
        return cid

    def consent_for_target(self, tenant_id: str, target_id: str):
        return self.x(
            "SELECT * FROM consents WHERE tenant_id=? AND target_id=? "
            "ORDER BY created_at DESC LIMIT 1",
            (tenant_id, target_id)).fetchone()

    def mark_consent_authorized(self, tenant_id: str, consent_id: str,
                                artifact: str) -> None:
        self.x("UPDATE consents SET status='authorized', artifact=?,"
               " authorized_at=? WHERE tenant_id=? AND id=?",
               (artifact, utcnow(), tenant_id, consent_id))

    def mark_consent_failed(self, tenant_id: str, consent_id: str,
                            note: str = "") -> None:
        self.x("UPDATE consents SET status='failed', note=?"
               " WHERE tenant_id=? AND id=?",
               (note, tenant_id, consent_id))

    def mark_consent_emailed(self, tenant_id: str, consent_id: str) -> None:
        self.x("UPDATE consents SET emailed=1 WHERE tenant_id=? AND id=?",
               (tenant_id, consent_id))

    # -- scans ----------------------------------------------------------
    def create_scan(self, tenant_id: str, target_id: str) -> str | None:
        """Queue a scan, or return None if the target is not this
        tenant's (deleted between the route guard and the enqueue —
        the caller must 404 honestly instead of creating an orphan)."""
        with self._lock:
            row = self.db.execute(
                "SELECT id FROM targets WHERE tenant_id=? AND id=?",
                (tenant_id, target_id)).fetchone()
            if not row:
                return None
            sid = new_id()
            self.db.execute(
                "INSERT INTO scans (id,tenant_id,target_id,status,created_at)"
                " VALUES (?,?,?, 'queued',?)",
                (sid, tenant_id, target_id, utcnow()))
            self.db.commit()
            return sid

    def scan_count_for_month(self, tenant_id: str,
                             ym: str | None = None) -> int:
        """Scans queued in a UTC calendar month (default: current)."""
        ym = ym or utcnow()[:7]
        return self.x(
            "SELECT COUNT(*) AS n FROM scans WHERE tenant_id=?"
            " AND origin='worker' AND substr(created_at,1,7)=?",
            (tenant_id, ym)).fetchone()["n"]

    def fail_stale_running_scans(self) -> int:
        """Mark scans orphaned by a panel restart as failed.

        A 'running' row cannot survive the process that was executing
        it; leaving it there would block scheduling and target deletion
        forever. Queued scans are untouched: the worker will run them.
        """
        with self._lock:
            stale = self.db.execute(
                "SELECT id, tenant_id, target_id FROM scans"
                " WHERE status='running'").fetchall()
            if not stale:
                return 0
            now = utcnow()
            self.db.execute(
                "UPDATE scans SET status='failed', finished_at=?, error=?"
                " WHERE status='running'",
                (now, "panel restarted before the scan completed"))
            for row in stale:
                self.db.execute(
                    "UPDATE schedules SET last_status='failed'"
                    " WHERE tenant_id=? AND target_id=?",
                    (row["tenant_id"], row["target_id"]))
                self.db.execute(
                    "INSERT INTO schedule_events (id,tenant_id,target_id,"
                    " schedule_id,ts,event,detail) VALUES (?,?,?,?,?,?,?)",
                    (new_id(), row["tenant_id"], row["target_id"], None,
                     now, "scan_failed",
                     f"panel restarted (scan {row['id']})"))
            self.db.commit()
            return len(stale)

    # -- schedules -------------------------------------------------------
    def save_schedule(self, tenant_id: str, target_id: str, cadence: str,
                      hour: int, minute: int, weekday: int,
                      day_of_month: int, next_run_at: str) -> str:
        with self._lock:
            row = self.db.execute(
                "SELECT id FROM schedules WHERE tenant_id=? AND target_id=?",
                (tenant_id, target_id)).fetchone()
            if row:
                sid = row["id"]
                self.db.execute(
                    "UPDATE schedules SET cadence=?, hour=?, minute=?,"
                    " weekday=?, day_of_month=?, enabled=1, next_run_at=?,"
                    " last_status=NULL WHERE id=?",
                    (cadence, hour, minute, weekday, day_of_month,
                     next_run_at, sid))
            else:
                sid = new_id()
                self.db.execute(
                    "INSERT INTO schedules (id,tenant_id,target_id,cadence,"
                    " hour,minute,weekday,day_of_month,enabled,next_run_at,"
                    " created_at) VALUES (?,?,?,?,?,?,?,?,1,?,?)",
                    (sid, tenant_id, target_id, cadence, hour, minute,
                     weekday, day_of_month, next_run_at, utcnow()))
            self.db.commit()
            return sid

    def schedule_for_target(self, tenant_id: str, target_id: str):
        return self.x(
            "SELECT * FROM schedules WHERE tenant_id=? AND target_id=?",
            (tenant_id, target_id)).fetchone()

    def schedules_for_tenant(self, tenant_id: str):
        return self.x(
            "SELECT * FROM schedules WHERE tenant_id=? ORDER BY created_at",
            (tenant_id,)).fetchall()

    def delete_schedule(self, tenant_id: str, target_id: str) -> None:
        self.x("DELETE FROM schedules WHERE tenant_id=? AND target_id=?",
               (tenant_id, target_id))

    def due_schedules(self, now_iso: str):
        return self.x(
            "SELECT * FROM schedules WHERE enabled=1"
            " AND next_run_at IS NOT NULL AND next_run_at<=?"
            " ORDER BY next_run_at", (now_iso,)).fetchall()

    def claim_schedule(self, schedule_id: str, expected_next: str,
                       new_next: str) -> bool:
        """Reserve a due run; the caller then records its outcome."""
        with self._lock:
            cur = self.db.execute(
                "UPDATE schedules SET next_run_at=? WHERE id=?"
                " AND next_run_at=? AND enabled=1",
                (new_next, schedule_id, expected_next))
            self.db.commit()
            return cur.rowcount == 1

    def mark_schedule(self, schedule_id: str, status: str,
                      last_run_at: str | None = None,
                      enabled: bool | None = None,
                      next_run_at: str | None = None) -> None:
        sets = ["last_status=?"]
        params: list = [status]
        if last_run_at is not None:
            sets.append("last_run_at=?")
            params.append(last_run_at)
        if enabled is not None:
            sets.append("enabled=?")
            params.append(1 if enabled else 0)
        if next_run_at is not None:
            sets.append("next_run_at=?")
            params.append(next_run_at)
        params.append(schedule_id)
        self.x(f"UPDATE schedules SET {','.join(sets)} WHERE id=?",
               tuple(params))

    def active_scan_for_target(self, tenant_id: str, target_id: str):
        return self.x(
            "SELECT * FROM scans WHERE tenant_id=? AND target_id=?"
            " AND status IN ('queued','running') LIMIT 1",
            (tenant_id, target_id)).fetchone()

    # -- schedule events -------------------------------------------------
    def log_schedule_event(self, tenant_id: str, target_id: str,
                           event: str, detail: str = "",
                           schedule_id: str | None = None) -> str:
        eid = new_id()
        self.x(
            "INSERT INTO schedule_events (id,tenant_id,target_id,"
            " schedule_id,ts,event,detail) VALUES (?,?,?,?,?,?,?)",
            (eid, tenant_id, target_id, schedule_id, utcnow(), event,
             (detail or "")[:500]))
        return eid

    def schedule_events(self, tenant_id: str, target_id: str,
                        limit: int = 20):
        return self.x(
            "SELECT * FROM schedule_events WHERE tenant_id=? AND target_id=?"
            " ORDER BY ts DESC, rowid DESC LIMIT ?",
            (tenant_id, target_id, int(limit))).fetchall()

    # -- billing ----------------------------------------------------------
    def billing_for_tenant(self, tenant_id: str):
        return self.x("SELECT * FROM billing_customers WHERE tenant_id=?",
                      (tenant_id,)).fetchone()

    def tenant_by_billing_customer(self, customer_id: str):
        return self.x(
            "SELECT t.* FROM tenants t JOIN billing_customers b"
            " ON b.tenant_id=t.id WHERE b.customer_id=?",
            (customer_id,)).fetchone()

    def upsert_billing(self, tenant_id: str,
                       customer_id: str | None = None,
                       subscription_id: str | None = None,
                       price_id: str | None = None,
                       status: str | None = None,
                       current_period_end: str | None = None) -> None:
        self.x(
            "INSERT INTO billing_customers (tenant_id,customer_id,"
            " subscription_id,price_id,status,current_period_end,updated_at)"
            " VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(tenant_id) DO UPDATE SET"
            " customer_id=COALESCE(excluded.customer_id,"
            "   billing_customers.customer_id),"
            " subscription_id=COALESCE(excluded.subscription_id,"
            "   billing_customers.subscription_id),"
            " price_id=COALESCE(excluded.price_id,"
            "   billing_customers.price_id),"
            " status=COALESCE(excluded.status, billing_customers.status),"
            " current_period_end=COALESCE(excluded.current_period_end,"
            "   billing_customers.current_period_end),"
            " updated_at=excluded.updated_at",
            (tenant_id, customer_id, subscription_id, price_id, status,
             current_period_end, utcnow()))

    def billing_event_seen(self, event_id: str) -> bool:
        return self.x("SELECT 1 FROM billing_events WHERE id=?",
                      (event_id,)).fetchone() is not None

    def record_billing_event(self, event_id: str, event_type: str) -> None:
        self.x("INSERT OR IGNORE INTO billing_events (id,type,received_at)"
               " VALUES (?,?,?)", (event_id, event_type, utcnow()))

    def recent_billing_events(self, limit: int = 20):
        return self.x(
            "SELECT * FROM billing_events ORDER BY received_at DESC,"
            " rowid DESC LIMIT ?", (int(limit),)).fetchall()

    def next_queued_scan(self):
        with self._lock:
            row = self.x("SELECT * FROM scans WHERE status='queued'"
                         " ORDER BY created_at LIMIT 1").fetchone()
            if row:
                self.x("UPDATE scans SET status='running', started_at=?"
                       " WHERE id=?", (utcnow(), row["id"]))
            return row

    def scan(self, tenant_id: str, scan_id: str):
        return self.x("SELECT * FROM scans WHERE tenant_id=? AND id=?",
                      (tenant_id, scan_id)).fetchone()

    def scans_of_target(self, tenant_id: str, target_id: str):
        return self.x("SELECT * FROM scans WHERE tenant_id=? AND target_id=?"
                     " ORDER BY created_at DESC",
                     (tenant_id, target_id)).fetchall()

    # -- cross-tenant views (platform admin only) -----------------------
    def recent_scans_all(self, limit: int = 30):
        return self.x(
            "SELECT s.*, t.name AS tenant_name, g.host AS target_host"
            " FROM scans s JOIN tenants t ON t.id = s.tenant_id"
            " JOIN targets g ON g.id = s.target_id"
            " ORDER BY s.created_at DESC LIMIT ?", (limit,)).fetchall()

    def recent_consents_all(self, limit: int = 30):
        return self.x(
            "SELECT c.*, t.name AS tenant_name, g.host AS target_host"
            " FROM consents c JOIN tenants t ON t.id = c.tenant_id"
            " JOIN targets g ON g.id = c.target_id"
            " ORDER BY c.created_at DESC LIMIT ?", (limit,)).fetchall()

    def recent_users_all(self, limit: int = 30):
        return self.x(
            "SELECT u.email, u.role, u.created_at, t.name AS tenant_name"
            " FROM users u LEFT JOIN tenants t ON t.id = u.tenant_id"
            " ORDER BY u.created_at DESC LIMIT ?", (limit,)).fetchall()

    def previous_scan_json(self, tenant_id: str, target_id: str,
                           before_scan_id: str) -> str | None:
        rows = self.x("SELECT id, scan_json FROM scans WHERE tenant_id=? AND"
                      " target_id=? AND status='done' AND scan_json IS NOT NULL"
                      " AND id != ? ORDER BY created_at DESC",
                      (tenant_id, target_id, before_scan_id)).fetchall()
        return rows[0]["scan_json"] if rows else None

    def finish_scan(self, scan_id: str, counts: dict, drift: dict | None,
                    report: str, scan_json: str) -> None:
        # drift=None (first scan of a target) must be stored as SQL NULL:
        # json.dumps(None) is the string "null", which is TRUTHY and used
        # to crash the target page's drift rendering (live 500).
        self.x("UPDATE scans SET status='done', finished_at=?, counts=?,"
               " drift=?, report=?, scan_json=? WHERE id=?",
               (utcnow(), json.dumps(counts),
                json.dumps(drift) if drift is not None else None,
                report, scan_json, scan_id))

    def fail_scan(self, scan_id: str, error: str) -> None:
        self.x("UPDATE scans SET status='failed', finished_at=?, error=?"
               " WHERE id=?", (utcnow(), error[:500], scan_id))

    def import_scan(self, tenant_id: str, target_id: str, counts: dict,
                    drift: dict | None, report: str | None,
                    scan_json: str) -> str:
        """A scan that ran elsewhere (lynis on the target server) lands
        in the same target history: status done, origin 'import'."""
        sid = new_id()
        self.x(
            "INSERT INTO scans (id,tenant_id,target_id,status,origin,"
            " created_at,started_at,finished_at,counts,drift,report,"
            " scan_json) VALUES (?,?,?, 'done', 'import', ?,?,?,?,?,?,?)",
            (sid, tenant_id, target_id, utcnow(), utcnow(), utcnow(),
             json.dumps(counts),
             json.dumps(drift) if drift is not None else None,
             report, scan_json))
        return sid

    def close(self):
        self.db.close()
