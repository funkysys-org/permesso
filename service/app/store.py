"""SQLite store: consent requests + append-only hash-chained audit log.

The chain gives tamper-evidence without a blockchain: every event's hash
covers the previous hash, so any retroactive edit breaks verification of
every later entry. (RFC 3161 timestamping of the chain head is the planned
next step, not needed for the MVP.)
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import datetime as dt

_SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    grantee TEXT NOT NULL,
    purpose TEXT NOT NULL,
    subject TEXT NOT NULL,
    days INTEGER NOT NULL,
    grantor_contact TEXT,
    consent_token_hash TEXT NOT NULL UNIQUE,
    operator_secret_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence TEXT,
    evidence_at TEXT,
    grantor_email TEXT,
    artifact TEXT,
    txt_name TEXT,
    txt_value TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    request_id TEXT,
    payload TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        import threading
        self._lock = threading.RLock()
        # FastAPI serves sync endpoints from worker threads: the same
        # connection must be usable across them (requests are sequential
        # and every write takes self._lock).
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.executescript(_SCHEMA)
            self.db.commit()
            cols = {r["name"] for r in
                    self.db.execute("PRAGMA table_info(requests)")}
            if "note" not in cols:
                self.db.execute("ALTER TABLE requests ADD COLUMN note TEXT")
                self.db.commit()
            row = self.db.execute(
                "SELECT hash FROM log ORDER BY seq DESC LIMIT 1").fetchone()
            self._head = row["hash"] if row else None
            if not self._head:
                self._unlock_log("genesis", None, {"service": "nullaosta"})

    def _unlock_log(self, event: str, request_id: str | None, payload: dict) -> None:
        ts = utcnow()
        h = _sha((self._head or "").encode() + ts.encode()
                 + event.encode() + _canonical(payload))
        self.db.execute(
            "INSERT INTO log (ts, event, request_id, payload, hash) VALUES (?,?,?,?,?)",
            (ts, event, request_id, json.dumps(payload, sort_keys=True), h))
        self.db.commit()
        self._head = h

    # -- audit log ------------------------------------------------------
    def log(self, event: str, request_id: str | None, payload: dict) -> None:
        with self._lock:
            self._unlock_log(event, request_id, payload)

    def verify_chain(self) -> bool:
        head = None
        try:
            for row in self.db.execute("SELECT * FROM log ORDER BY seq"):
                expect = _sha((head or "").encode() + row["ts"].encode()
                              + row["event"].encode()
                              + _canonical(json.loads(row["payload"])))
                if expect != row["hash"]:
                    return False
                head = row["hash"]
        except (ValueError, TypeError):
            return False
        return True

    def log_tail(self, n: int = 50) -> list[dict]:
        rows = self.db.execute(
            "SELECT * FROM log ORDER BY seq DESC LIMIT ?", (n,)).fetchall()
        return [dict(r) for r in rows]

    # -- requests -------------------------------------------------------
    def create_request(self, grantee: str, purpose: str, subject: dict,
                       days: int, grantor_contact: str | None,
                       ttl_hours: float) -> dict:
        rid = secrets.token_hex(6)
        consent_token = secrets.token_urlsafe(32)
        operator_secret = secrets.token_urlsafe(24)
        txt_value = secrets.token_urlsafe(16)
        now = dt.datetime.now(dt.timezone.utc)
        row = {
            "id": rid,
            "grantee": grantee,
            "purpose": purpose,
            "subject": json.dumps(subject, sort_keys=True),
            "days": days,
            "grantor_contact": grantor_contact,
            "consent_token_hash": _sha(consent_token.encode()),
            "operator_secret_hash": _sha(operator_secret.encode()),
            "status": "pending",
            "created_at": now.isoformat(timespec="seconds"),
            "expires_at": (now + dt.timedelta(hours=ttl_hours)
                           ).isoformat(timespec="seconds"),
            "txt_name": None,
            "txt_value": txt_value,
        }
        cols = ",".join(row)
        self.db.execute(
            f"INSERT INTO requests ({cols}) VALUES ({','.join('?' * len(row))})",
            tuple(row.values()))
        self.db.commit()
        return {"id": rid, "consent_token": consent_token,
                "operator_secret": operator_secret, "txt_value": txt_value}

    def by_consent_token(self, token: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM requests WHERE consent_token_hash = ?",
            (_sha(token.encode()),)).fetchone()

    def by_id(self, rid: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM requests WHERE id = ?", (rid,)).fetchone()

    def mark_emailed(self, rid: str) -> None:
        self.db.execute("UPDATE requests SET status='emailed' WHERE id=?", (rid,))
        self.db.commit()

    def complete_consent(self, rid: str, evidence: str,
                         grantor_email: str, artifact: str) -> None:
        self.db.execute(
            "UPDATE requests SET status='consented', evidence=?, evidence_at=?,"
            " grantor_email=?, artifact=? WHERE id=?",
            (evidence, utcnow(), grantor_email, artifact, rid))
        self.db.commit()

    def mark_refused(self, rid: str, note: str = "") -> None:
        self.db.execute(
            "UPDATE requests SET status='refused', note=? WHERE id=?",
            (note, rid))
        self.db.commit()

    def mark_cancelled(self, rid: str) -> None:
        self.db.execute(
            "UPDATE requests SET status='cancelled' WHERE id=?", (rid,))
        self.db.commit()

    def close(self) -> None:
        self.db.close()
