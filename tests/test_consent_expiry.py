"""Expired consent: UI, manual enqueue and worker must agree.

The signed artifact's expires_at is the source of truth. Scheduled
scans already pause; these tests cover the manual path and the UI.
"""
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from panel.app import consent_state, security
from panel.app.main import Settings, create_app
from panel.app.worker import Worker

PW = "pw-segreta-1"


class ConsentStateTests(unittest.TestCase):
    def test_expiry_parsing_and_comparison(self):
        expired = {"artifact": json.dumps({"authorization": {
            "expires_at": "2020-01-01T00:00:00+00:00"}})}
        valid = {"artifact": json.dumps({"authorization": {
            "expires_at": "2099-01-01T00:00:00+00:00"}})}
        self.assertTrue(consent_state.is_expired(expired))
        self.assertFalse(consent_state.is_expired(valid))
        self.assertIsNone(consent_state.expires_at({"artifact": ""}))
        self.assertFalse(consent_state.is_expired({"artifact": ""}))
        naive = {"artifact": json.dumps({"authorization": {
            "expires_at": "2020-01-01T00:00:00"}})}
        self.assertTrue(consent_state.is_expired(naive))


class ConsentExpiryWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email="admin@funkysys.org",
            admin_password="boot-secret",
        ), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Expired Srl", plan="pro")
        self.target = self.store.create_target(
            self.tid, "expired.example.com", "", "80,443", "passive")
        self.store.create_user("owner@expired.it",
                               security.hash_password(PW),
                               "admin", self.tid)
        self.client.post("/login",
                         data={"email": "owner@expired.it",
                               "password": PW},
                         follow_redirects=True)

    def _authorize(self, expires_at):
        cid = self.store.create_consent(
            self.tid, self.target, "req", "http://consent/tok", "sec",
            None, None)
        self.store.mark_consent_authorized(
            self.tid, cid, json.dumps(
                {"authorization": {"expires_at": expires_at}}))

    def test_expired_target_page_shows_badge_and_no_scan_button(self):
        self._authorize("2020-01-01T00:00:00+00:00")
        html = self.client.get(f"/targets/{self.target}").text
        self.assertIn("autorizzazione scaduta", html)
        self.assertIn("2020-01-01", html)
        self.assertNotIn("Scansiona ora", html)
        self.assertIn("Richiedi l'autorizzazione", html)

    def test_valid_target_page_shows_authorized_and_scan_button(self):
        self._authorize("2099-01-01T00:00:00+00:00")
        html = self.client.get(f"/targets/{self.target}").text
        self.assertIn("autorizzato via nullaosta", html)
        self.assertIn("2099-01-01", html)
        self.assertIn("Scansiona ora", html)

    def test_manual_scan_is_refused_before_enqueue(self):
        self._authorize("2020-01-01T00:00:00+00:00")
        r = self.client.post(f"/targets/{self.target}/scan",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn("Autorizzazione+scaduta", r.headers["location"])
        self.assertEqual(
            self.store.scans_of_target(self.tid, self.target), [])


class ConsentExpiryWorkerTests(unittest.TestCase):
    def test_worker_fails_expired_scan_without_running_cli(self):
        tmp = Path(tempfile.mkdtemp())
        app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email="admin@funkysys.org",
            admin_password="boot-secret",
        ), run_worker=False)
        store = app.state.store
        self.addCleanup(store.close)
        tid = store.create_tenant("Worker Expired", plan="pro")
        target = store.create_target(
            tid, "expired-worker.example.com", "", "80,443", "passive")
        cid = store.create_consent(
            tid, target, "req", "http://consent/tok", "sec", None, None)
        store.mark_consent_authorized(
            tid, cid, json.dumps({"authorization": {
                "expires_at": "2020-01-01T00:00:00+00:00"}}))
        sid = store.create_scan(tid, target)
        worker = Worker(store, b"k", "http://panel.test")
        worker._run(store.scan(tid, sid))
        scan = store.scan(tid, sid)
        self.assertEqual(scan["status"], "failed")
        self.assertIn("expired", scan["error"].lower())


if __name__ == "__main__":
    unittest.main()