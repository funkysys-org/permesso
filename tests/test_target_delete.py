"""Target deletion from the web UI: cascade, tenant scoping, safety.

- a tenant member can delete its own target; the target's consents
  and scan history go with it
- another tenant's target is a 404 (no cross-tenant deletes)
- a queued/running scan blocks the delete (no orphan worker writes)
- anonymous users cannot delete
- the target page shows the delete form
"""
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from panel.app import security
from panel.app.main import Settings, create_app

PW = "pw-segreta-1"


class TargetDeleteTests(unittest.TestCase):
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
        self.tid = self.store.create_tenant("Rossi Srl")
        self.store.create_user("mario@rossi.it",
                               security.hash_password(PW), "member", self.tid)

    def _login(self):
        self.client.post("/login",
                         data={"email": "mario@rossi.it", "password": PW},
                         follow_redirects=True)

    def _target(self, tenant_id=None, host="demo.local"):
        return self.store.create_target(
            tenant_id or self.tid, host, "Demo", "80,443")

    def test_delete_removes_target_scans_and_consents(self):
        self._login()
        tid = self._target()
        self.store.create_consent(self.tid, tid, "req-1", "http://c",
                                  "sec", None, None)
        sid = self.store.create_scan(self.tid, tid)
        self.store.x("UPDATE scans SET status='done' WHERE id=?", (sid,))
        r = self.client.post(f"/targets/{tid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertTrue(r.headers["location"].startswith("/?m="))
        self.assertIsNone(self.store.target(self.tid, tid))
        self.assertEqual(self.store.scans_of_target(self.tid, tid), [])
        self.assertIsNone(self.store.consent_for_target(self.tid, tid))
        home = self.client.get("/")
        self.assertNotIn("demo.local", home.text)

    def test_delete_other_tenant_target_is_404(self):
        self._login()
        other = self.store.create_tenant("Bianchi SpA")
        otid = self._target(tenant_id=other, host="other.local")
        r = self.client.post(f"/targets/{otid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 404)
        self.assertIsNotNone(self.store.target(other, otid))

    def test_delete_blocked_while_scan_is_queued(self):
        self._login()
        tid = self._target()
        sid = self.store.create_scan(self.tid, tid)
        r = self.client.post(f"/targets/{tid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn(f"/targets/{tid}", r.headers["location"])
        self.assertIsNotNone(self.store.target(self.tid, tid))
        self.assertEqual(len(self.store.scans_of_target(self.tid, tid)), 1)

    def test_delete_requires_login(self):
        tid = self._target()
        r = self.client.post(f"/targets/{tid}/delete",
                             follow_redirects=False)
        self.assertIn(r.status_code, (302, 303, 307))
        self.assertIsNotNone(self.store.target(self.tid, tid))

    def test_target_page_shows_delete_form(self):
        self._login()
        tid = self._target()
        page = self.client.get(f"/targets/{tid}")
        self.assertIn(f'action="/targets/{tid}/delete"', page.text)
        self.assertIn("Elimina", page.text)

    # -- race hardening (reviewer follow-up) ----------------------------
    def test_delete_blocked_while_scan_is_running(self):
        self._login()
        tid = self._target()
        sid = self.store.create_scan(self.tid, tid)
        self.store.x("UPDATE scans SET status='running' WHERE id=?", (sid,))
        r = self.client.post(f"/targets/{tid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn(f"/targets/{tid}", r.headers["location"])
        self.assertIsNotNone(self.store.target(self.tid, tid))

    def test_create_scan_refuses_missing_target(self):
        self.assertIsNone(
            self.store.create_scan(self.tid, "no-such-target"))

    def test_delete_target_contract(self):
        tid = self._target()
        self.assertEqual(self.store.delete_target(self.tid, tid), "deleted")
        self.assertEqual(self.store.delete_target(self.tid, tid),
                         "not_found")

    def test_delete_target_busy_contract(self):
        tid = self._target()
        self.store.create_scan(self.tid, tid)
        self.assertEqual(self.store.delete_target(self.tid, tid), "busy")
        self.assertIsNotNone(self.store.target(self.tid, tid))

    def test_orphan_scan_is_invisible_in_platform_recent(self):
        self.store.x(
            "INSERT INTO scans (id,tenant_id,target_id,status,created_at)"
            " VALUES (?,?,?, 'done', ?)",
            ("orphan1", self.tid, "missing-target",
             "2026-01-01T00:00:00+00:00"))
        ids = [r["id"] for r in self.store.recent_scans_all()]
        self.assertNotIn("orphan1", ids)


if __name__ == "__main__":
    unittest.main()