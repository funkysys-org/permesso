"""Admin CRUD: tenants and users lifecycle (platform role only).

- rename tenant; delete tenant cascades users/sessions/targets/
  consents/scans in one transaction; blocked while scans are active
- update user email/role; duplicate email refused; reset password
  shows a one-time temporary password; delete user (sessions go too)
- the last admin of a tenant cannot be deleted (no admin lockout)
"""
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from fastapi.testclient import TestClient

from panel.app import security
from panel.app.main import Settings, create_app

ADMIN = "admin@funkysys.org"
PW = "boot-secret"


class AdminCrudTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email=ADMIN, admin_password=PW,
        ), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Rossi Srl")
        self.uid = self.store.create_user(
            "mario@rossi.it", security.hash_password("old-pw"),
            "admin", self.tid)
        self.member = self.store.create_user(
            "luca@rossi.it", security.hash_password("member-pw"),
            "member", self.tid)

    def _login_platform(self):
        self.client.post("/login",
                         data={"email": ADMIN, "password": PW},
                         follow_redirects=True)

    def _login_tenant(self, email="mario@rossi.it", pw="old-pw"):
        self.client.post("/login", data={"email": email, "password": pw},
                         follow_redirects=True)

    # -- tenant rename / delete ----------------------------------------
    def test_rename_tenant(self):
        self._login_platform()
        r = self.client.post(f"/admin/tenants/{self.tid}/rename",
                             data={"name": "Rossi & Partners"},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.store.tenant(self.tid)["name"],
                         "Rossi & Partners")

    def test_rename_requires_platform(self):
        self._login_tenant()
        r = self.client.post(f"/admin/tenants/{self.tid}/rename",
                             data={"name": "Hacked"},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.store.tenant(self.tid)["name"], "Rossi Srl")

    def test_delete_tenant_cascades(self):
        self._login_platform()
        target = self.store.create_target(self.tid, "demo.local", "", "80")
        self.store.create_consent(self.tid, target, "r", "http://c", "s",
                                  None, None)
        sid = self.store.create_scan(self.tid, target)
        self.store.x("UPDATE scans SET status='done' WHERE id=?", (sid,))
        token = self.store.create_session(self.uid)
        r = self.client.post(f"/admin/tenants/{self.tid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIsNone(self.store.tenant(self.tid))
        self.assertIsNone(self.store.user_by_email("mario@rossi.it"))
        self.assertIsNone(self.store.target(self.tid, target))
        self.assertEqual(self.store.scans_of_target(self.tid, target), [])
        self.assertIsNone(self.store.user_for_session(token))

    def test_delete_tenant_blocked_with_active_scan(self):
        self._login_platform()
        target = self.store.create_target(self.tid, "demo.local", "", "80")
        self.store.create_scan(self.tid, target)  # queued
        r = self.client.post(f"/admin/tenants/{self.tid}/delete",
                             follow_redirects=False)
        self.assertIn("corso", r.headers["location"])
        self.assertIsNotNone(self.store.tenant(self.tid))

    # -- user update / password / delete -------------------------------
    def test_update_user_email_and_role(self):
        self._login_platform()
        r = self.client.post(f"/admin/users/{self.member}/update",
                             data={"email": "luca.bianchi@rossi.it",
                                   "role": "admin"},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        u = self.store.user(self.member)
        self.assertEqual(u["email"], "luca.bianchi@rossi.it")
        self.assertEqual(u["role"], "admin")

    def test_update_user_duplicate_email_refused(self):
        self._login_platform()
        r = self.client.post(f"/admin/users/{self.member}/update",
                             data={"email": "mario@rossi.it",
                                   "role": "member"},
                             follow_redirects=False)
        self.assertIn("gi%C3%A0+presente", r.headers["location"])
        self.assertEqual(self.store.user(self.member)["email"],
                         "luca@rossi.it")

    def test_reset_password_shows_temp_and_works(self):
        self._login_platform()
        r = self.client.post(f"/admin/users/{self.member}/password",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertNotIn("pw=", r.headers["location"])
        import re
        m = re.search(r"pp_tmpw=([^;]+)", r.headers["set-cookie"])
        self.assertIsNotNone(m)
        tmp_code = m.group(1)
        page = self.client.get("/admin")
        self.assertIn(tmp_code, page.text)
        again = self.client.get("/admin")
        self.assertNotIn(tmp_code, again.text)
        self._login_tenant("luca@rossi.it", tmp_code)
        self.assertIn('class="nav"', self.client.get("/").text)

    def test_delete_user_removes_sessions(self):
        self._login_platform()
        token = self.store.create_session(self.member)
        r = self.client.post(f"/admin/users/{self.member}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIsNone(self.store.user(self.member))
        self.assertIsNone(self.store.user_for_session(token))

    def test_last_tenant_admin_cannot_be_deleted(self):
        self._login_platform()
        r = self.client.post(f"/admin/users/{self.uid}/delete",
                             follow_redirects=False)
        self.assertIn("ultimo+admin", r.headers["location"])
        self.assertIsNotNone(self.store.user(self.uid))

    def test_admin_page_lists_users(self):
        self._login_platform()
        page = self.client.get("/admin")
        self.assertIn("mario@rossi.it", page.text)
        self.assertIn("luca@rossi.it", page.text)

    def test_platform_users_are_not_manageable_from_tenant_admin(self):
        self._login_platform()
        pwid = self.store.create_user(
            "root2@funkysys.org", security.hash_password("pw"),
            "platform", None)
        r = self.client.post(
            f"/admin/users/{pwid}/update",
            data={"email": "x@y.z", "role": "admin"},
            follow_redirects=False)
        self.assertEqual(r.status_code, 403)
        r = self.client.post(f"/admin/users/{pwid}/password",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 403)
        r = self.client.post(f"/admin/users/{pwid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 403)
        self.assertIsNotNone(self.store.user(pwid))
        self.assertTrue(security.verify_password(
            "pw", self.store.user(pwid)["pw_hash"]))


    def test_last_admin_cannot_be_demoted(self):
        self._login_platform()
        r = self.client.post(
            f"/admin/users/{self.uid}/update",
            data={"email": "mario@rossi.it", "role": "member"},
            follow_redirects=False)
        self.assertIn("ultimo+admin", r.headers["location"])
        self.assertEqual(self.store.user(self.uid)["role"], "admin")

    def test_set_user_password_refuses_platform(self):
        pwid = self.store.create_user(
            "root3@funkysys.org", security.hash_password("pw"),
            "platform", None)
        self.assertEqual(
            self.store.set_user_password(
                pwid, security.hash_password("new")),
            "forbidden")
        self.assertTrue(security.verify_password(
            "pw", self.store.user(pwid)["pw_hash"]))


if __name__ == "__main__":
    unittest.main()