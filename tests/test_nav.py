"""Role-aware navigation in the shared base template.

- anonymous visitors get the public marketing home with the public nav
- a tenant member sees the tenant area only (Target)
- a platform admin additionally sees the Piattaforma section
  (Tenant, Audit) — the menu mirrors the server-side role guards,
  it never replaces them
- the current section is marked with the `on` class
"""
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from panel.app import security
from panel.app.main import Settings, create_app

ADMIN = "admin@funkysys.org"
PW = "pw-segreta-1"


class NavTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email=ADMIN, admin_password="boot-secret",
        ), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Rossi Srl")
        self.store.create_user("mario@rossi.it",
                               security.hash_password(PW), "member", self.tid)

    def _login(self, email, password):
        return self.client.post(
            "/login", data={"email": email, "password": password},
            follow_redirects=True)

    # -- anonymous ------------------------------------------------------
    def test_anonymous_root_is_public_with_nav(self):
        r = self.client.get("/", follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn('class="nav"', r.text)
        self.assertIn("Scansione di sicurezza autorizzata", r.text)
        self.assertIn('href="/login"', r.text)

    def test_login_page_has_public_nav(self):
        r = self.client.get("/login")
        self.assertIn('class="nav"', r.text)
        self.assertIn('href="/login" class="on"', r.text)

    # -- platform admin -------------------------------------------------
    def test_platform_sees_platform_section(self):
        self._login(ADMIN, "boot-secret")
        r = self.client.get("/admin")
        self.assertIn("Piattaforma", r.text)
        self.assertIn('href="/admin" class="on"', r.text)
        self.assertIn('href="/admin/audit"', r.text)

    def test_platform_audit_is_active_on_audit_page(self):
        self._login(ADMIN, "boot-secret")
        r = self.client.get("/admin/audit")
        self.assertIn('href="/admin/audit" class="on"', r.text)
        self.assertNotIn('href="/admin" class="on"', r.text)

    # -- tenant member --------------------------------------------------
    def test_tenant_member_sees_only_tenant_area(self):
        self._login("mario@rossi.it", PW)
        r = self.client.get("/")
        self.assertIn('class="nav"', r.text)
        self.assertIn('href="/" class="on"', r.text)
        self.assertNotIn("Piattaforma", r.text)
        self.assertNotIn('href="/admin"', r.text)
        self.assertNotIn('href="/admin/audit"', r.text)

    def test_target_area_stays_active_on_target_pages(self):
        self._login("mario@rossi.it", PW)
        tid = self.store.create_target(self.tid, "demo.local", "Demo",
                                       "80,443", "")
        r = self.client.get(f"/targets/{tid}")
        self.assertIn('href="/" class="on"', r.text)


if __name__ == "__main__":
    unittest.main()