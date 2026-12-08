"""Panel i18n: IT source strings, EN translations, language switch."""
import ast
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from panel.app import i18n, mailer, security
from panel.app.main import Settings, _local_path, create_app

ADMIN = "admin@funkysys.org"
PW = "pw-segreta-1"


class I18nUnitTests(unittest.TestCase):
    def test_italian_is_the_source_language(self):
        self.assertEqual(i18n.translate("Accedi", "it"), "Accedi")

    def test_english_translation_and_fallback(self):
        self.assertEqual(i18n.translate("Accedi", "en"), "Log in")
        self.assertEqual(i18n.translate("stringa non catalogata", "en"),
                         "stringa non catalogata")

    def test_placeholders_are_formatted_in_both_languages(self):
        self.assertEqual(
            i18n.translate("Porte: {ports}", "it", ports="80,443"),
            "Porte: 80,443")
        self.assertEqual(
            i18n.translate("Porte: {ports}", "en", ports="80,443"),
            "Ports: 80,443")

    def test_dynamic_message_prefix_is_translated(self):
        self.assertEqual(
            i18n.translate("Strumenti non inclusi nel tuo piano: nuclei",
                           "en"),
            "Tools not included in your plan: nuclei")

    def test_unknown_language_falls_back_to_italian(self):
        self.assertEqual(i18n.normalize("xx"), "it")
        self.assertEqual(i18n.translate("Accedi", "xx"), "Accedi")

    def test_redirect_path_rejects_backslash_and_protocol_relative(self):
        self.assertEqual(_local_path("/\\evil.example"), "/")
        self.assertEqual(_local_path("//evil.example"), "/")
        self.assertEqual(_local_path("https://evil.example"), "/")
        self.assertEqual(_local_path("/targets/abc"), "/targets/abc")


class I18nCoverageTests(unittest.TestCase):
    def test_every_static_key_has_an_english_entry(self):
        root = Path(__file__).resolve().parents[1] / "panel" / "app"
        keys = set()
        for template in (root / "templates").glob("*.html"):
            text = template.read_text()
            for match in re.finditer(r'\bt\(\s*(["\'])(.*?)\1', text, re.S):
                keys.add(match.group(2))
        for source in root.glob("*.py"):
            tree = ast.parse(source.read_text())
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not (isinstance(func, ast.Attribute)
                        and func.attr == "translate"):
                    continue
                if (node.args and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)):
                    keys.add(node.args[0].value)
        missing = sorted(k for k in keys if k not in i18n.EN)
        self.assertEqual(missing, [], f"missing EN translations: {missing}")


class I18nWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email=ADMIN, admin_password="boot-secret",
            stripe_secret_key="sk_test",
            stripe_webhook_secret="whsec",
            stripe_price_base="price_base",
            stripe_price_pro="price_pro",
        ), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Rossi Srl")
        self.store.create_user("mario@rossi.it",
                               security.hash_password(PW), "member", self.tid)
        self.store.create_user("anna@rossi.it",
                               security.hash_password(PW), "admin", self.tid)

    def _login(self, email, password=PW):
        return self.client.post(
            "/login", data={"email": email, "password": password},
            follow_redirects=True)

    def test_login_defaults_to_italian(self):
        r = self.client.get("/login")
        self.assertIn('<html lang="it">', r.text)
        self.assertIn("Accedi", r.text)
        self.assertIn('action="/lang/en', r.text)

    def test_switch_to_english_on_login_page(self):
        r = self.client.post("/lang/en", data={"next": "/login"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(r.headers["location"], "/login")
        page = self.client.get("/login")
        self.assertIn('<html lang="en">', page.text)
        self.assertIn("Log in", page.text)
        self.assertIn("Restricted access", page.text)

    def test_invalid_language_is_404(self):
        self.assertEqual(self.client.post("/lang/xx", data={"next": "/"}).status_code, 404)

    def test_switch_rejects_external_redirect(self):
        r = self.client.post(
            "/lang/en", data={"next": "https://evil.example"},
            follow_redirects=False)
        self.assertEqual(r.headers["location"], "/")

    def test_tenant_language_persists_for_the_workspace(self):
        self._login("mario@rossi.it")
        self.client.post("/lang/en", data={"next": "/"})
        self.assertEqual(self.store.tenant(self.tid)["lang"], "en")
        page = self.client.get("/")
        self.assertIn('<html lang="en">', page.text)
        self.assertIn("Your targets", page.text)
        self.client.post("/logout")
        self._login("anna@rossi.it")
        self.assertIn("Your targets", self.client.get("/").text)

    def test_flash_message_is_translated(self):
        self._login("mario@rossi.it")
        self.client.post("/lang/en", data={"next": "/"})
        page = self.client.get("/?m=Target+aggiunto")
        self.assertIn("Target added", page.text)
        self.assertNotIn("Target aggiunto", page.text)

    def test_target_and_billing_pages_are_english(self):
        target = self.store.create_target(
            self.tid, "client-site.it", "Cliente", "80,443", "")
        self._login("mario@rossi.it")
        self.client.post("/lang/en", data={"next": "/"})
        page = self.client.get(f"/targets/{target}")
        self.assertIn("Scan tools", page.text)
        self.assertIn("Request authorization (nullaosta)", page.text)
        self.assertIn("The current plan does not include schedules", page.text)
        self.assertIn("Danger zone", page.text)
        self.client.post("/logout")
        self._login("anna@rossi.it")
        billing = self.client.get("/billing")
        self.assertIn("Your plan", billing.text)
        self.assertIn("Switch to Base", billing.text)
        self.assertIn("Switch to Pro", billing.text)
        lynis = self.client.get(f"/targets/{target}/lynis")
        self.assertIn("Server audit with Lynis", lynis.text)
        self.assertIn("and upload them below", lynis.text)

    def test_platform_admin_uses_cookie_language(self):
        self._login(ADMIN, "boot-secret")
        self.client.post("/lang/en", data={"next": "/admin"})
        page = self.client.get("/admin")
        self.assertIn('<html lang="en">', page.text)
        self.assertIn("New tenant", page.text)
        self.assertIn("Invite user", page.text)

    def test_unknown_scan_status_is_escaped(self):
        target = self.store.create_target(
            self.tid, "client-site.it", "Cliente", "80,443", "")
        sid = self.store.create_scan(self.tid, target)
        payload = "<img src=x onerror=alert(1)>"
        self.store.x("UPDATE scans SET status=? WHERE id=?", (payload, sid))
        self._login("mario@rossi.it")
        page = self.client.get(f"/targets/{target}")
        self.assertNotIn(payload, page.text)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page.text)


class I18nMailTests(unittest.TestCase):
    def test_schedule_notice_english(self):
        with mock.patch.dict(os.environ, {
                "SMTP_HOST": "smtp.test",
                "SMTP_FROM": "permesso@test"}), \
                mock.patch("smtplib.SMTP") as smtp:
            ok = mailer.send_schedule_notice(
                "ops@example.com", "Rossi Srl", "client-site.it",
                "paused_quota", "http://panel.test/targets/t1", lang="en")
        self.assertTrue(ok)
        msg = smtp.return_value.__enter__.return_value \
            .send_message.call_args[0][0]
        self.assertIn("schedule paused", msg["Subject"])
        body = msg.get_content()
        self.assertIn("Reason: monthly scan quota exhausted", body)
        self.assertIn("http://panel.test/targets/t1", body)

    def test_scan_alert_english(self):
        with mock.patch.dict(os.environ, {
                "SMTP_HOST": "smtp.test",
                "SMTP_FROM": "permesso@test"}), \
                mock.patch("smtplib.SMTP") as smtp:
            ok = mailer.send_alert(
                "ops@example.com", "Rossi Srl", "client-site.it",
                "http://panel.test/scans/s1", 2, 1, lang="en")
        self.assertTrue(ok)
        msg = smtp.return_value.__enter__.return_value \
            .send_message.call_args[0][0]
        self.assertIn("new critical findings", msg["Subject"])
        self.assertIn("The scan of client-site.it", msg.get_content())


if __name__ == "__main__":
    unittest.main()