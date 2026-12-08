"""Public marketing site: home, legal pages, cookie notice, SEO."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from panel.app import security
from panel.app.main import Settings, create_app

PW = "pw-segreta-1"


class PublicHomeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
        ), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Rossi Srl")
        self.store.create_user("mario@rossi.it",
                               security.hash_password(PW), "admin", self.tid)

    def test_login_shows_registration_contact(self):
        r = self.client.get("/login")
        self.assertIn("Per registrarti", r.text)
        self.assertIn('href="mailto:support@funkysys.org"', r.text)
        self.client.post("/lang/en", data={"next": "/login"})
        r = self.client.get("/login")
        self.assertIn("To sign up", r.text)
        self.assertIn('href="mailto:support@funkysys.org"', r.text)

    def test_topbar_is_sticky(self):
        base = (Path(__file__).resolve().parents[1] / "panel" / "app"
                / "templates" / "base.html").read_text()
        self.assertIn(".topbar{position:sticky;top:0", base)
        self.assertIn('<div class="topbar">', base)

    def test_hero_background_rule_beats_card_background(self):
        css = (Path(__file__).resolve().parents[1] / "panel" / "app"
               / "templates" / "site_home.html").read_text()
        self.assertIn("section.card.hero{", css)

    def test_anonymous_home_is_public_and_italian(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Scansione di sicurezza autorizzata", r.text)
        self.assertIn("Come funziona", r.text)
        self.assertIn("€6/mese", r.text)
        self.assertIn('href="/faq"', r.text)
        self.assertIn('href="/login"', r.text)
        self.assertNotIn("I tuoi target", r.text)

    def test_anonymous_home_is_english_after_switch(self):
        self.client.post("/lang/en", data={"next": "/"})
        r = self.client.get("/")
        self.assertIn('<html lang="en">', r.text)
        self.assertIn("Authorized security scanning", r.text)
        self.assertIn("How it works", r.text)
        self.assertIn("€6/month", r.text)

    def test_authenticated_home_remains_the_dashboard(self):
        self.client.post("/login", data={
            "email": "mario@rossi.it", "password": PW})
        r = self.client.get("/")
        self.assertIn("I tuoi target", r.text)
        self.assertNotIn("Scansione di sicurezza autorizzata", r.text)

    # -- FAQ / legal -------------------------------------------------
    def test_faq_is_bilingual(self):
        r = self.client.get("/faq")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Domande frequenti", r.text)
        self.assertIn("Posso scansionare un sito senza autorizzazione?", r.text)
        self.client.post("/lang/en", data={"next": "/faq"})
        r = self.client.get("/faq")
        self.assertIn("Frequently asked questions", r.text)
        self.assertIn("Can I scan a site without authorization?", r.text)

    def test_legal_pages_exist_with_placeholders(self):
        for path, title in (
            ("/privacy", "Privacy"),
            ("/cookies", "Cookie policy"),
            ("/terms", "Termini di servizio"),
            ("/dpa", "Data Processing Agreement"),
        ):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertIn(title, r.text)
            self.assertIn("[ragione sociale]", r.text)
            self.assertIn("2026-12-08", r.text)

    def test_legal_pages_are_english_after_switch(self):
        self.client.post("/lang/en", data={"next": "/privacy"})
        r = self.client.get("/privacy")
        self.assertIn("Data controller", r.text)
        self.assertIn("Data subject rights", r.text)
        r = self.client.get("/terms")
        self.assertIn("Terms of service", r.text)

    def test_legal_settings_are_rendered(self):
        app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "legal"),
            nullaosta_url="http://nullaosta.test",
            legal_entity="ACME Srl",
            legal_email="privacy@acme.test",
        ), run_worker=False)
        self.addCleanup(app.state.store.close)
        client = TestClient(app)
        r = client.get("/privacy")
        self.assertIn("ACME Srl", r.text)
        self.assertIn("privacy@acme.test", r.text)

    def test_legal_settings_come_from_environment(self):
        with mock.patch.dict(os.environ, {
                "LEGAL_ENTITY": "Env Srl",
                "LEGAL_ADDRESS": "Via Roma 1",
                "LEGAL_EMAIL": "privacy@env.test",
                "LEGAL_VAT": "IT123",
                "LEGAL_JURISDICTION": "Foro di Milano",
                "LEGAL_UPDATED": "2027-01-01"}):
            settings = Settings.from_env()
        self.assertEqual(settings.legal_entity, "Env Srl")
        self.assertEqual(settings.legal_address, "Via Roma 1")
        self.assertEqual(settings.legal_email, "privacy@env.test")
        self.assertEqual(settings.legal_vat, "IT123")
        self.assertEqual(settings.legal_jurisdiction, "Foro di Milano")
        self.assertEqual(settings.legal_updated, "2027-01-01")

    # -- cookie notice / SEO / 404 -----------------------------------
    def test_cookie_notice_is_dismissed_with_a_technical_cookie(self):
        r = self.client.get("/")
        self.assertIn("Usiamo solo cookie tecnici", r.text)
        r = self.client.post("/cookie-notice", data={"next": "/"},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn("pp_cookie_notice=1", r.headers["set-cookie"])
        self.assertNotIn("Usiamo solo cookie tecnici",
                         self.client.get("/").text)

    def test_sitemap_and_robots_are_public(self):
        r = self.client.get("/sitemap.xml")
        self.assertEqual(r.status_code, 200)
        self.assertIn("<urlset", r.text)
        self.assertIn("/faq", r.text)
        self.assertIn("/privacy", r.text)
        r = self.client.get("/robots.txt")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Sitemap:", r.text)

    def test_unknown_page_uses_the_localized_404(self):
        r = self.client.get("/non-esiste")
        self.assertEqual(r.status_code, 404)
        self.assertIn("Pagina non trovata", r.text)
        self.client.post("/lang/en", data={"next": "/non-esiste"})
        r = self.client.get("/non-esiste")
        self.assertIn("Page not found", r.text)


if __name__ == "__main__":
    unittest.main()