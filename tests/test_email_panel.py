"""Panel side of the email consent flow v2.

- the request flash tells the truth about email delivery
- the panel mirrors the authority's status (refused/expired/
  cancelled) instead of staying "pending" forever
- resend and cancel routes
- the pending target page shows delivery state and refreshes itself
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from panel.app import security
from panel.app.main import Settings, create_app

PW = "pw-segreta-1"


class EmailPanelTests(unittest.TestCase):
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
        self.target = self.store.create_target(
            self.tid, "client-site.it", "", "80,443")
        self._login()

    def _login(self):
        self.client.post("/login",
                         data={"email": "mario@rossi.it", "password": PW},
                         follow_redirects=True)

    def _request_payload(self, emailed=True):
        return {
            "request_id": "req1",
            "consent_url": "http://nullaosta.test/consent/tok",
            "operator_secret": "sec",
            "txt_name": "_permesso-verify.client-site.it",
            "txt_value": "txt-value",
            "emailed": emailed,
        }

    def _make_consent(self, emailed=False):
        return self.store.create_consent(
            self.tid, self.target, "req1",
            "http://nullaosta.test/consent/tok", "sec",
            "_permesso-verify.client-site.it", "txt-value",
            emailed=emailed)

    def _request_consent(self, emailed=True):
        with mock.patch("panel.app.main.nullaosta_client.fetch_public_key",
                        return_value=b"k"), \
             mock.patch("panel.app.main.nullaosta_client.create_request",
                        return_value=self._request_payload(emailed)):
            return self.client.post(
                f"/targets/{self.target}/consent/request",
                data={"grantor_contact": "owner@client-site.it",
                      "days": 30},
                follow_redirects=False)

    # -- request: honest email outcome ---------------------------------
    def test_request_reports_email_sent(self):
        r = self._request_consent(emailed=True)
        self.assertEqual(r.status_code, 303)
        self.assertIn("Email+inviata", r.headers["location"])
        consent = self.store.consent_for_target(self.tid, self.target)
        self.assertEqual(consent["emailed"], 1)

    def test_request_reports_email_not_sent(self):
        r = self._request_consent(emailed=False)
        self.assertIn("non+inviata", r.headers["location"])
        consent = self.store.consent_for_target(self.tid, self.target)
        self.assertEqual(consent["emailed"], 0)

    # -- status mirroring ----------------------------------------------
    def test_check_marks_refused(self):
        cid = self._make_consent()
        with mock.patch("panel.app.main.nullaosta_client.fetch_status",
                        return_value={"status": "refused",
                                      "artifact": None}):
            r = self.client.post(
                f"/targets/{self.target}/consent/check",
                follow_redirects=False)
        self.assertIn("rifiutat", r.headers["location"])
        consent = self.store.consent_for_target(self.tid, self.target)
        self.assertEqual(consent["status"], "failed")
        self.assertIn("rifiutata", consent["note"])

    def test_check_marks_expired(self):
        self._make_consent()
        with mock.patch("panel.app.main.nullaosta_client.fetch_status",
                        return_value={"status": "expired",
                                      "artifact": None}):
            r = self.client.post(
                f"/targets/{self.target}/consent/check",
                follow_redirects=False)
        self.assertIn("scadut", r.headers["location"])
        self.assertEqual(
            self.store.consent_for_target(self.tid, self.target)["status"],
            "failed")

    def test_check_marks_authorized_with_artifact(self):
        self._make_consent()
        artifact = {"scheme": "ed25519", "authorization": {"target": "x"}}
        with mock.patch("panel.app.main.nullaosta_client.fetch_status",
                        return_value={"status": "consented",
                                      "artifact": artifact}):
            self.client.post(f"/targets/{self.target}/consent/check",
                             follow_redirects=False)
        consent = self.store.consent_for_target(self.tid, self.target)
        self.assertEqual(consent["status"], "authorized")
        self.assertIn("ed25519", consent["artifact"])

    # -- resend / cancel ------------------------------------------------
    def test_resend_marks_emailed(self):
        self._make_consent(emailed=False)
        with mock.patch("panel.app.main.nullaosta_client.resend_request",
                        return_value={"emailed": True}):
            r = self.client.post(
                f"/targets/{self.target}/consent/resend",
                follow_redirects=False)
        self.assertIn("reinviata", r.headers["location"])
        self.assertEqual(
            self.store.consent_for_target(self.tid, self.target)["emailed"],
            1)

    def test_cancel_marks_failed(self):
        self._make_consent()
        with mock.patch("panel.app.main.nullaosta_client.cancel_request",
                        return_value={"status": "cancelled"}):
            r = self.client.post(
                f"/targets/{self.target}/consent/cancel",
                follow_redirects=False)
        self.assertIn("annullat", r.headers["location"])
        consent = self.store.consent_for_target(self.tid, self.target)
        self.assertEqual(consent["status"], "failed")
        self.assertIn("annullata", consent["note"])

    # -- target page ----------------------------------------------------
    def test_pending_page_shows_delivery_and_refresh(self):
        self._make_consent(emailed=True)
        with mock.patch("panel.app.main.nullaosta_client.fetch_status",
                        return_value={"status": "emailed",
                                      "artifact": None}):
            page = self.client.get(f"/targets/{self.target}")
        self.assertIn("Email inviata", page.text)
        self.assertIn('http-equiv="refresh"', page.text)
        self.assertIn("consent/resend", page.text)
        self.assertIn("consent/cancel", page.text)

    def test_failed_page_shows_note_and_request_form(self):
        cid = self._make_consent()
        self.store.mark_consent_failed(self.tid, cid, "rifiutata dal proprietario")
        page = self.client.get(f"/targets/{self.target}")
        self.assertIn("rifiutata dal proprietario", page.text)
        self.assertIn("Richiedi l'autorizzazione", page.text)


if __name__ == "__main__":
    unittest.main()