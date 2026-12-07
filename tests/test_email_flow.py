"""Email consent flow v2 (service side).

- the email is self-sufficient: it carries the TXT record (when the
  target has a DNS challenge) and a one-time approval link
- approval is a click on the consent PAGE (POST), never the email
  link itself: mail security scanners pre-open links, so a GET must
  not grant consent
- no email re-typing: the link proves mailbox control; the stored
  grantor contact is the grantor
- explicit refusal, resend, cancel, and honest status reporting
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from service.app import mailer
from service.app.main import Settings, create_app

GRANTOR = "owner@client-site.it"


def make_client(tmp: str) -> TestClient:
    return TestClient(create_app(Settings(
        base_url="http://test", data_dir=tmp,
        ttl_hours=72, admin_token="test-admin")))


def request_scan_permission(client, target="client-site.it", contact=None):
    resp = client.post("/requests", json={
        "grantee": "Agenzia Demo",
        "purpose": "Scansione di sicurezza autorizzata del sito",
        "subject": {"app": "permesso-scan", "target": target,
                    "scope": "host", "ports": "80,443"},
        "days": 30,
        "grantor_contact": contact,
    })
    assert resp.status_code == 200, resp.text
    return resp.json()


class EmailContentTests(unittest.TestCase):
    def test_email_carries_txt_record_and_link(self):
        sent = []
        with mock.patch.dict("os.environ", {
                "SMTP_HOST": "smtp.test", "SMTP_FROM": "nullaosta@test"}), \
             mock.patch("smtplib.SMTP") as smtp:
            smtp.return_value.__enter__.return_value = mock.Mock()
            ok = mailer.send_link(
                to=GRANTOR, grantee="Agenzia Demo",
                purpose="Scansione di client-site.it",
                url="http://test/consent/tok123",
                expires="2026-12-08T15:00:00+00:00",
                txt_name="_permesso-verify.client-site.it",
                txt_value="txt-value-123")
        self.assertTrue(ok)
        msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        text = msg.get_body(preferencelist=("plain",)).get_content()
        self.assertIn("_permesso-verify.client-site.it", text)
        self.assertIn("txt-value-123", text)
        self.assertIn("http://test/consent/tok123", text)
        html = msg.get_body(preferencelist=("html",)).get_content()
        self.assertIn("http://test/consent/tok123", html)
        self.assertIn("autorizz", html.lower())
        self.assertIn("txt-value-123", html)

    def test_email_without_txt_omits_dns_block(self):
        with mock.patch.dict("os.environ", {"SMTP_HOST": "smtp.test"}), \
             mock.patch("smtplib.SMTP") as smtp:
            smtp.return_value.__enter__.return_value = mock.Mock()
            mailer.send_link(
                to=GRANTOR, grantee="Studio Fotografico",
                purpose="Pubblicazione foto",
                url="http://test/consent/tok123",
                expires="2026-12-08T15:00:00+00:00")
        msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        self.assertNotIn("TXT", msg.get_body(
            preferencelist=("plain",)).get_content())


class EmailConsentFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.client = make_client(self.tmp)

    def _emailed_request(self, target="client-site.it"):
        with mock.patch.object(mailer, "send_link", return_value=True), \
             mock.patch.object(mailer, "smtp_configured", return_value=True):
            return request_scan_permission(
                self.client, target=target, contact=GRANTOR)

    def test_consent_page_has_approve_and_deny_without_email_field(self):
        req = self._emailed_request()
        token = req["consent_url"].split("/")[-1]
        page = self.client.get(req["consent_url"])
        self.assertEqual(page.status_code, 200)
        self.assertIn(f"/consent/{token}/email", page.text)
        self.assertIn(f"/consent/{token}/deny", page.text)
        self.assertIn("Autorizza", page.text)
        self.assertIn("Rifiuta", page.text)
        # the email form must not ask the grantor to retype the address
        email_form = page.text.split(
            f"action='/consent/{token}/email'")[1].split("</form>")[0]
        self.assertNotIn("name='email'", email_form)

    def test_email_approval_needs_no_retyped_email(self):
        req = self._emailed_request()
        token = req["consent_url"].split("/")[-1]
        page = self.client.post(f"/consent/{token}/email")
        self.assertEqual(page.status_code, 200, page.text)
        art = self.client.get(
            f"/requests/{req['request_id']}/artifact",
            params={"key": req["operator_secret"]}).json()
        self.assertEqual(art["authorization"]["evidence"], "email_click")
        self.assertEqual(art["authorization"]["owner"], GRANTOR)

    def test_email_path_still_refused_for_non_emailed_link(self):
        req = request_scan_permission(self.client, contact=GRANTOR)
        token = req["consent_url"].split("/")[-1]
        resp = self.client.post(f"/consent/{token}/email",
                                data={"email": GRANTOR})
        self.assertEqual(resp.status_code, 409)

    def test_deny_flow(self):
        req = self._emailed_request()
        token = req["consent_url"].split("/")[-1]
        page = self.client.post(f"/consent/{token}/deny",
                                data={"reason": "non mi interessa"})
        self.assertEqual(page.status_code, 200)
        self.assertIn("rifiutata", page.text.lower())
        art = self.client.get(f"/requests/{req['request_id']}/artifact",
                              params={"key": req["operator_secret"]})
        self.assertEqual(art.status_code, 409)
        status = self.client.get(
            f"/requests/{req['request_id']}/status",
            params={"key": req["operator_secret"]}).json()
        self.assertEqual(status["status"], "refused")
        self.assertEqual(
            self.client.get(req["consent_url"]).status_code, 410)

    def test_resend_requires_secret_and_sends(self):
        req = self._emailed_request()
        rid = req["request_id"]
        wrong = self.client.post(
            f"/requests/{rid}/resend",
            params={"key": "no", "url": req["consent_url"]})
        self.assertEqual(wrong.status_code, 403)
        with mock.patch.object(mailer, "send_link", return_value=True) as snd, \
             mock.patch.object(mailer, "smtp_configured", return_value=True):
            ok = self.client.post(
                f"/requests/{rid}/resend",
                params={"key": req["operator_secret"],
                        "url": req["consent_url"]})
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(ok.json()["emailed"])
        self.assertTrue(snd.called)

    def test_cancel_kills_the_link(self):
        req = self._emailed_request()
        rid = req["request_id"]
        r = self.client.post(f"/requests/{rid}/cancel",
                             params={"key": req["operator_secret"]})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "cancelled")
        self.assertEqual(
            self.client.get(req["consent_url"]).status_code, 410)
        status = self.client.get(
            f"/requests/{rid}/status",
            params={"key": req["operator_secret"]}).json()
        self.assertEqual(status["status"], "cancelled")

    def test_status_reports_expired(self):
        req = self._emailed_request()
        import sqlite3
        con = sqlite3.connect(str(Path(self.tmp) / "nullaosta.db"))
        con.execute("UPDATE requests SET expires_at='2020-01-01T00:00:00+00:00'")
        con.commit(); con.close()
        status = self.client.get(
            f"/requests/{req['request_id']}/status",
            params={"key": req["operator_secret"]}).json()
        self.assertEqual(status["status"], "expired")
        page = self.client.get(req["consent_url"])
        self.assertEqual(page.status_code, 410)
        self.assertIn("scadut", page.text.lower())

    def test_used_link_page_says_already_used(self):
        req = self._emailed_request()
        token = req["consent_url"].split("/")[-1]
        self.client.post(f"/consent/{token}/email")
        page = self.client.get(req["consent_url"])
        self.assertEqual(page.status_code, 410)
        self.assertIn("già", page.text.lower())


if __name__ == "__main__":
    unittest.main()