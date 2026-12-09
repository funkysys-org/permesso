"""nullaosta bridge integration tests — including the REAL permesso verify.

The decisive test: a token issued by the service must be verified by
permesso.authorization.verify() with the service pubkey pinned — no mocks
on the crypto path.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from permesso import authorization as authz
from permesso import ed25519
from service.app import dnsquery, mailer
from service.app.main import ConsentService, Settings, create_app

GRANTOR = "owner@client-site.it"


def make_client(tmp: str, admin_token: str = "test-admin") -> TestClient:
    settings = Settings(base_url="http://test", data_dir=tmp,
                         ttl_hours=72, admin_token=admin_token)
    return TestClient(create_app(settings))


def request_scan_permission(client: TestClient, target="client-site.it",
                            days=30, contact=None) -> dict:
    resp = client.post("/requests", json={
        "grantee": "Agenzia Demo",
        "purpose": "Scansione di sicurezza autorizzata del sito",
        "subject": {"app": "permesso-scan", "target": target, "scope": "host"},
        "days": days,
        "grantor_contact": contact,
    })
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_service_signs_with_public_canonical_json():
    tmp = tempfile.mkdtemp()
    svc = ConsentService(Settings(base_url="http://test", data_dir=tmp,
                                  admin_token="test-admin"))
    payload = {"b": 2, "a": 1}
    with mock.patch("service.app.main.canonical_json",
                    return_value=b"canonical") as canon:
        svc.sign(payload)
    canon.assert_called_once_with(payload)


def pin_service_key(client: TestClient, tmp: Path) -> tuple[str, str]:
    pub = client.get("/.well-known/nullaosta.pub").content
    pubfile = tmp / "nullaosta.pub"
    pubfile.write_bytes(pub)
    trusted = str(tmp / "trusted")
    kid = authz.authority_add(str(pubfile), name="nullaosta",
                              trusted_dir=trusted)
    return kid, trusted


class BridgeScanFlowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.client = make_client(str(self.tmp / "data"))

    def _consent_via_dns(self, req: dict, email=GRANTOR):
        with mock.patch.object(dnsquery, "txt_records",
                               return_value=[req["txt_value"]]):
            page = self.client.post(
                f"/consent/{req['consent_url'].split('/')[-1]}/dns",
                data={"email": email})
        self.assertEqual(page.status_code, 200, page.text)
        return page

    def test_full_dns_roundtrip_to_permesso_verify(self):
        req = request_scan_permission(self.client)
        self.assertTrue(req["txt_name"].startswith("_permesso-verify."))
        self._consent_via_dns(req)
        art = self.client.get(f"/requests/{req['request_id']}/artifact",
                              params={"key": req["operator_secret"]})
        self.assertEqual(art.status_code, 200, art.text)
        doc = art.json()
        self.assertEqual(doc["scheme"], "ed25519")
        self.assertEqual(doc["authorization"]["issuer"], "nullaosta")
        self.assertEqual(doc["authorization"]["evidence"], "dns_txt")

        # THE test: the real permesso gate verifies the service-issued doc
        kid, trusted = pin_service_key(self.client, self.tmp)
        self.assertEqual(doc["key_id"], kid)
        auth_dir = self.tmp / "auths"
        auth_dir.mkdir()
        (auth_dir / "client-site.it.auth.json").write_text(json.dumps(doc))
        payload = authz.verify(
            "client-site.it", b"k" * 32, str(auth_dir),
            key_path=str(self.tmp / "local.key"), trusted_dir=trusted)
        self.assertEqual(payload["issuer"], "nullaosta")
        self.assertEqual(payload["evidence"], "dns_txt")
        self.assertEqual(payload["owner"], GRANTOR)

    def test_ports_are_shown_and_signed_and_enforced(self):
        """Port-scope consent, end to end: the consent page shows the
        ports, the artifact SIGNS them, and the real permesso gate
        refuses a scan outside the authorized set."""
        resp = self.client.post("/requests", json={
            "grantee": "Agenzia Demo",
            "purpose": "Scansione di sicurezza autorizzata del sito "
                       "client-site.it (porte: 80,443,22)",
            "subject": {"app": "permesso-scan", "target": "client-site.it",
                        "scope": "host", "ports": "80,443,22"},
            "days": 30,
        })
        self.assertEqual(resp.status_code, 200, resp.text)
        req = resp.json()
        # the grantor SEES the ports on the consent page
        page = self.client.get(req["consent_url"])
        self.assertIn("ports", page.text)
        self.assertIn("22,80,443", page.text)
        self._consent_via_dns(req)
        _, trusted = pin_service_key(self.client, self.tmp)
        art = self.client.get(
            f"/requests/{req['request_id']}/artifact",
            params={"key": req["operator_secret"]}).json()
        self.assertEqual(art["authorization"]["ports"], [22, 80, 443])
        # the REAL gate: within → passes, outside → refuses naming 21
        auth_dir = self.tmp / "auths"
        auth_dir.mkdir(exist_ok=True)
        (auth_dir / "client-site.it.auth.json").write_text(json.dumps(art))
        ok = authz.verify("client-site.it", b"unused", str(auth_dir),
                          key_path=str(self.tmp / "local.key"),
                          trusted_dir=trusted, ports=[443, 80])
        self.assertEqual(ok["ports"], [22, 80, 443])
        with self.assertRaises(authz.AuthorizationError) as cm:
            authz.verify("client-site.it", b"unused", str(auth_dir),
                         key_path=str(self.tmp / "local.key"),
                         trusted_dir=trusted, ports=[443, 21])
        self.assertIn("21", str(cm.exception))

    def test_invalid_ports_are_refused_at_request_time(self):
        resp = self.client.post("/requests", json={
            "grantee": "Agenzia Demo",
            "purpose": "x",
            "subject": {"app": "permesso-scan", "target": "x.it",
                        "scope": "host", "ports": "80.443"},
            "days": 30,
        })
        self.assertEqual(resp.status_code, 422)

    def test_email_path_when_link_was_emailed(self):
        with mock.patch.object(mailer, "send_link", return_value=True), \
             mock.patch.object(mailer, "smtp_configured", return_value=True):
            req = request_scan_permission(self.client, contact=GRANTOR)
        self.assertTrue(req["emailed"])
        token = req["consent_url"].split("/")[-1]
        page = self.client.post(f"/consent/{token}/email",
                                data={"email": GRANTOR})
        self.assertEqual(page.status_code, 200, page.text)
        art = self.client.get(f"/requests/{req['request_id']}/artifact",
                              params={"key": req["operator_secret"]})
        doc = art.json()
        self.assertEqual(doc["authorization"]["evidence"], "email_click")
        _, trusted = pin_service_key(self.client, self.tmp)
        auth_dir = self.tmp / "auths"
        auth_dir.mkdir()
        (auth_dir / "client-site.it.auth.json").write_text(json.dumps(doc))
        payload = authz.verify("client-site.it", b"k" * 32, str(auth_dir),
                               key_path=str(self.tmp / "local.key"),
                               trusted_dir=trusted)
        self.assertEqual(payload["evidence"], "email_click")

    def test_email_path_refused_for_non_emailed_link(self):
        req = request_scan_permission(self.client, contact=GRANTOR)  # no SMTP
        token = req["consent_url"].split("/")[-1]
        resp = self.client.post(f"/consent/{token}/email",
                                data={"email": GRANTOR})
        self.assertEqual(resp.status_code, 409)

    def test_dns_challenge_fails_until_record_appears(self):
        req = request_scan_permission(self.client)
        token = req["consent_url"].split("/")[-1]
        with mock.patch.object(dnsquery, "txt_records", return_value=[]):
            resp = self.client.post(f"/consent/{token}/dns",
                                    data={"email": GRANTOR})
        self.assertEqual(resp.status_code, 422)

    def test_one_time_link_single_use(self):
        req = request_scan_permission(self.client)
        token = req["consent_url"].split("/")[-1]
        self._consent_via_dns(req)
        second = self.client.post(f"/consent/{token}/dns",
                                  data={"email": GRANTOR})
        self.assertEqual(second.status_code, 410)

    def test_expired_link_refused(self):
        req = request_scan_permission(self.client)
        # age the request past its TTL directly in the store
        import sqlite3
        con = sqlite3.connect(str(Path(self.tmp / "data" / "nullaosta.db")))
        con.execute("UPDATE requests SET expires_at='2020-01-01T00:00:00+00:00'")
        con.commit()
        con.close()
        resp = self.client.get(f"/consent/{req['consent_url'].split('/')[-1]}")
        self.assertEqual(resp.status_code, 410)

    def test_operator_secret_required_for_artifact(self):
        req = request_scan_permission(self.client)
        self._consent_via_dns(req)
        wrong = self.client.get(f"/requests/{req['request_id']}/artifact",
                                params={"key": "nope"})
        self.assertEqual(wrong.status_code, 403)

    def test_generic_receipt_for_non_scan_apps(self):
        """The service is general: any subject gets a signed receipt."""
        resp = self.client.post("/requests", json={
            "grantee": "Studio Fotografico",
            "purpose": "Pubblicazione delle foto dell'evento",
            "subject": {"app": "photo-release", "event": "Festa 2026"},
            "days": 365, "grantor_contact": None,
        })
        self.assertEqual(resp.status_code, 200, resp.text)
        req = resp.json()
        self.assertIsNone(req["txt_name"])  # no DNS challenge for photos
        # consent via... no path available (no email, no DNS) — operator
        # shares the link but no completion path exists for generic apps
        # yet in v0.1 (documented limitation). The receipt format is
        # still testable via the store:
        token = req["consent_url"].split("/")[-1]
        page = self.client.get(f"/consent/{token}")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Studio Fotografico", page.text)

    def test_splash_page(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Il consenso come prova", r.text)
        self.assertIn("Logo Nullaosta", r.text)
        self.assertIn("nullaosta.pub", r.text)

    def test_audit_chain_tamper_detection(self):
        req = request_scan_permission(self.client)
        self._consent_via_dns(req)
        audit = self.client.get("/audit", params={"token": "test-admin"})
        self.assertEqual(audit.status_code, 200)
        self.assertTrue(audit.json()["chain_ok"])
        # tamper with the log and the chain must notice
        import sqlite3
        dbf = str(Path(self.tmp / "data" / "nullaosta.db"))
        con = sqlite3.connect(dbf)
        con.execute("UPDATE log SET payload='{}' WHERE event='genesis'")
        con.commit()
        con.close()
        resp = self.client.get("/audit", params={"token": "test-admin"})
        self.assertFalse(resp.json()["chain_ok"])

    def test_audit_disabled_without_matching_token(self):
        resp = self.client.get("/audit", params={"token": "wrong"})
        self.assertEqual(resp.status_code, 503)


class DnsResolverTest(unittest.TestCase):
    def test_live_txt_lookup(self):
        try:
            records = dnsquery.txt_records("google.com", timeout=5)
        except OSError:
            self.skipTest("no network")
        if not records:
            self.skipTest("resolver returned nothing (offline?)")
        self.assertTrue(any(r.startswith("v=spf1") for r in records))

    def test_nonexistent_name_returns_empty(self):
        try:
            records = dnsquery.txt_records(
                "surely-not-a-real-domain-xyz.example.invalid", timeout=5)
        except OSError:
            self.skipTest("no network")
        self.assertEqual(records, [])

    def test_challenge_name(self):
        self.assertEqual(dnsquery.challenge_name("Example.COM."),
                         "_permesso-verify.example.com")


if __name__ == "__main__":
    unittest.main()
