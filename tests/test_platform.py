"""Platform integration tests — the full pilot flow, with the real gate.

platform(TestClient) → in-process nullaosta (mocked SMTP/email consent) →
signed artifact → worker runs the REAL `permesso scan` subprocess against
the demo server → report + drift + tenant scoping verified.
"""
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from service.app import dnsquery, mailer as n_mailer
from service.app.main import Settings as NSettings, create_app as n_create_app
from panel.app import security
from panel.app import nullaosta_client
from panel.app.main import Settings, create_app
from panel.app.worker import Worker

ADMIN = "admin@funkysys.org"
GRANTOR = "owner@demo.local"


class PlatformFlowTest(unittest.TestCase):
    """Full flow with a real permesso scan subprocess."""

    def setUp(self):
        import subprocess
        self.tmp = Path(tempfile.mkdtemp())
        # ---- in-process consent authority (email path mocked)
        self.n_client = TestClient(n_create_app(NSettings(
            base_url="http://nullaosta.test", data_dir=str(self.tmp / "n"),
            ttl_hours=72, admin_token="x")))
        # route the platform client into the in-process service
        self._patch = mock.patch.object(
            nullaosta_client, "_http",
            side_effect=self._route_to_nullaosta)
        self._patch.start()
        self.addCleanup(self._patch.stop)
        # the pubkey fetch goes through its own urllib call: patch it too
        self._pub = self.n_client.get("/.well-known/nullaosta.pub").content
        self._patch_pub = mock.patch.object(
            nullaosta_client, "fetch_public_key", return_value=self._pub)
        self._patch_pub.start()
        self.addCleanup(self._patch_pub.stop)
        # ---- the platform
        self.app = create_app(Settings(
            base_url="http://platform.test", data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="x",
            admin_email=ADMIN, admin_password="boot-secret",
        ), run_worker=False)
        self.store = self.app.state.store
        self.worker = self.app.state.worker
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        # ---- demo target server (unique port, wait until it answers)
        import socket, time, urllib.request
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        proc = subprocess.Popen(
            ["python3", "examples/local_target.py", "--port", str(self.port)],
            cwd="/workspace/permesso")
        self.addCleanup(proc.terminate)
        for _ in range(50):
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/", timeout=0.5)
                break
            except OSError:
                time.sleep(0.1)
        else:
            self.fail("demo server did not come up")

    def _route_to_nullaosta(self, method, url, payload=None, timeout=15.0):
        """Translate platform-client calls into TestClient calls."""
        path = url.replace("http://nullaosta.test", "")
        if "?" in path:
            path, _, qs = path.partition("?")
        else:
            qs = ""
        if method == "POST" and path == "/requests":
            r = self.n_client.post(path, json=payload)
        elif method == "GET" and path == "/audit":
            r = self.n_client.get(path, params=(
                {"token": qs.split("token=")[1]} if "token=" in qs else {}))
        elif method == "GET" and path.startswith("/requests/") and "/artifact" in path:
            r = self.n_client.get(path, params={"key": qs.split("key=")[1]}
                                  if "key=" in qs else {})
        else:
            raise nullaosta_client.ConsentError(f"unexpected {method} {path}")
        if r.status_code != 200:
            raise nullaosta_client.ConsentError(
                f"{r.status_code}: {r.text[:200]}")
        return r.status_code, (r.json() if r.content else None)

    # ------------------------------------------------------------------
    def _admin_setup(self):
        """Login as platform admin, create tenant + tenant user."""
        c = self.client
        r = c.post("/login", data={"email": ADMIN, "password": "boot-secret"},
                   follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/admin"
        r = c.post("/admin/tenants", data={"name": "Agenzia Pilota"},
                   follow_redirects=False)
        assert r.status_code == 303
        tid = self.store.tenants()[0]["id"]
        r = c.post("/admin/users", data={"tenant_id": tid, "email": "op@pilot.it",
                                         "role": "admin"}, follow_redirects=False)
        assert r.status_code == 303 and "pw=" in r.headers["location"]
        import urllib.parse
        temp_pw = urllib.parse.parse_qs(
            r.headers["location"].split("?")[1])["pw"][0]
        # verify the temp password actually authenticates
        uid = self.store.user_by_email("op@pilot.it")["id"]
        assert security.verify_password(temp_pw,
                                        self.store.user(uid)["pw_hash"])
        c.post("/logout")
        return temp_pw

    def _login_tenant(self, temp_pw):
        r = self.client.post("/login", data={"email": "op@pilot.it",
                                             "password": temp_pw},
                             follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/"

    def test_full_pilot_flow_with_real_scan(self):
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client

        # add the demo target
        r = c.post("/targets", data={"host": f"127.0.0.1",
                                     "label": "demo debole",
                                     "ports": str(self.port)},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303, r.text)
        tid = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]

        # request consent through nullaosta (email path, mocked delivery)
        with mock.patch.object(n_mailer, "send_link", return_value=True), \
             mock.patch.object(n_mailer, "smtp_configured", return_value=True):
            r = c.post(f"/targets/{tid}/consent/request",
                       data={"grantor_contact": GRANTOR, "days": 30},
                       follow_redirects=False)
        self.assertEqual(r.status_code, 303, r.text)

        # not consented yet → check says so
        r = c.post(f"/targets/{tid}/consent/check", follow_redirects=False)
        self.assertIn("non+ancora+concesso", r.headers["location"])

        # the grantor completes the consent on the nullaosta side
        row = self.store.consent_for_target(self.store.tenants()[0]["id"], tid)
        token = row["consent_url"].rsplit("/", 1)[1]
        with mock.patch.object(n_mailer, "send_link", return_value=True):
            page = self.n_client.post(f"/consent/{token}/email",
                                      data={"email": GRANTOR})
        self.assertEqual(page.status_code, 200, page.text)

        # the platform picks up the signed artifact
        r = c.post(f"/targets/{tid}/consent/check", follow_redirects=False)
        self.assertIn("ricevuta", r.headers["location"])
        consent = self.store.consent_for_target(self.store.tenants()[0]["id"], tid)
        doc = json.loads(consent["artifact"])
        self.assertEqual(doc["authorization"]["issuer"], "nullaosta")
        self.assertEqual(doc["authorization"]["evidence"], "email_click")

        # queue a scan and run the worker tick synchronously
        r = c.post(f"/targets/{tid}/scan", follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        sid = r.headers["location"].rsplit("/", 1)[1]
        self.worker._tick()
        scan = self.store.scan(self.store.tenants()[0]["id"], sid)
        self.assertEqual(scan["status"], "done",
                         f"scan error: {scan['error']}")
        counts = json.loads(scan["counts"])
        self.assertGreater(sum(counts.values()), 0, "demo server should yield findings")
        self.assertIn("DemoNas", scan["report"] or "")
        self.assertEqual(json.loads(scan["scan_json"])["host"], "127.0.0.1")

        # REGRESSION: re-open the target page right after the FIRST scan
        # of a target (drift is None): used to 500 (json.dumps(None) is
        # the truthy string "null", then json.loads -> None -> subscript).
        r = c.get(f"/targets/{tid}")
        self.assertEqual(r.status_code, 200, r.text[:400])
        self.assertIn("completata", r.text)

        # second scan → drift is computed, zero new findings expected
        r = c.post(f"/targets/{tid}/scan", follow_redirects=False)
        sid2 = r.headers["location"].rsplit("/", 1)[1]
        self.worker._tick()
        scan2 = self.store.scan(self.store.tenants()[0]["id"], sid2)
        self.assertEqual(scan2["status"], "done")
        drift = json.loads(scan2["drift"])
        self.assertEqual(drift["added"], 0)
        self.assertEqual(drift["new_critical"], 0)

        # the report is served tenant-scoped
        r = c.get(f"/scans/{sid}/report")
        self.assertEqual(r.status_code, 200)
        self.assertIn("permesso", r.text)

    def test_tenant_scoping_is_enforced(self):
        """Tenant A cannot see tenant B's target or scans."""
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        c.post("/targets", data={"host": "a.example.com"})
        # tenant A's target id
        tid_a = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]
        # create a second tenant + user
        self.store.create_tenant("Altro Tenant")
        t2 = self.store.tenants()[1]
        uid2 = self.store.create_user("b@other.it",
                                      security.hash_password("pw-b-123"),
                                      "admin", t2["id"])
        c.post("/logout")
        c.post("/login", data={"email": "b@other.it", "password": "pw-b-123"})
        # tenant B asks for tenant A's target → 404, not a leak
        r = c.get(f"/targets/{tid_a}")
        self.assertEqual(r.status_code, 404)

    def test_scan_refused_without_authorization(self):
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        c.post("/targets", data={"host": "unauthorized.example.com"})
        tid = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]
        r = c.post(f"/targets/{tid}/scan", follow_redirects=False)
        self.assertIn("autorizzazione", r.headers["location"])
        # nothing was queued
        self.assertIsNone(self.store.next_queued_scan())

    def test_admin_audit_view_shows_both_sources(self):
        temp_pw = self._admin_setup()
        # a tenant flow produces one consent request on the authority side
        self._login_tenant(temp_pw)
        c = self.client
        c.post("/targets", data={"host": "audited.example.com"})
        tid = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]
        c.post(f"/targets/{tid}/consent/request",
               data={"grantor_contact": "", "days": 30})
        # back as platform admin
        c.post("/logout")
        c.post("/login", data={"email": ADMIN, "password": "boot-secret"})
        r = c.get("/admin/audit")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("catena integra", r.text)             # nullaosta chain
        self.assertIn("request_created", r.text)             # its log tail
        self.assertIn("Attività del platform", r.text)       # platform side
        self.assertIn("consenso audited.example.com", r.text)
        self.assertIn("utente", r.text)

    def test_audit_view_forbidden_for_tenant_users(self):
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        r = self.client.get("/admin/audit")
        self.assertEqual(r.status_code, 403)

    def test_writes_persist_to_a_second_connection(self):
        """Regression: x() used to never commit — writes were invisible to
        any connection other than the store's own (live-HTTP 500s, data
        vanishing after restarts). A fresh connection must see them."""
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        c.post("/targets", data={"host": "persist.example.com"})
        import sqlite3 as sq
        con = sq.connect(str(Path(self.tmp) / "p" / "platform.db"))
        try:
            rows = con.execute(
                "SELECT host FROM targets WHERE host='persist.example.com'"
            ).fetchall()
        finally:
            con.close()
        self.assertEqual(len(rows), 1,
                         "the write must be COMMITTED, not just visible "
                         "to the store's own connection")

    def test_invalid_ports_rejected_by_form_validation(self):
        """Regression: '80.443' (dot instead of comma) used to be stored
        as-is and crash every scan with int('80.443') at permesso exit 2."""
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        r = c.post("/targets", data={"host": "dotports.example.com",
                                      "ports": "80.443"},
                    follow_redirects=False)
        self.assertIn("Porte+non+valide", r.headers["location"])
        # nothing was stored
        rows = [t for t in self.store.targets(
            self.store.tenants()[0]["id"]) if t["host"] == "dotports.example.com"]
        self.assertEqual(rows, [])
        # valid forms normalize correctly
        c.post("/targets", data={"host": "okports.example.com",
                                 "ports": "443"})
        c.post("/targets", data={"host": "spaceports.example.com",
                                 "ports": "80, 443"})
        tid = self.store.tenants()[0]["id"]
        got = {t["host"]: t["ports"] for t in self.store.targets(tid)}
        self.assertEqual(got.get("okports.example.com"), "443")
        self.assertEqual(got.get("spaceports.example.com"), "80,443")

    def test_login_throttle_and_bad_credentials(self):
        c = self.client
        for _ in range(5):
            c.post("/login", data={"email": "x@x.it", "password": "nope"},
                   follow_redirects=False)
        r = c.post("/login", data={"email": ADMIN, "password": "boot-secret"},
                   follow_redirects=False)
        self.assertIn("Troppi+tentativi", r.headers["location"])


if __name__ == "__main__":
    unittest.main()
