"""Platform integration tests — the full pilot flow, with the real gate.

platform(TestClient) → in-process nullaosta (mocked SMTP/email consent) →
signed artifact → worker runs the REAL `permesso scan` subprocess against
the demo server → report + drift + tenant scoping verified.
"""
import json
import sys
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
            [sys.executable, str(Path(__file__).resolve().parents[1]
                                 / "examples" / "local_target.py"),
             "--port", str(self.port)],
            cwd=str(Path(__file__).resolve().parents[1]))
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
        r = c.post("/admin/tenants", data={"name": "Agenzia Pilota",
                                          "plan": "pilot"},
                   follow_redirects=False)
        assert r.status_code == 303
        tid = self.store.tenants()[0]["id"]
        r = c.post("/admin/users", data={"tenant_id": tid, "email": "op@pilot.it",
                                         "role": "admin"}, follow_redirects=False)
        assert r.status_code == 303
        assert "pw=" not in r.headers["location"]
        import re
        m = re.search(r"pp_tmpw=([^;]+)", r.headers["set-cookie"])
        assert m
        tmp_code = m.group(1)
        c.cookies.clear()
        # verify the one-time code actually authenticates
        uid = self.store.user_by_email("op@pilot.it")["id"]
        assert security.verify_password(
            tmp_code, self.store.user(uid)["pw_hash"])
        c.post("/logout")
        return tmp_code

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
                                     "ports": str(self.port),
                                     "adapters": ["passive", "wordpress",
                                                  "testssl"]},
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
        # port-scope consent: the grantor authorized the target's ports,
        # and the artifact SIGNS them (the gate refuses anything else)
        self.assertEqual(doc["authorization"]["ports"], [self.port])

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
        c.post("/targets", data={"host": "a.example.com",
                                "adapters": ["passive"]})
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
        c.post("/targets", data={"host": "unauthorized.example.com",
                                "adapters": ["passive"]})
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
        c.post("/targets", data={"host": "audited.example.com",
                                "adapters": ["passive"]})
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
        c.post("/targets", data={"host": "persist.example.com",
                                "adapters": ["passive"]})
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
                                 "ports": "443",
                                 "adapters": ["passive"]})
        c.post("/targets", data={"host": "spaceports.example.com",
                                 "ports": "80, 443",
                                 "adapters": ["passive"]})
        tid = self.store.tenants()[0]["id"]
        got = {t["host"]: t["ports"] for t in self.store.targets(tid)}
        self.assertEqual(got.get("okports.example.com"), "443")
        self.assertEqual(got.get("spaceports.example.com"), "80,443")

    def test_target_adapters_ui_flow(self):
        """Per-target tool selection: checkboxes at creation, editable
        from the target page, allowlist-validated, at least one."""
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        # create with a subset
        r = c.post("/targets", data={"host": "tools.example.com",
                                     "adapters": ["passive", "wordpress"]},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303, r.text)
        tid = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]
        self.assertEqual(self.store.targets(self.store.tenants()[0]["id"])[0]
                         ["adapters"], "passive,wordpress")
        # the target page marks exactly those two checked
        html = c.get(f"/targets/{tid}").text
        self.assertIn('value="passive"\n             checked', html)
        self.assertIn('value="testssl"', html)
        self.assertNotIn('value="testssl"\n             checked', html)
        # unknown names are filtered out, order follows the allowlist
        r = c.post(f"/targets/{tid}/adapters",
                   data={"adapters": ["testssl", "gobuster"]},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.store.targets(self.store.tenants()[0]["id"])[0]
                         ["adapters"], "testssl")
        # empty selection is refused, value unchanged
        r = c.post(f"/targets/{tid}/adapters", data={},
                   follow_redirects=False)
        self.assertIn("almeno+uno+strumento", r.headers["location"])
        self.assertEqual(self.store.targets(self.store.tenants()[0]["id"])[0]
                         ["adapters"], "testssl")
        # a target created WITHOUT adapters (API clients) falls back to
        # the panel default at scan time, not at creation
        self.store.create_target(self.store.tenants()[0]["id"],
                                 "nodefault.example.com", "", "80,443")
        row = [t for t in self.store.targets(self.store.tenants()[0]["id"])
               if t["host"] == "nodefault.example.com"][0]
        self.assertIsNone(row["adapters"])

    def test_worker_uses_target_adapters(self):
        """The scan subprocess receives the target's adapter selection;
        NULL falls back to the panel default (SCAN_ADAPTERS). Also: the
        nuclei template DB is symlinked into the throwaway HOME, and the
        workdir (signed artifact + pinned key) is removed afterwards."""
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        c.post("/targets", data={"host": "adapt.example.com",
                                 "adapters": ["passive"]})
        tid = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]
        cid = self.store.create_consent(self.store.tenants()[0]["id"], tid,
                                        "req-1", "http://c", "sec", None,
                                        None)
        self.store.mark_consent_authorized(
            self.store.tenants()[0]["id"], cid,
            json.dumps({"authorization": {"target": "adapt.example.com"}}))
        captured = {}
        tpl_root = Path(self.tmp) / "nuclei-templates"
        tpl_root.mkdir()
        (tpl_root / "http").mkdir()

        import subprocess as sp

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["cwd"] = kwargs["cwd"]
            home_symlink = (Path(kwargs["cwd"]) / "home" / "nuclei-templates")
            captured["tpl_symlink"] = (
                home_symlink.is_symlink()
                and str(home_symlink.resolve()).startswith(str(tpl_root)))
            Path(kwargs["cwd"], "scan.json").write_text(
                json.dumps({"counts": {"INFO": 1}, "findings": []}))
            Path(kwargs["cwd"], "report.html").write_text("<html>r</html>")
            return sp.CompletedProcess(cmd, 0)

        sid = None
        with mock.patch("panel.app.worker.subprocess.run",
                        side_effect=fake_run), \
             mock.patch.dict("os.environ",
                             {"NUCLEI_TEMPLATES_DIR": str(tpl_root)}):
            sid = self.store.create_scan(self.store.tenants()[0]["id"],
                                         tid)
            self.worker._tick()
        scan = self.store.scans_of_target(self.store.tenants()[0]["id"],
                                          tid)[0]
        self.assertEqual(scan["status"], "done", scan["error"])
        # hermetic CLI: the worker must run the scanner with the SAME
        # interpreter/package the panel imported, never an ambient
        # `permesso` from PATH (a stale system CLI verifies artifacts
        # with old logic → spurious "Authorization signature mismatch")
        self.assertEqual(captured["cmd"][:3],
                         [sys.executable, "-m", "permesso.cli"])
        self.assertIn("--adapters", captured["cmd"])
        self.assertEqual(
            captured["cmd"][captured["cmd"].index("--adapters") + 1],
            "passive")
        # nuclei template DB symlinked into the throwaway HOME
        self.assertTrue(captured["tpl_symlink"])
        # and the throwaway workdir no longer lingers on disk
        self.assertFalse(any(
            p.name.startswith(f"scan-{sid}-")
            for p in Path(tempfile.gettempdir()).iterdir()))

    def test_legacy_db_gets_adapters_column(self):
        """Migration: a live database created before adapter selection
        gains the adapters column on open, data intact."""
        import sqlite3 as sq
        from panel.app.store import Store
        legacy = Path(self.tmp) / "legacy.db"
        con = sq.connect(legacy)
        con.execute("CREATE TABLE targets (id TEXT PRIMARY KEY, tenant_id"
                    " TEXT NOT NULL, host TEXT NOT NULL, label TEXT NOT NULL"
                    " DEFAULT '', ports TEXT NOT NULL DEFAULT '80,443',"
                    " created_at TEXT NOT NULL, UNIQUE (tenant_id, host))")
        con.execute("INSERT INTO targets VALUES ('t1','tn1','old.example.com'"
                    ",'l','80,443','2026-01-01')")
        con.commit()
        con.close()
        s = Store(str(legacy))
        try:
            row = s.target("tn1", "t1")
            self.assertEqual(row["host"], "old.example.com")
            self.assertIsNone(row["adapters"])
            s.set_target_adapters("tn1", "t1", "passive,testssl")
            self.assertEqual(s.target("tn1", "t1")["adapters"],
                             "passive,testssl")
        finally:
            s.close()

    def test_plan_gates_tools_fail_closed(self):
        """The tenant's plan decides which tools exist for it; an unknown
        plan degrades to passive-only (fail-closed, never fail-open)."""
        from panel.app import plans
        # unknown plan → minimal set, both in the registry helper…
        self.assertEqual(plans.allowed_for("mystery"), ("passive",))
        self.assertEqual(plans.allowed_for(None), ("passive",))
        self.assertEqual(plans.allowed_for("pilot"), plans.ALL_ADAPTERS)
        # …and in the live app: tenant downgraded to an unknown plan
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        tid0 = self.store.tenants()[0]["id"]
        self.store.set_tenant_plan(tid0, "mystery")
        # the create form only offers the plan's tools
        html = c.get("/").text
        self.assertNotIn('value="wordpress"', html)
        self.assertNotIn('value="testssl"', html)
        self.assertIn('value="passive"', html)
        # validation enforces the plan, not just the UI — out-of-plan
        # tools are REJECTED with their names, never silently filtered
        r = c.post("/targets", data={"host": "plan.example.com",
                                     "adapters": ["wordpress", "passive"]},
                   follow_redirects=False)
        self.assertIn("non+inclusi+nel+tuo+piano", r.headers["location"])
        self.assertIn("wordpress", r.headers["location"])
        # nothing stored
        self.assertEqual(
            [t for t in self.store.targets(tid0)
             if t["host"] == "plan.example.com"], [])
        # restoring the pilot plan makes the same request valid
        self.store.set_tenant_plan(tid0, "pilot")
        r = c.post("/targets", data={"host": "plan.example.com",
                                     "adapters": ["wordpress", "passive"]},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(
            [t for t in self.store.targets(tid0)
             if t["host"] == "plan.example.com"][0]["adapters"],
            "passive,wordpress")
        # a plan DOWNGRADE after creation: the target page shows only
        # what the new plan still allows (the worker clamps at scan time)
        self.store.set_tenant_plan(tid0, "mystery")
        html = c.get("/targets/%s" % [
            t["id"] for t in self.store.targets(tid0)
            if t["host"] == "plan.example.com"][0]).text
        self.assertNotIn('value="wordpress"\n             checked', html)

    def test_worker_clamps_to_plan(self):
        """At scan time the plan has the last word: a stored selection
        containing tools the plan no longer includes is clamped."""
        from panel.app import plans
        self.assertEqual(plans.clamp("passive,wordpress,testssl", "mystery"),
                         "passive")
        self.assertEqual(plans.clamp("passive,wordpress,testssl", "pilot"),
                         "passive,wordpress,testssl")
        self.assertEqual(plans.clamp("nonsense", "pilot"),
                         ",".join(plans.ALL_ADAPTERS))

    def test_admin_can_change_tenant_plan(self):
        temp_pw = self._admin_setup()
        c = self.client
        # _admin_setup logs out at the end: log back in as platform admin
        r = c.post("/login", data={"email": ADMIN, "password": "boot-secret"},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        tid = self.store.tenants()[0]["id"]
        self.store.set_tenant_plan(tid, "free")
        self.assertEqual(self.store.tenant(tid)["plan"], "free")
        r = c.post(f"/admin/tenants/{tid}/plan", data={"plan": "pilot"},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        # unknown plan refused, value unchanged
        r = c.post(f"/admin/tenants/{tid}/plan", data={"plan": "nope"},
                   follow_redirects=False)
        self.assertIn("Piano+sconosciuto", r.headers["location"])
        self.assertEqual(self.store.tenant(tid)["plan"], "pilot")
        # creation with plan select works (defaults free; unknown → free)
        r = c.post("/admin/tenants", data={"name": "Tier Due",
                                          "plan": "bogus"},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.store.tenants()[1]["plan"], "free")

    def test_lynis_import_flow(self):
        """The lynis flow: help page names the host, a valid upload
        lands in the target history (origin=import, counts, report,
        drift on the second upload), wrong hosts and garbage are
        refused by name."""
        temp_pw = self._admin_setup()
        self._login_tenant(temp_pw)
        c = self.client
        c.post("/targets", data={"host": "lynis.example.com",
                                 "adapters": ["passive"]})
        tid = self.store.targets(self.store.tenants()[0]["id"])[0]["id"]
        # the help page speaks about THIS target
        r = c.get(f"/targets/{tid}/lynis")
        self.assertEqual(r.status_code, 200)
        self.assertIn("lynis.example.com", r.text)
        self.assertIn("apt install lynis", r.text)
        # wrong-host scan.json refused, naming both sides
        wrong = json.dumps({"host": "other.example.com", "counts": {},
                            "findings": []})
        r = c.post(f"/targets/{tid}/scans/import",
                   files={"scan_json": ("scan.json", wrong)},
                   follow_redirects=False)
        self.assertIn("other.example.com", r.headers["location"])
        self.assertIn("lynis.example.com", r.headers["location"])
        # non-JSON refused
        r = c.post(f"/targets/{tid}/scans/import",
                   files={"scan_json": ("scan.json", b"not json")},
                   follow_redirects=False)
        self.assertIn("non", r.headers["location"])
        # valid import → done, origin=import, report stored, no drift yet
        doc1 = json.dumps({
            "product": "permesso", "host": "lynis.example.com",
            "counts": {"HIGH": 2, "LOW": 1},
            "findings": [
                {"id": "aaa", "severity": "HIGH", "source": "lynis",
                 "title": "Lynis warning: SSH-7408",
                 "target": "lynis.example.com"},
                {"id": "bbb", "severity": "HIGH", "source": "lynis",
                 "title": "Lynis warning: CRYP-7902",
                 "target": "lynis.example.com"},
                {"id": "ccc", "severity": "LOW", "source": "lynis",
                 "title": "Lynis hardening suggestion: FILE-6363",
                 "target": "lynis.example.com"}],
        })
        r = c.post(f"/targets/{tid}/scans/import",
                   files={"scan_json": ("scan.json", doc1),
                          "report": ("report.html",
                                     b"<html>lynis report</html>")},
                   follow_redirects=False)
        self.assertEqual(r.status_code, 303, r.text)
        sid = r.headers["location"].split("?")[0].rsplit("/", 1)[1]
        scan = self.store.scan(self.store.tenants()[0]["id"], sid)
        self.assertEqual(scan["status"], "done")
        self.assertEqual(scan["origin"], "import")
        self.assertEqual(json.loads(scan["counts"]), {"HIGH": 2, "LOW": 1})
        self.assertIn("lynis report", scan["report"])
        self.assertIsNone(scan["drift"])          # first scan: no drift
        # second import → drift computed (bbb resolved)
        doc2 = json.dumps({
            "product": "permesso", "host": "lynis.example.com",
            "counts": {"HIGH": 1, "LOW": 1},
            "findings": [f for f in json.loads(doc1)["findings"]
                         if f["id"] != "bbb"],
        })
        r = c.post(f"/targets/{tid}/scans/import",
                   files={"scan_json": ("scan.json", doc2)},
                   follow_redirects=False)
        sid2 = r.headers["location"].split("?")[0].rsplit("/", 1)[1]
        scan2 = self.store.scan(self.store.tenants()[0]["id"], sid2)
        drift = json.loads(scan2["drift"])
        self.assertEqual(drift["resolved"], 1)
        self.assertEqual(drift["added"], 0)
        # the target page marks both as imported, the report is servable
        html = c.get(f"/targets/{tid}").text
        self.assertEqual(html.count("importata"), 2)
        r = c.get(f"/scans/{sid}/report")
        self.assertEqual(r.status_code, 200)
        self.assertIn("lynis report", r.text)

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
