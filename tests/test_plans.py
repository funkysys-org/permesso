"""Subscription plan tiers: registry and admin assignment.

Phase 1: a plan is a set of scan adapters. The registry is the single
source of truth; admin UI and worker enforcement read it.
"""
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from panel.app import plans, security
from panel.app.main import Settings, create_app

ADMIN = "admin@funkysys.org"
PW = "boot-secret"


class PlanRegistryTests(unittest.TestCase):
    def test_tiers_unlock_expected_adapters(self):
        self.assertEqual(plans.allowed_for("free"),
                         ("passive", "testssl"))
        self.assertEqual(plans.allowed_for("base"),
                         ("passive", "testssl", "nuclei"))
        self.assertEqual(plans.allowed_for("pro"),
                         ("passive", "wordpress", "testssl", "nuclei"))
        self.assertEqual(plans.allowed_for("pilot"), plans.ALL_ADAPTERS)

    def test_unknown_plan_stays_fail_closed(self):
        self.assertEqual(plans.allowed_for("mystery"), ("passive",))
        self.assertEqual(plans.allowed_for(None), ("passive",))

    def test_clamp_enforces_tier_at_scan_time(self):
        self.assertEqual(
            plans.clamp("passive,wordpress,testssl,nuclei", "free"),
            "passive,testssl")
        self.assertEqual(
            plans.clamp("passive,wordpress,testssl,nuclei", "base"),
            "passive,testssl,nuclei")
        self.assertEqual(
            plans.clamp("passive,wordpress,testssl,nuclei", "pro"),
            "passive,wordpress,testssl,nuclei")
        # nothing left after clamping -> the plan's own full set
        self.assertEqual(plans.clamp("wordpress", "free"),
                         "passive,testssl")


class PlanAdminTests(unittest.TestCase):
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
        self.client.post("/login",
                         data={"email": ADMIN, "password": PW},
                         follow_redirects=True)

    def test_admin_page_offers_every_tier(self):
        html = self.client.get("/admin").text
        for tier in ("free", "base", "pro", "pilot"):
            self.assertIn(f'value="{tier}"', html)

    def test_admin_can_assign_new_tiers(self):
        tid = self.store.create_tenant("Tier Srl")
        for tier in ("free", "base", "pro"):
            r = self.client.post(f"/admin/tenants/{tid}/plan",
                                 data={"plan": tier},
                                 follow_redirects=False)
            self.assertEqual(r.status_code, 303)
            self.assertEqual(self.store.tenant(tid)["plan"], tier)

    def test_new_tenant_can_start_on_a_tier(self):
        r = self.client.post("/admin/tenants",
                             data={"name": "Free Srl", "plan": "free"},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        tenant = [t for t in self.store.tenants()
                  if t["name"] == "Free Srl"][0]
        self.assertEqual(tenant["plan"], "free")


if __name__ == "__main__":
    unittest.main()