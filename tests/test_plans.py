"""Subscription plan tiers: registry and admin assignment.

Phase 1: a plan is a set of scan adapters. The registry is the single
source of truth; admin UI and worker enforcement read it.
"""
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from panel.app import plans, security
from panel.app.main import PANEL_ADAPTERS, Settings, create_app
from permesso.adapters import REMOTE_ADAPTERS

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

    def test_adapter_catalog_comes_from_core(self):
        self.assertEqual(PANEL_ADAPTERS, REMOTE_ADAPTERS)
        self.assertEqual(plans.ALL_ADAPTERS, REMOTE_ADAPTERS)

    def test_plan_prices_and_limits(self):
        free = plans.plan_for("free")
        self.assertEqual(free.price_eur_month, 0)
        self.assertEqual(free.max_targets, 1)
        self.assertEqual(free.scans_per_month, 5)
        base = plans.plan_for("base")
        self.assertEqual(base.price_eur_month, 6)
        self.assertEqual(base.max_targets, 5)
        self.assertEqual(base.scans_per_month, 50)
        pro = plans.plan_for("pro")
        self.assertEqual(pro.price_eur_month, 12)
        self.assertEqual(pro.max_targets, 20)
        self.assertEqual(pro.scans_per_month, 200)
        pilot = plans.plan_for("pilot")
        self.assertIsNone(pilot.price_eur_month)
        self.assertIsNone(pilot.max_targets)
        self.assertIsNone(pilot.scans_per_month)

    def test_unknown_plan_limits_are_free(self):
        self.assertEqual(plans.limits_for("mystery"), (1, 5))
        self.assertEqual(plans.limits_for(None), (1, 5))

    def test_cadences_are_plan_gated(self):
        self.assertFalse(plans.allows_cadence("free", "weekly"))
        self.assertTrue(plans.allows_cadence("base", "weekly"))
        self.assertFalse(plans.allows_cadence("base", "daily"))
        self.assertTrue(plans.allows_cadence("pro", "daily"))
        self.assertTrue(plans.allows_cadence("pro", "monthly"))
        self.assertTrue(plans.allows_cadence("pilot", "daily"))
        self.assertFalse(plans.allows_cadence("mystery", "weekly"))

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
        self.assertIn("€6/mese", html)
        self.assertIn("€12/mese", html)
        self.assertIn('value="free" selected', html)

    def test_new_tenant_defaults_to_free(self):
        r = self.client.post("/admin/tenants",
                             data={"name": "Default Srl"},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        tenant = [t for t in self.store.tenants()
                  if t["name"] == "Default Srl"][0]
        self.assertEqual(tenant["plan"], "free")

    def test_store_default_is_free(self):
        tid = self.store.create_tenant("Store Default Srl")
        self.assertEqual(self.store.tenant(tid)["plan"], "free")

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


class PlanLimitsTests(unittest.TestCase):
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
        self.tid = self.store.create_tenant("Free Srl", plan="free")
        self.store.create_user("owner@free.it",
                               security.hash_password("pw-free-1"),
                               "admin", self.tid)
        self.client.post("/login",
                         data={"email": "owner@free.it",
                               "password": "pw-free-1"},
                         follow_redirects=True)

    def test_target_limit_blocks_second_target(self):
        r = self.client.post("/targets",
                             data={"host": "one.example.com",
                                   "adapters": ["passive"]},
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        r = self.client.post("/targets",
                             data={"host": "two.example.com",
                                   "adapters": ["passive"]},
                             follow_redirects=False)
        self.assertIn("Limite+target", r.headers["location"])
        self.assertEqual(len(self.store.targets(self.tid)), 1)

    def test_scan_quota_blocks_enqueue(self):
        target = self.store.create_target(self.tid, "quota.example.com",
                                          "", "80,443", "passive")
        cid = self.store.create_consent(
            self.tid, target, "req", "http://consent/tok", "sec",
            None, None)
        self.store.mark_consent_authorized(
            self.tid, cid, '{"authorization": {}}')
        for _ in range(5):
            self.assertIsNotNone(self.store.create_scan(self.tid, target))
        r = self.client.post(f"/targets/{target}/scan",
                             follow_redirects=False)
        self.assertIn("Quota+scansioni", r.headers["location"])
        self.assertEqual(self.store.scan_count_for_month(self.tid), 5)

    def test_home_shows_plan_usage(self):
        html = self.client.get("/").text
        self.assertIn("free", html)
        self.assertIn("0/1", html)
        self.assertIn("0/5", html)

    def test_imported_scans_do_not_consume_quota(self):
        target = self.store.create_target(self.tid, "lynis.example.com",
                                          "", "80,443", "passive")
        self.store.import_scan(self.tid, target, {}, None, None, "{}")
        self.assertEqual(self.store.scan_count_for_month(self.tid), 0)


if __name__ == "__main__":
    unittest.main()