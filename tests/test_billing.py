"""Billing: Stripe Checkout + webhook -> tenant plan.

No card data touches the panel. The webhook is the source of truth:
signature-verified, idempotent, and it writes the plan registry key
into tenants.plan. Prices are configured via env (test mode first).
"""
import hashlib
import hmac
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from panel.app import billing, security
from panel.app.main import Settings, create_app
from panel.app.store import Store

SECRET = "whsec_test"


def signed(payload: bytes, secret: str = SECRET, ts: int | None = None):
    ts = ts or int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload,
                   hashlib.sha256).hexdigest()
    return {"Stripe-Signature": f"t={ts},v1={sig}"}


def make_settings(tmp, **over):
    kw = dict(
        base_url="http://platform.test",
        data_dir=str(Path(tmp) / "p"),
        nullaosta_url="http://nullaosta.test",
        nullaosta_admin_token="",
        admin_email="admin@funkysys.org",
        admin_password="boot-secret",
        stripe_secret_key="sk_test",
        stripe_webhook_secret=SECRET,
        stripe_price_base="price_base",
        stripe_price_pro="price_pro",
        billing_success_url="http://platform.test/billing?m=ok",
        billing_cancel_url="http://platform.test/billing?m=cancel",
    )
    kw.update(over)
    return Settings(**kw)


class BillingUnitTests(unittest.TestCase):
    def test_webhook_signature(self):
        payload = b'{"id":"evt_1"}'
        headers = signed(payload)
        self.assertTrue(billing.verify_webhook(
            payload, headers["Stripe-Signature"], SECRET))
        self.assertFalse(billing.verify_webhook(
            payload, headers["Stripe-Signature"], "wrong"))
        self.assertFalse(billing.verify_webhook(
            payload, "t=1,v1=deadbeef", SECRET))
        old = signed(payload, ts=1000)
        self.assertFalse(billing.verify_webhook(
            payload, old["Stripe-Signature"], SECRET, tolerance=300,
            now=2000))

    def test_plan_for_price(self):
        prices = {"price_base": "base", "price_pro": "pro"}
        self.assertEqual(billing.plan_for_price("price_pro", prices),
                         "pro")
        self.assertIsNone(billing.plan_for_price("price_x", prices))

    def test_checkout_session_posts_to_stripe(self):
        class Resp:
            def __init__(self, body):
                self.body = body
            def read(self):
                return self.body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        with mock.patch("urllib.request.urlopen",
                        return_value=Resp(b'{"url":"https://stripe.test/s"}')) as op:
            url = billing.create_checkout_session(
                secret_key="sk_test", price_id="price_base",
                plan="base", tenant_id="t1",
                customer_email="owner@example.com",
                success_url="http://ok", cancel_url="http://cancel")
        self.assertEqual(url, "https://stripe.test/s")
        req = op.call_args[0][0]
        self.assertEqual(req.full_url,
                         "https://api.stripe.com/v1/checkout/sessions")
        body = req.data.decode()
        self.assertIn("price_base", body)
        self.assertIn("metadata%5Btenant_id%5D=t1", body)
        self.assertIn("metadata%5Bplan%5D=base", body)


class BillingStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = Store(str(self.tmp / "p.db"))
        self.addCleanup(self.store.close)
        self.tid = self.store.create_tenant("Billing Srl")

    def test_upsert_and_lookup(self):
        self.store.upsert_billing(
            self.tid, customer_id="cus_1", subscription_id="sub_1",
            price_id="price_base", status="active",
            current_period_end="2027-01-01T00:00:00+00:00")
        row = self.store.billing_for_tenant(self.tid)
        self.assertEqual(row["customer_id"], "cus_1")
        self.assertEqual(
            self.store.tenant_by_billing_customer("cus_1")["id"], self.tid)
        self.store.upsert_billing(self.tid, status="past_due")
        row = self.store.billing_for_tenant(self.tid)
        self.assertEqual(row["status"], "past_due")
        self.assertEqual(row["customer_id"], "cus_1")

    def test_event_idempotency(self):
        self.assertFalse(self.store.billing_event_seen("evt_1"))
        self.store.record_billing_event("evt_1", "checkout.session.completed")
        self.assertTrue(self.store.billing_event_seen("evt_1"))

    def test_delete_tenant_blocked_with_active_billing(self):
        self.store.upsert_billing(self.tid, status="active")
        self.assertEqual(self.store.delete_tenant(self.tid),
                         "billing_active")
        self.assertIsNotNone(self.store.tenant(self.tid))
        self.store.upsert_billing(self.tid, status="canceled")
        self.assertEqual(self.store.delete_tenant(self.tid), "deleted")
        self.assertIsNone(self.store.billing_for_tenant(self.tid))


class BillingWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(make_settings(self.tmp), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Web Billing Srl", plan="free")
        self.store.create_user("admin@web.it",
                               security.hash_password("pw-admin-1"),
                               "admin", self.tid)
        self.store.create_user("member@web.it",
                               security.hash_password("pw-member-1"),
                               "member", self.tid)

    def _login(self, email, pw):
        self.client.post("/login", data={"email": email, "password": pw},
                         follow_redirects=True)

    def test_billing_page_shows_plans(self):
        self._login("admin@web.it", "pw-admin-1")
        html = self.client.get("/billing").text
        self.assertIn("Base", html)
        self.assertIn("Pro", html)
        self.assertIn("€10/mese", html)
        self.assertIn("€19/mese", html)

    def test_checkout_redirects_to_stripe(self):
        self._login("admin@web.it", "pw-admin-1")
        with mock.patch("panel.app.main.billing.create_checkout_session",
                        return_value="https://checkout.test/session") as mk:
            r = self.client.post("/billing/checkout",
                                 data={"plan": "base"},
                                 follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(r.headers["location"],
                         "https://checkout.test/session")
        self.assertEqual(mk.call_args.kwargs["plan"], "base")
        self.assertEqual(mk.call_args.kwargs["price_id"], "price_base")

    def test_member_cannot_access_billing(self):
        self._login("member@web.it", "pw-member-1")
        self.assertEqual(self.client.get("/billing").status_code, 403)
        self.assertEqual(
            self.client.post("/billing/checkout",
                             data={"plan": "base"}).status_code, 403)

    def test_admin_delete_blocked_with_active_billing(self):
        self.store.upsert_billing(self.tid, status="active")
        self._login("admin@funkysys.org", "boot-secret")
        r = self.client.post(f"/admin/tenants/{self.tid}/delete",
                             follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn("abbonamento", r.headers["location"])
        self.assertIsNotNone(self.store.tenant(self.tid))


class BillingWebhookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(make_settings(self.tmp), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.tid = self.store.create_tenant("Hook Srl", plan="free")

    def _post(self, event, secret=SECRET):
        payload = json.dumps(event).encode()
        return self.client.post(
            "/billing/webhook", content=payload,
            headers={**signed(payload, secret),
                     "Content-Type": "application/json"})

    def test_checkout_completed_sets_plan(self):
        event = {
            "id": "evt_checkout_1",
            "type": "checkout.session.completed",
            "data": {"object": {
                "client_reference_id": self.tid,
                "customer": "cus_1",
                "subscription": "sub_1",
                "metadata": {"tenant_id": self.tid, "plan": "base"},
            }},
        }
        r = self._post(event)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.store.tenant(self.tid)["plan"], "base")
        row = self.store.billing_for_tenant(self.tid)
        self.assertEqual(row["customer_id"], "cus_1")
        self.assertEqual(row["subscription_id"], "sub_1")
        # duplicate delivery is idempotent
        r2 = self._post(event)
        self.assertEqual(r2.json().get("duplicate"), True)

    def test_subscription_updated_and_deleted(self):
        self.store.upsert_billing(
            self.tid, customer_id="cus_2", subscription_id="sub_2",
            status="active")
        updated = {
            "id": "evt_sub_updated",
            "type": "customer.subscription.updated",
            "data": {"object": {
                "id": "sub_2", "customer": "cus_2", "status": "active",
                "current_period_end": 1893456000,
                "items": {"data": [{"price": {"id": "price_pro"}}]},
            }},
        }
        self.assertEqual(self._post(updated).status_code, 200)
        self.assertEqual(self.store.tenant(self.tid)["plan"], "pro")
        row = self.store.billing_for_tenant(self.tid)
        self.assertEqual(row["status"], "active")
        self.assertIn("2030-01-01", row["current_period_end"])
        deleted = {
            "id": "evt_sub_deleted",
            "type": "customer.subscription.deleted",
            "data": {"object": {
                "id": "sub_2", "customer": "cus_2", "status": "canceled",
                "items": {"data": [{"price": {"id": "price_pro"}}]},
            }},
        }
        self.assertEqual(self._post(deleted).status_code, 200)
        self.assertEqual(self.store.tenant(self.tid)["plan"], "free")
        self.assertEqual(
            self.store.billing_for_tenant(self.tid)["status"], "canceled")

    def test_bad_signature_rejected(self):
        event = {"id": "evt_bad", "type": "checkout.session.completed",
                 "data": {"object": {}}}
        payload = json.dumps(event).encode()
        r = self.client.post(
            "/billing/webhook", content=payload,
            headers={"Stripe-Signature": "t=1,v1=bad",
                     "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.store.tenant(self.tid)["plan"], "free")


if __name__ == "__main__":
    unittest.main()