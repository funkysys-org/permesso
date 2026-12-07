"""Stripe billing helpers (no SDK, no card data).

Checkout happens on Stripe's hosted page; the panel only creates the
Checkout Session and verifies the webhook signature. The webhook is
the source of truth for the tenant's plan.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class BillingError(Exception):
    pass


def plan_for_price(price_id: str, price_map: dict[str, str]) -> str | None:
    return price_map.get(price_id or "")


def verify_webhook(payload: bytes, sig_header: str, secret: str,
                   tolerance: int = 300,
                   now: int | None = None) -> bool:
    """Verify a Stripe-Signature header (t=...,v1=...)."""
    if not secret or not sig_header:
        return False
    parts: dict[str, list[str]] = {}
    for item in sig_header.split(","):
        key, _, value = item.partition("=")
        parts.setdefault(key.strip(), []).append(value.strip())
    try:
        ts = int(parts.get("t", [""])[0])
    except ValueError:
        return False
    signatures = parts.get("v1", [])
    if not signatures:
        return False
    now_ts = int(time.time()) if now is None else int(now)
    if tolerance and abs(now_ts - ts) > tolerance:
        return False
    signed = f"{ts}.".encode() + payload
    expected = hmac.new(secret.encode(), signed,
                        hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in signatures)


def _post(url: str, secret_key: str, data: dict) -> dict:
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(data).encode(),
        headers={"Authorization": f"Bearer {secret_key}",
                 "Content-Type": "application/x-www-form-urlencoded"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode()[:300]
        except Exception:                       # noqa: BLE001
            pass
        raise BillingError(f"Stripe HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise BillingError(f"Stripe non raggiungibile: {exc}") from exc


def create_checkout_session(secret_key: str, price_id: str, plan: str,
                           tenant_id: str, customer_email: str,
                           success_url: str, cancel_url: str,
                           customer_id: str | None = None) -> str:
    data = {
        "mode": "subscription",
        "success_url": success_url,
        "cancel_url": cancel_url,
        "client_reference_id": tenant_id,
        "metadata[tenant_id]": tenant_id,
        "metadata[plan]": plan,
        "metadata[price_id]": price_id,
        "subscription_data[metadata][tenant_id]": tenant_id,
        "subscription_data[metadata][plan]": plan,
        "subscription_data[metadata][price_id]": price_id,
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": "1",
    }
    if customer_id:
        data["customer"] = customer_id
    elif customer_email:
        data["customer_email"] = customer_email
    body = _post("https://api.stripe.com/v1/checkout/sessions",
                 secret_key, data)
    url = body.get("url")
    if not url:
        raise BillingError("risposta Stripe senza URL di checkout")
    return url


def create_portal_session(secret_key: str, customer_id: str,
                          return_url: str) -> str:
    body = _post("https://api.stripe.com/v1/billing_portal/sessions",
                 secret_key,
                 {"customer": customer_id, "return_url": return_url})
    url = body.get("url")
    if not url:
        raise BillingError("risposta Stripe senza URL del portale")
    return url