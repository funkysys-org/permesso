"""Thin HTTP client for the consent authority (nullaosta).

The platform is a grantee: it creates consent requests on behalf of its
tenants and downloads the signed artifacts once consented. It never sees
nullaosta's private key and never verifies signatures itself — permesso's
gate does that at scan time.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request


class ConsentError(Exception):
    pass


def _http(method: str, url: str, payload: dict | None = None,
          timeout: float = 15.0) -> tuple[int, object]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            return resp.status, (json.loads(body) if body else None)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            detail = json.loads(body).get("detail", body)
        except ValueError:
            detail = body
        raise ConsentError(f"{exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ConsentError(f"consent authority unreachable: {exc}") from exc


def fetch_public_key(base_url: str) -> bytes:
    """The issuer's public key (raw 32 bytes) from /.well-known."""
    url = base_url.rstrip("/") + "/.well-known/nullaosta.pub"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            return resp.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ConsentError(f"cannot fetch issuer public key: {exc}") from exc


def create_request(base_url: str, grantee: str, purpose: str,
                   subject: dict, days: int,
                   grantor_contact: str | None) -> dict:
    url = base_url.rstrip("/") + "/requests"
    status, body = _http("POST", url, {
        "grantee": grantee, "purpose": purpose, "subject": subject,
        "days": days, "grantor_contact": grantor_contact,
    })
    if status != 200:
        raise ConsentError(f"unexpected status {status}")
    return body


def fetch_audit(base_url: str, admin_token: str) -> dict:
    """The hash-chained consent log of the authority (admin view)."""
    url = (base_url.rstrip("/") + "/audit?token="
           + urllib.parse.quote(admin_token))
    status, body = _http("GET", url)
    if status != 200 or not isinstance(body, dict):
        raise ConsentError(f"unexpected audit response ({status})")
    return body


def fetch_artifact(base_url: str, request_id: str,
                   operator_secret: str) -> dict | None:
    """The signed authorization once consented; None until then."""
    url = (base_url.rstrip("/") + f"/requests/{request_id}/artifact"
           f"?key={urllib.parse.quote(operator_secret)}")
    try:
        status, body = _http("GET", url)
        return body if status == 200 else None
    except ConsentError as exc:
        if str(exc).startswith("409:"):
            return None                      # not consented yet
        raise


def fetch_status(base_url: str, request_id: str,
                 operator_secret: str) -> dict:
    """The request's current status (pending/emailed/consented/
    refused/expired/cancelled) plus the artifact when consented."""
    url = (base_url.rstrip("/") + f"/requests/{request_id}/status"
           f"?key={urllib.parse.quote(operator_secret)}")
    status, body = _http("GET", url, timeout=5.0)
    if status != 200 or not isinstance(body, dict):
        raise ConsentError(f"unexpected status response ({status})")
    return body


def resend_request(base_url: str, request_id: str,
                   operator_secret: str, consent_url: str) -> dict:
    """Re-send the consent email for an existing request."""
    url = (base_url.rstrip("/") + f"/requests/{request_id}/resend"
           f"?key={urllib.parse.quote(operator_secret)}"
           f"&url={urllib.parse.quote(consent_url, safe='')}")
    status, body = _http("POST", url)
    if status != 200 or not isinstance(body, dict):
        raise ConsentError(f"unexpected resend response ({status})")
    return body


def cancel_request(base_url: str, request_id: str,
                   operator_secret: str) -> dict:
    """Cancel a pending request (the one-time link stops working)."""
    url = (base_url.rstrip("/") + f"/requests/{request_id}/cancel"
           f"?key={urllib.parse.quote(operator_secret)}")
    status, body = _http("POST", url)
    if status != 200 or not isinstance(body, dict):
        raise ConsentError(f"unexpected cancel response ({status})")
    return body
