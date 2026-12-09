"""Authorization gate.

Every scan requires a signed authorization file for the exact target.
Two schemes are supported:

- ``hmac``  — HMAC-SHA256 over the canonical JSON payload with a local
  256-bit key (the original scheme; self-use, backward compatible).
- ``ed25519`` — Ed25519 (RFC 8032, pure stdlib) over the same canonical
  payload, signed by a separate consent authority (e.g. "nullaosta")
  whose public key the user pins with ``permesso authority add``.

The symmetric HMAC scheme means whoever verifies can also sign, so the
operator can self-issue any authorization — fine for scanning your own
assets, worthless as third-party consent evidence. Ed25519 separates the
issuer (private key) from the verifier (pinned public key): permesso can
verify an authorization it could never forge.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import secrets

from . import ed25519

DEFAULT_KEY_PATH = os.path.expanduser("~/.permesso/secret.key")
DEFAULT_AUTH_DIR = os.path.expanduser("~/.permesso/authorizations")
TRUSTED_AUTHORITY_DIR = os.path.expanduser("~/.permesso/trusted-authorities")


class AuthorizationError(Exception):
    """Raised when a scan is attempted without valid authorization."""


def canonical_json(payload: dict) -> bytes:
    """Stable JSON encoding used by every signature scheme."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


# Backward-compatible private alias (older callers/imports).
_canonical = canonical_json


def expires_at(payload: dict) -> dt.datetime | None:
    """Parse ``payload['expires_at']`` as an aware datetime, or None."""
    if not isinstance(payload, dict):
        return None
    raw = payload.get("expires_at")
    if not raw:
        return None
    try:
        exp = dt.datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=dt.timezone.utc)
    return exp


def is_expired(payload: dict, now: dt.datetime | None = None) -> bool:
    """True only for a parseable expiry in the past.

    Missing/unparseable expiry is left to the CLI gate, which remains
    the final authority.
    """
    exp = expires_at(payload)
    if exp is None:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    return now > exp


def load_or_create_key(key_path: str = DEFAULT_KEY_PATH) -> bytes:
    p = pathlib.Path(key_path)
    if p.exists():
        return p.read_bytes()          # binary: NEVER strip (whitespace-
    p.parent.mkdir(parents=True, exist_ok=True)  # valued bytes are valid key bytes)
    key = secrets.token_bytes(32)
    p.write_bytes(key)
    os.chmod(p, 0o600)
    return key


def load_or_create_keypair(key_path: str = DEFAULT_KEY_PATH) -> tuple[bytes, bytes]:
    """Load (or create) a local Ed25519 keypair: (seed, public_key).

    Binary files are read as-is: a key byte can hold any value, including
    the ones bytes.strip() would remove — stripping here silently corrupts
    ~1 key in 20 (found by a flaky test, pinned by a regression test).
    """
    seed_p = pathlib.Path(key_path)
    pub_p = pathlib.Path(str(key_path) + ".pub")
    if seed_p.exists() and pub_p.exists():
        return seed_p.read_bytes(), pub_p.read_bytes()
    seed = ed25519.generate_seed()
    pub = ed25519.public_key(seed)
    seed_p.parent.mkdir(parents=True, exist_ok=True)
    seed_p.write_bytes(seed)
    os.chmod(seed_p, 0o600)
    pub_p.write_bytes(pub)
    os.chmod(pub_p, 0o600)
    return seed, pub


def detect_scheme(key_path: str = DEFAULT_KEY_PATH) -> str:
    """'ed25519' if a keypair exists at key_path, else 'hmac'."""
    return "ed25519" if pathlib.Path(str(key_path) + ".pub").exists() else "hmac"


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:12]


def authority_add(pubkey_file: str, name: str = "",
                  trusted_dir: str = TRUSTED_AUTHORITY_DIR) -> str:
    """Pin a consent authority's public key; returns its key_id."""
    raw = pathlib.Path(pubkey_file).read_bytes()   # binary: no strip
    if len(raw) != 32:
        # text form: 64 hex chars, possibly with surrounding whitespace
        try:
            candidate = bytes.fromhex(raw.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            candidate = raw
        if len(candidate) == 32:
            raw = candidate
    if len(raw) != 32:
        raise AuthorizationError(
            "public key file must be 32 raw bytes (or 64 hex chars), "
            f"got {len(raw)} bytes"
        )
    kid = ed25519.fingerprint(raw)
    out = pathlib.Path(trusted_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{kid}.pub").write_bytes(raw)
    (out / f"{kid}.json").write_text(json.dumps({
        "name": name or pathlib.Path(pubkey_file).name,
        "added_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    }, indent=2))
    return kid


def authorities_list(trusted_dir: str = TRUSTED_AUTHORITY_DIR) -> list[dict]:
    """Pinned consent authorities: [{key_id, name, added_at}, ...]."""
    out = pathlib.Path(trusted_dir)
    if not out.exists():
        return []
    entries = []
    for meta in sorted(out.glob("*.json")):
        try:
            data = json.loads(meta.read_text())
        except ValueError:
            continue
        data["key_id"] = meta.stem
        entries.append(data)
    return entries


def authorize(
    target: str,
    owner: str,
    key: bytes,
    scope: str = "host",
    days: int = 30,
    auth_dir: str = DEFAULT_AUTH_DIR,
    scheme: str = "hmac",
    issuer: str = "self",
    ports: list[int] | None = None,
) -> dict:
    if scope not in ("host", "domain"):
        raise AuthorizationError("scope must be 'host' or 'domain'")
    if scope == "domain" and target.count(".") < 1:
        raise AuthorizationError("domain scope needs a domain, not an IP")
    if scheme not in ("hmac", "ed25519"):
        raise AuthorizationError("scheme must be 'hmac' or 'ed25519'")
    if ports is not None:
        if not ports or any(p < 1 or p > 65535 for p in ports):
            raise AuthorizationError(
                "ports must be a non-empty list of integers 1-65535")
    now = dt.datetime.now(dt.timezone.utc)
    payload = {
        "product": "permesso",
        "target": target.lower().strip(),
        "scope": scope,
        "owner": owner,
        "issuer": issuer,
        "issued_at": now.isoformat(timespec="seconds"),
        "expires_at": (now + dt.timedelta(days=days)).isoformat(timespec="seconds"),
    }
    if ports is not None:
        # the grantor authorizes THESE ports — signed, tamper-evident,
        # and enforced at scan time (see verify)
        payload["ports"] = sorted(ports)
    if scheme == "ed25519":
        signature = ed25519.sign(key, canonical_json(payload)).hex()
        kid = ed25519.fingerprint(ed25519.public_key(key))
    else:
        signature = hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()
        kid = key_id(key)
    doc = {"authorization": payload, "signature": signature,
           "key_id": kid, "scheme": scheme}
    out_dir = pathlib.Path(auth_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{payload['target'].replace('/', '_')}.auth.json").write_text(
        json.dumps(doc, indent=2)
    )
    return doc


def _target_in_scope(auth_target: str, scope: str, target: str) -> bool:
    t = target.lower().strip().rstrip(".")
    a = auth_target.lower().strip().rstrip(".")
    if t == a:
        return True
    if scope == "domain" and t.endswith("." + a):
        return True
    return False


def _resolve_issuer_pubkey(doc: dict, key_path: str,
                           trusted_dir: str) -> tuple[bytes | None, str | None]:
    """Find the public key that should verify this doc, or (None, reason)."""
    kid = doc.get("key_id", "")
    local_pub = pathlib.Path(str(key_path) + ".pub")
    if local_pub.exists():
        pub = local_pub.read_bytes()      # binary key material: no strip
        if ed25519.fingerprint(pub) == kid:
            return pub, None  # self-issued
    pinned = pathlib.Path(trusted_dir) / f"{kid}.pub"
    if pinned.exists():
        return pinned.read_bytes(), None  # binary: no strip
    return None, (
        f"Authorization key '{kid or '?'}' is not trusted on this machine. "
        "Add the issuing authority's public key: "
        "permesso authority add <pubkey-file> --name <authority>"
    )


def verify(target: str, key: bytes, auth_dir: str = DEFAULT_AUTH_DIR,
           key_path: str = DEFAULT_KEY_PATH,
           trusted_dir: str = TRUSTED_AUTHORITY_DIR,
           ports: list[int] | None = None) -> dict:
    """Verify a valid, unexpired, un-tampered authorization for target.

    Returns the authorization payload (with ``scheme`` and ``key_id``
    attached for provenance). Raises AuthorizationError otherwise.

    ``ports`` (the scan's requested ports) is enforced against the
    ports the grantor authorized: artifacts carrying a ``ports`` field
    only permit scans within that set. Artifacts without the field
    (issued before port-scoped consent) stay open for compatibility.
    """
    path = pathlib.Path(auth_dir) / f"{target.lower().strip().replace('/', '_')}.auth.json"
    if not path.exists():
        # fall back to a domain-scope authorization covering this target
        parent = ".".join(target.lower().strip().split(".")[-2:]) if "." in target else target
        path = pathlib.Path(auth_dir) / f"{parent}.auth.json"
        if not path.exists():
            raise AuthorizationError(
                f"No authorization file for '{target}'. Run: "
                f"permesso authorize --target {target} --owner you@example.com"
            )
    doc = json.loads(path.read_text())
    payload, signature = doc.get("authorization", {}), doc.get("signature", "")
    scheme = doc.get("scheme", "hmac")
    if scheme == "ed25519":
        pub, reason = _resolve_issuer_pubkey(doc, key_path, trusted_dir)
        if reason:
            raise AuthorizationError(reason)
        if not ed25519.verify(pub, canonical_json(payload), bytes.fromhex(signature)):
            raise AuthorizationError(
                f"Authorization signature mismatch for '{target}' — "
                "document tampered or wrong issuer key."
            )
    else:
        expected = hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise AuthorizationError(
                f"Authorization signature mismatch for '{target}' — file tampered or wrong key."
            )
    if not _target_in_scope(payload.get("target", ""), payload.get("scope", "host"), target):
        raise AuthorizationError(
            f"Authorization does not cover '{target}' (covers '{payload.get('target')}', "
            f"scope={payload.get('scope')})."
        )
    expires = dt.datetime.fromisoformat(payload["expires_at"])
    if dt.datetime.now(dt.timezone.utc) > expires:
        raise AuthorizationError(
            f"Authorization for '{target}' expired on {payload['expires_at']}. Re-authorize."
        )
    # port-scope enforcement: the grantor authorized exactly these ports
    authorized_ports = payload.get("ports")
    if authorized_ports is not None and ports is not None:
        outside = sorted(set(ports) - set(authorized_ports))
        if outside:
            raise AuthorizationError(
                f"Authorization for '{target}' does not cover port(s) "
                f"{','.join(str(p) for p in outside)} — authorized: "
                f"{','.join(str(p) for p in authorized_ports)}. "
                "The grantor consented to those ports only; "
                "re-run authorize/consent with the full port list."
            )
    # provenance for the report / scan JSON (not part of the signed payload)
    payload = dict(payload)
    payload["scheme"] = scheme
    payload["key_id"] = doc.get("key_id", "")
    return payload
