"""Consent artifact state: expiry parsing and comparison.

The signed artifact's ``authorization.expires_at`` is the source of
truth for whether a consent is still usable. The panel stores the
artifact as text; this module centralizes the parsing so the UI, the
manual scan route, the worker and the scheduler agree.
"""
from __future__ import annotations

import datetime as dt
import json


def expires_at(consent) -> dt.datetime | None:
    """The artifact's expiry as an aware datetime, or None if absent
    or unparseable."""
    if not consent:
        return None
    try:
        artifact = consent["artifact"]
    except (KeyError, IndexError, TypeError):
        return None
    if not artifact:
        return None
    try:
        doc = json.loads(artifact)
    except (ValueError, TypeError):
        return None
    raw = (doc.get("authorization") or {}).get("expires_at")
    if not raw:
        return None
    try:
        exp = dt.datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=dt.timezone.utc)
    return exp


def is_expired(consent, now: dt.datetime | None = None) -> bool:
    """True only when the artifact carries a parseable expiry in the
    past. Missing/unparseable expiry is left to the CLI gate, which
    remains the final authority."""
    exp = expires_at(consent)
    if exp is None:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    return now > exp