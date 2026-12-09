"""Consent artifact state: expiry parsing and comparison.

The signed artifact's ``authorization.expires_at`` is the source of
truth for whether a consent is still usable. The panel stores the
artifact as text; this module centralizes the parsing so the UI, the
manual scan route, the worker and the scheduler agree.

The actual parsing/comparison semantics live in the public core
(:mod:`permesso.authorization`) so the CLI gate and the panel cannot
drift apart.
"""
from __future__ import annotations

import json

from permesso import authorization as authz


def _payload(consent) -> dict:
    if not consent:
        return {}
    try:
        artifact = consent["artifact"]
    except (KeyError, IndexError, TypeError):
        return {}
    if not artifact:
        return {}
    try:
        doc = json.loads(artifact)
    except (ValueError, TypeError):
        return {}
    return doc.get("authorization") or {}


def expires_at(consent):
    """The artifact's expiry as an aware datetime, or None if absent
    or unparseable."""
    return authz.expires_at(_payload(consent))


def is_expired(consent, now=None):
    """True only when the artifact carries a parseable expiry in the
    past. Missing/unparseable expiry is left to the CLI gate, which
    remains the final authority."""
    return authz.is_expired(_payload(consent), now=now)
