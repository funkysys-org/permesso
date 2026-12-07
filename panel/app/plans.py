"""Subscription plans: which scan tools a tenant may use.

The registry is the single source of truth for plan → adapters. Tier
names, prices and what each tier unlocks are the owner's business
decisions; when billing lands, the checkout writes the plan here.
Until then every tenant is 'pilot' (all tools).

Fail-closed by design: an unknown/renamed plan grants the minimal set
(passive only) — a typo'd plan degrades visibly and safely, never
fail-opens extra tools.
"""
from __future__ import annotations

ALL_ADAPTERS = ("passive", "wordpress", "testssl", "nuclei", "ssh_audit")

# plan -> tools unlocked. 'pilot' = every tool the panel ships.
# Tiers are owner-defined; adding one here makes it appear in the admin
# selectors and is enforced by UI, form validation and worker clamp.
PLANS: dict[str, tuple[str, ...]] = {
    "free": ("passive", "testssl"),
    "base": ("passive", "testssl", "nuclei"),
    "pro": ("passive", "wordpress", "testssl", "nuclei"),
    "pilot": ALL_ADAPTERS,
}

MINIMAL = ("passive",)


def allowed_for(plan: str | None) -> tuple[str, ...]:
    """Adapters the plan unlocks; unknown plans degrade fail-closed."""
    return PLANS.get(plan or "", MINIMAL) or MINIMAL


def clamp(selected: str, plan: str | None) -> str:
    """Intersect a stored per-target selection with the tenant's plan.

    Returns the clamped comma string (never empty: falls back to the
    plan's own set). Used at scan time as defense in depth — a plan
    downgrade must silently turn off tools that are no longer paid for.
    """
    allowed = allowed_for(plan)
    picked = [a for a in selected.split(",") if a in allowed]
    if not picked:
        picked = list(allowed)
    return ",".join(picked)
