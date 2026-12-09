"""Subscription plans: adapters, price and usage limits.

The registry is the single source of truth for what a tenant's plan
unlocks. Tier names, prices and limits are the owner's business
decisions; when billing lands, the checkout writes the plan here.
Until then every new tenant starts on 'free' (existing tenants keep
whatever plan they had).

Fail-closed by design: an unknown/renamed plan grants the minimal
adapter set (passive only) and the free-tier limits — a typo'd plan
degrades visibly and safely, never fail-opens extra tools or quota.
"""
from __future__ import annotations

from dataclasses import dataclass

from permesso.adapters import REMOTE_ADAPTERS

ALL_ADAPTERS = REMOTE_ADAPTERS


@dataclass(frozen=True)
class Plan:
    key: str
    adapters: tuple[str, ...]
    price_eur_month: int | None       # None = internal / not for sale
    max_targets: int | None           # None = unlimited
    scans_per_month: int | None       # None = unlimited
    cadences: tuple[str, ...] = ()    # scheduling options

    @property
    def price_label(self) -> str:
        if self.price_eur_month is None:
            return "interno"
        if self.price_eur_month == 0:
            return "€0"
        return f"€{self.price_eur_month}/mese"


# plan -> tools + limits. 'pilot' = every tool, unlimited, internal.
PLANS: dict[str, Plan] = {
    "free": Plan("free", ("passive", "testssl"), 0, 1, 5),
    "base": Plan("base", ("passive", "testssl", "nuclei"), 6, 5, 50,
                 ("weekly",)),
    "pro": Plan("pro", ("passive", "wordpress", "testssl", "nuclei"),
                12, 20, 200, ("daily", "weekly", "monthly")),
    "pilot": Plan("pilot", ALL_ADAPTERS, None, None, None,
                  ("daily", "weekly", "monthly")),
}

MINIMAL = ("passive",)


def plan_for(plan: str | None) -> Plan | None:
    return PLANS.get(plan or "")


def allowed_for(plan: str | None) -> tuple[str, ...]:
    """Adapters the plan unlocks; unknown plans degrade fail-closed."""
    found = plan_for(plan)
    return found.adapters if found else MINIMAL


def limits_for(plan: str | None) -> tuple[int | None, int | None]:
    """(max_targets, scans_per_month); unknown plans get free limits."""
    found = plan_for(plan)
    if found is None:
        found = PLANS["free"]
    return found.max_targets, found.scans_per_month


def allows_cadence(plan: str | None, cadence: str) -> bool:
    """Whether the plan includes a scheduling cadence."""
    found = plan_for(plan)
    return bool(found and cadence in found.cadences)


def catalog() -> list[Plan]:
    """Plans sorted by key, for admin display."""
    return [PLANS[key] for key in sorted(PLANS)]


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