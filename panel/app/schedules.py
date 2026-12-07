"""Scheduling time math for the panel's monitoring feature.

Times are chosen in Europe/Rome (the maintainer's timezone) and stored
as UTC ISO strings. The worker compares those strings with utcnow()
and computes the next run from the current time, so a downtime never
backfills a burst of missed scans.
"""
from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo

TZ = ZoneInfo("Europe/Rome")
CADENCES = ("daily", "weekly", "monthly")
CADENCE_LABELS = {
    "daily": "Giornaliera",
    "weekly": "Settimanale",
    "monthly": "Mensile",
}
ESTIMATED_MONTHLY = {"daily": 30, "weekly": 4, "monthly": 1}
RETRY_ACTIVE_MINUTES = 5
WEEKDAYS = (
    (0, "Lunedì"), (1, "Martedì"), (2, "Mercoledì"),
    (3, "Giovedì"), (4, "Venerdì"), (5, "Sabato"),
    (6, "Domenica"),
)


def compute_next_run(cadence: str, hour: int = 3, minute: int = 0,
                     weekday: int = 0, day_of_month: int = 1,
                     after: dt.datetime | None = None) -> str:
    """Next run as a UTC ISO string, strictly after `after`.

    daily: every day at HH:MM; weekly: on `weekday` (0=Monday);
    monthly: on `day_of_month` (1-28, so every month has it).
    """
    if cadence not in CADENCES:
        raise ValueError(f"unknown cadence: {cadence}")
    now = after or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    local = now.astimezone(TZ)
    candidate = local.replace(hour=hour, minute=minute, second=0,
                              microsecond=0)
    if cadence == "daily":
        if candidate <= local:
            candidate += dt.timedelta(days=1)
    elif cadence == "weekly":
        candidate += dt.timedelta(days=(weekday - local.weekday()) % 7)
        if candidate <= local:
            candidate += dt.timedelta(days=7)
    else:  # monthly
        candidate = candidate.replace(day=day_of_month)
        if candidate <= local:
            year = local.year + (1 if local.month == 12 else 0)
            month = 1 if local.month == 12 else local.month + 1
            candidate = candidate.replace(year=year, month=month)
    return candidate.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def estimate_monthly(cadence: str) -> int:
    return ESTIMATED_MONTHLY.get(cadence, 0)


def format_local(iso: str | None) -> str:
    if not iso:
        return "—"
    return (dt.datetime.fromisoformat(iso)
            .astimezone(TZ).strftime("%d/%m/%Y %H:%M"))