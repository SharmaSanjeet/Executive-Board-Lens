"""Business-day arithmetic for the disclosure clock.

Weekends are skipped; public holidays are NOT modeled (documented
limitation — operators must overlay their own holiday calendar).
"""
from __future__ import annotations

from datetime import datetime, timedelta

DISCLOSURE_BUSINESS_DAYS = 4


def add_business_days(start: datetime, n: int) -> datetime:
    """n business days after `start`, keeping the time of day."""
    if n < 0:
        raise ValueError("n must be non-negative")
    result = start
    added = 0
    while added < n:
        result += timedelta(days=1)
        if result.weekday() < 5:
            added += 1
    return result


def disclosure_deadline(materiality_determined_at: datetime) -> datetime:
    """4 business days after the materiality determination."""
    return add_business_days(materiality_determined_at, DISCLOSURE_BUSINESS_DAYS)
