"""Audit-committee dashboard: one screen of disclosure oversight.

Everything the audit committee chair needs — every incident, its clock,
and an 8-K readiness checklist derived from live state. Read-only by
design: oversight, not action; the work happens in Incidents.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.business_days import disclosure_deadline
from app.models import (
    DeterminationBrief,
    DeterminationMemo,
    DisclosureCommitteeMember,
    Finding,
    Incident,
    IncidentStatus,
    OrgProfile,
)

CHECKLIST_FINDINGS = "IR findings extracted in the incident workspace"
CHECKLIST_BRIEF = "Determination brief generated"
CHECKLIST_MEMO = "Committee determination memo recorded"
CHECKLIST_CLOCK = "Disclosure clock started (4 business days)"
CHECKLIST_WINDOW = "Disclosure within the 4-business-day window"


def _business_days_between(start: datetime, end: datetime) -> int:
    """Business days from start (exclusive) to end (inclusive of travel).

    tzinfo is dropped: SQLite round-trips stored timestamps as naive, and
    only the date part matters here.
    """
    s = start.replace(tzinfo=None, hour=0, minute=0, second=0, microsecond=0)
    e = end.replace(tzinfo=None, hour=0, minute=0, second=0, microsecond=0)
    days = 0
    cursor = s
    while cursor < e:
        cursor = cursor + timedelta(days=1)
        if cursor.weekday() < 5:
            days += 1
    return days


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def build_audit_dashboard(db: Session, tenant_id: str) -> dict:
    now = datetime.now(timezone.utc)
    org_profile = db.scalar(
        select(OrgProfile).where(OrgProfile.tenant_id == tenant_id)
    )

    incidents = list(
        db.scalars(
            select(Incident)
            .where(Incident.tenant_id == tenant_id)
            .order_by(Incident.created_at.desc())
        ).all()
    )

    finding_counts = {
        project_id: count
        for project_id, count in db.execute(
            select(Finding.project_id, func.count(Finding.id)).where(
                Finding.tenant_id == tenant_id
            ).group_by(Finding.project_id)
        ).all()
    }

    latest_briefs: dict[str, DeterminationBrief] = {}
    for brief in db.scalars(
        select(DeterminationBrief).where(
            DeterminationBrief.tenant_id == tenant_id
        )
    ).all():
        current = latest_briefs.get(brief.incident_id)
        if current is None or brief.created_at > current.created_at:
            latest_briefs[brief.incident_id] = brief

    latest_memos: dict[str, DeterminationMemo] = {}
    for memo in db.scalars(
        select(DeterminationMemo).where(DeterminationMemo.tenant_id == tenant_id)
    ).all():
        current = latest_memos.get(memo.incident_id)
        if current is None or memo.version > current.version:
            latest_memos[memo.incident_id] = memo

    committee = list(
        db.scalars(
            select(DisclosureCommitteeMember)
            .where(DisclosureCommitteeMember.tenant_id == tenant_id)
            .order_by(DisclosureCommitteeMember.created_at)
        ).all()
    )

    rows: list[dict] = []
    stats = {
        "incidents_total": len(incidents),
        "incidents_open": 0,
        "clocks_running": 0,
        "overdue": 0,
        "awaiting_determination": 0,
        "memos_recorded": 0,
    }

    for incident in incidents:
        if incident.status != IncidentStatus.closed:
            stats["incidents_open"] += 1

        brief = latest_briefs.get(incident.id)
        memo = latest_memos.get(incident.id)
        if memo is not None:
            stats["memos_recorded"] += 1

        deadline = (
            disclosure_deadline(incident.materiality_determined_at)
            if incident.materiality_determined_at is not None
            else None
        )
        days_remaining = None
        if deadline is not None:
            days_remaining = _business_days_between(now, deadline)
            deadline_naive = deadline.replace(tzinfo=None)
            now_naive = now.replace(tzinfo=None)
            if now_naive > deadline_naive:
                stats["overdue"] += 1
                days_remaining = -_business_days_between(deadline, now)
            else:
                stats["clocks_running"] += 1
        else:
            stats["awaiting_determination"] += 1

        findings_count = finding_counts.get(incident.project_id, 0) if incident.project_id else 0
        in_window = None
        if deadline is not None and memo is not None and memo.decision == "material":
            in_window = now.replace(tzinfo=None) <= deadline.replace(tzinfo=None)

        rows.append(
            {
                "id": incident.id,
                "title": incident.title,
                "description": incident.description,
                "discovered_at": _iso(incident.discovered_at),
                "status": incident.status.value,
                "materiality_determined_at": _iso(incident.materiality_determined_at),
                "disclosure_deadline": _iso(deadline),
                "days_remaining": days_remaining,
                "findings_count": findings_count,
                "latest_brief": (
                    {
                        "recommendation": brief.recommendation,
                        "confidence": brief.confidence,
                        "created_at": _iso(brief.created_at),
                    }
                    if brief is not None
                    else None
                ),
                "latest_memo": (
                    {
                        "version": memo.version,
                        "decision": memo.decision,
                        "decided_at": _iso(memo.decided_at),
                    }
                    if memo is not None
                    else None
                ),
                "checklist": [
                    {"item": CHECKLIST_FINDINGS, "done": findings_count > 0},
                    {"item": CHECKLIST_BRIEF, "done": brief is not None},
                    {"item": CHECKLIST_MEMO, "done": memo is not None},
                    {"item": CHECKLIST_CLOCK, "done": deadline is not None},
                    {"item": CHECKLIST_WINDOW, "done": in_window},
                ],
            }
        )

    return {
        "generated_at": now.isoformat(),
        "organization": org_profile.name if org_profile else None,
        "stats": stats,
        "incidents": rows,
        "committee": [
            {"name": m.name, "role": m.role} for m in committee
        ],
    }
