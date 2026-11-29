"""Board summary builder: one-page data assembled from APPROVED statements only.

Shared by the board-summary API and the board-pack (PDF/DOCX) renderer so the
screen view and the paper view can never disagree.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    Finding,
    FindingGroup,
    GroupStatus,
    OrgProfile,
    Project,
    RiskStatement,
    StatementStatus,
    User,
    VerificationResult,
    VerificationVerdict,
)

LIKELIHOOD_RANK = {"high": 3, "medium": 2, "low": 1, "unknown": 0}
PENDING_STATUSES = (
    StatementStatus.draft,
    StatementStatus.in_review,
    StatementStatus.changes_requested,
)


class BoardNotReadyError(Exception):
    pass


def _verification_counts(db: Session, statement_id: str) -> dict:
    rows = list(
        db.scalars(
            select(VerificationResult).where(
                VerificationResult.statement_id == statement_id
            )
        ).all()
    )
    counts = {"supported": 0, "unsupported": 0, "insufficient": 0, "claims": len(rows)}
    for r in rows:
        key = r.verdict.value if hasattr(r.verdict, "value") else r.verdict
        counts[key] = counts.get(key, 0) + 1
    return counts


def _source_findings(db: Session, statement: RiskStatement) -> list[dict]:
    findings = list(
        db.scalars(
            select(Finding).where(
                Finding.tenant_id == statement.tenant_id,
                Finding.id.in_(statement.source_finding_ids or []),
            )
        ).all()
    )
    by_id = {f.id: f for f in findings}
    entries = []
    for fid in statement.source_finding_ids or []:
        f = by_id.get(fid)
        if f is None:
            continue
        src = f.source_ref or {}
        entries.append({
            "finding_id": f.id,
            "title": f.title,
            "severity_stated": f.severity_stated,
            "filename": src.get("filename"),
            "pages": src.get("pages", []),
            "sections": src.get("sections", []),
        })
    return entries


def _risk_entry(db: Session, statement: RiskStatement, reviewer: str | None) -> dict:
    content = statement.content or {}
    impact = content.get("impact") or {}
    financial = impact.get("financial_range")
    return {
        "statement_id": statement.id,
        "statement_key": statement.statement_key,
        "version": statement.version,
        "title": statement.title,
        "what_could_happen": content.get("what_could_happen", ""),
        "likelihood_level": statement.likelihood_level,
        "confidence": statement.confidence,
        "impact_qualitative": impact.get("qualitative", ""),
        "financial_range": financial,
        "regulatory_exposure": impact.get("regulatory_exposure"),
        "decision_options": content.get("decision_options", []),
        "assumptions": content.get("assumptions", []),
        "missing_context": statement.missing_context or [],
        "source_finding_count": len(statement.source_finding_ids or []),
        "source_findings": _source_findings(db, statement),
        "verification": _verification_counts(db, statement.id),
        "approved_at": statement.approved_at.isoformat() if statement.approved_at else None,
        "approved_by": reviewer,
    }


def _timeline(approved: list[RiskStatement]) -> list[dict]:
    """Approval timeline: cumulative count and financial exposure of the
    approved risk register over time. Multiple approved versions of the same
    statement_key are collapsed to the latest; the earlier approval date is
    kept so the register's history is preserved."""
    latest: dict[str, RiskStatement] = {}
    first_approved: dict[str, datetime] = {}
    for s in approved:
        when = s.approved_at or s.created_at
        key = s.statement_key
        if key not in first_approved or when < first_approved[key]:
            first_approved[key] = when
        if key not in latest or s.version > latest[key].version:
            latest[key] = s

    ordered = sorted(
        latest.values(), key=lambda s: first_approved[s.statement_key]
    )
    events = []
    cumulative = {"count": 0, "quantified": 0, "low": 0, "likely": 0, "high": 0}
    for s in ordered:
        content = s.content or {}
        rng = (content.get("impact") or {}).get("financial_range")
        cumulative["count"] += 1
        if rng:
            cumulative["quantified"] += 1
            cumulative["low"] += rng.get("low") or 0
            cumulative["likely"] += rng.get("likely") or 0
            cumulative["high"] += rng.get("high") or 0
        events.append({
            "date": first_approved[s.statement_key].isoformat(),
            "title": s.title,
            "likelihood_level": s.likelihood_level,
            "financial_range": rng,
            "cumulative": dict(cumulative),
        })
    return events


def build_board_summary(db: Session, project: Project) -> dict:
    """Board view: only approved statements, ranked; pending work is counted,
    never shown as risk."""
    statements = list(
        db.scalars(
            select(RiskStatement).where(
                RiskStatement.project_id == project.id,
                RiskStatement.tenant_id == project.tenant_id,
                RiskStatement.status != StatementStatus.retired,
            )
        ).all()
    )
    approved = [s for s in statements if s.status == StatementStatus.approved]
    pending = [s for s in statements if s.status in PENDING_STATUSES]

    reviewer_ids = {s.reviewer_id for s in approved if s.reviewer_id}
    reviewers = {
        u.id: (u.full_name or u.email)
        for u in db.scalars(select(User).where(User.id.in_(reviewer_ids))).all()
    } if reviewer_ids else {}

    risks = [_risk_entry(db, s, reviewers.get(s.reviewer_id)) for s in approved]
    risks.sort(
        key=lambda r: (
            -LIKELIHOOD_RANK.get(r["likelihood_level"], 0),
            -((r["financial_range"] or {}).get("high") or 0),
            r["title"].lower(),
        )
    )

    findings_count = db.scalar(
        select(func.count(Finding.id)).where(Finding.project_id == project.id)
    ) or 0
    confirmed_groups = db.scalar(
        select(func.count(FindingGroup.id)).where(
            FindingGroup.project_id == project.id,
            FindingGroup.status == GroupStatus.confirmed,
        )
    ) or 0

    org_profile = db.scalar(
        select(OrgProfile).where(OrgProfile.tenant_id == project.tenant_id)
    )

    return {
        "project_id": project.id,
        "project_name": project.name,
        "organization": org_profile.name if org_profile else None,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "board_ready": len(approved) > 0,
        "counts": {
            "findings": findings_count,
            "confirmed_groups": confirmed_groups,
            "statements_total": len(statements),
            "statements_pending": len(pending),
            "statements_approved": len(approved),
        },
        "risks": risks,
        "timeline": _timeline(approved),
    }
