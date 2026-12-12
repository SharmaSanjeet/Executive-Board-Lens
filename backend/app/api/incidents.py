"""Incident intake API: the disclosure-clock workflow.

An incident owns an IR workspace project (IR report upload, findings,
context matching). The 4-business-day clock starts when materiality is
determined — that timestamp is immutable once set.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.business_days import disclosure_deadline
from app.db import get_db
from app.deps import get_current_user, require_roles
from app.materiality import build_determination_brief
from app.memo_pack import render_memo_docx, render_memo_pdf
from app.models import (
    DeterminationBrief,
    DeterminationMemo,
    DisclosureCommitteeMember,
    Incident,
    IncidentStatus,
    OrgProfile,
    Project,
    Role,
    User,
)
from app.schemas import (
    DeterminationBriefOut,
    DeterminationMemoCreate,
    DeterminationMemoOut,
    IncidentCreate,
    IncidentOut,
    IncidentUpdate,
)

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

WRITE_ROLES = (Role.admin, Role.analyst)


def _incident_out(incident: Incident) -> IncidentOut:
    return IncidentOut(
        id=incident.id,
        title=incident.title,
        description=incident.description,
        discovered_at=incident.discovered_at,
        status=incident.status.value,
        materiality_determined_at=incident.materiality_determined_at,
        disclosure_deadline=(
            disclosure_deadline(incident.materiality_determined_at)
            if incident.materiality_determined_at is not None
            else None
        ),
        project_id=incident.project_id,
        created_at=incident.created_at,
    )


def _get_incident_or_404(db: Session, incident_id: str, tenant_id: str) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None or incident.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")
    return incident


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> IncidentOut:
    if payload.discovered_at.tzinfo is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "discovered_at must include a timezone",
        )
    project = Project(
        tenant_id=actor.tenant_id,
        name=f"IR: {payload.title}",
        description="Incident workspace — IR report intake and findings",
        created_by=actor.id,
    )
    db.add(project)
    db.flush()
    incident = Incident(
        tenant_id=actor.tenant_id,
        title=payload.title,
        description=payload.description,
        discovered_at=payload.discovered_at,
        project_id=project.id,
    )
    db.add(incident)
    db.flush()
    audit(
        db,
        action="incident_created",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="incident",
        entity_id=incident.id,
        details={"title": incident.title, "project_id": project.id},
    )
    db.commit()
    db.refresh(incident)
    return _incident_out(incident)


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[IncidentOut]:
    incidents = list(
        db.scalars(
            select(Incident).where(Incident.tenant_id == actor.tenant_id)
        ).all()
    )
    return [_incident_out(i) for i in incidents]


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IncidentOut:
    return _incident_out(_get_incident_or_404(db, incident_id, actor.tenant_id))


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> IncidentOut:
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)

    if payload.materiality_determined_at is not None:
        if incident.materiality_determined_at is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "Materiality has already been determined for this incident; "
                "the determination timestamp is immutable (legal trail).",
            )
        if payload.materiality_determined_at.tzinfo is None:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "materiality_determined_at must include a timezone",
            )
        incident.materiality_determined_at = payload.materiality_determined_at
        audit(
            db,
            action="incident_materiality_determined",
            tenant_id=incident.tenant_id,
            actor_id=actor.id,
            entity="incident",
            entity_id=incident.id,
            details={
                "determined_at": incident.materiality_determined_at.isoformat(),
                "disclosure_deadline": disclosure_deadline(
                    incident.materiality_determined_at
                ).isoformat(),
            },
        )

    for field, value in (
        ("title", payload.title),
        ("description", payload.description),
        ("discovered_at", payload.discovered_at),
    ):
        if value is not None:
            if field == "discovered_at" and value.tzinfo is None:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "discovered_at must include a timezone",
                )
            setattr(incident, field, value)
    if payload.status is not None:
        incident.status = IncidentStatus(payload.status)

    db.commit()
    db.refresh(incident)
    return _incident_out(incident)


@router.post(
    "/{incident_id}/determination-brief",
    response_model=DeterminationBriefOut,
    status_code=status.HTTP_201_CREATED,
)
def generate_determination_brief(
    incident_id: str,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> DeterminationBriefOut:
    """Generate a fresh determination brief from current evidence.

    Append-only: a new brief is stored every time; regenerating after new
    findings or context arrive is the expected workflow. The brief is
    decision support for the committee — never a legal conclusion.
    """
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)
    result = build_determination_brief(db, incident)
    brief = DeterminationBrief(
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        recommendation=result.recommendation,
        confidence=result.confidence,
        summary=result.summary,
        factors=result.factors,
        gaps=result.gaps,
        committee_questions=result.committee_questions,
    )
    db.add(brief)
    db.flush()
    audit(
        db,
        action="determination_brief_generated",
        tenant_id=incident.tenant_id,
        actor_id=actor.id,
        entity="determination_brief",
        entity_id=brief.id,
        details={
            "incident_id": incident.id,
            "recommendation": brief.recommendation,
            "confidence": brief.confidence,
            "factors": len(brief.factors),
            "gaps": len(brief.gaps),
        },
    )
    db.commit()
    db.refresh(brief)
    return brief


@router.get("/{incident_id}/determination-brief", response_model=DeterminationBriefOut)
def get_determination_brief(
    incident_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DeterminationBriefOut:
    _get_incident_or_404(db, incident_id, actor.tenant_id)
    brief = db.scalar(
        select(DeterminationBrief)
        .where(DeterminationBrief.incident_id == incident_id)
        .order_by(DeterminationBrief.created_at.desc())
        .limit(1)
    )
    if brief is None or brief.tenant_id != actor.tenant_id:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "No determination brief generated yet for this incident.",
        )
    return brief


def _latest_brief(db: Session, incident: Incident) -> DeterminationBrief | None:
    return db.scalar(
        select(DeterminationBrief)
        .where(
            DeterminationBrief.tenant_id == incident.tenant_id,
            DeterminationBrief.incident_id == incident.id,
        )
        .order_by(DeterminationBrief.created_at.desc())
        .limit(1)
    )


def _memo_out(memo: DeterminationMemo, brief: DeterminationBrief) -> DeterminationMemoOut:
    return DeterminationMemoOut(
        id=memo.id,
        incident_id=memo.incident_id,
        version=memo.version,
        decision=memo.decision,
        rationale=memo.rationale,
        attendees=memo.attendees or [],
        brief=DeterminationBriefOut.model_validate(brief),
        decided_at=memo.decided_at,
        created_at=memo.created_at,
    )


@router.post(
    "/{incident_id}/determination-memo",
    response_model=DeterminationMemoOut,
    status_code=status.HTTP_201_CREATED,
)
def record_determination_memo(
    incident_id: str,
    payload: DeterminationMemoCreate,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> DeterminationMemoOut:
    """Record the committee's formal determination.

    Append-only: a re-determination stores a new version; earlier memos
    remain on the trail. A memo must reference an existing brief (the
    evidence basis). A "material" decision starts the 4-business-day clock
    if it has not started — the original clock start is immutable; later
    memo versions document the re-determination but never move the clock.
    """
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)
    brief = _latest_brief(db, incident)
    if brief is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Generate a determination brief before recording the committee's "
            "decision — the memo must reference the evidence basis.",
        )

    decided_at = payload.decided_at
    if decided_at is None:
        decided_at = datetime.now(timezone.utc)
    elif decided_at.tzinfo is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "decided_at must include a timezone",
        )

    attendees: list[dict] = []
    if payload.attendee_ids:
        members = list(
            db.scalars(
                select(DisclosureCommitteeMember).where(
                    DisclosureCommitteeMember.tenant_id == incident.tenant_id,
                    DisclosureCommitteeMember.id.in_(payload.attendee_ids),
                )
            ).all()
        )
        found = {m.id for m in members}
        missing = [mid for mid in payload.attendee_ids if mid not in found]
        if missing:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Committee member not found: " + ", ".join(missing),
            )
        attendees = [{"name": m.name, "role": m.role} for m in members]

    last_version = db.scalar(
        select(func.max(DeterminationMemo.version)).where(
            DeterminationMemo.incident_id == incident.id
        )
    )
    memo = DeterminationMemo(
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        version=(last_version or 0) + 1,
        decision=payload.decision,
        rationale=payload.rationale,
        attendees=attendees,
        brief_id=brief.id,
        decided_at=decided_at,
    )
    db.add(memo)
    db.flush()

    clock_started = False
    if (
        payload.decision == "material"
        and incident.materiality_determined_at is None
    ):
        incident.materiality_determined_at = decided_at
        clock_started = True
        audit(
            db,
            action="incident_materiality_determined",
            tenant_id=incident.tenant_id,
            actor_id=actor.id,
            entity="incident",
            entity_id=incident.id,
            details={
                "determined_at": decided_at.isoformat(),
                "disclosure_deadline": disclosure_deadline(decided_at).isoformat(),
                "memo_id": memo.id,
                "memo_version": memo.version,
            },
        )

    audit(
        db,
        action="determination_memo_recorded",
        tenant_id=incident.tenant_id,
        actor_id=actor.id,
        entity="determination_memo",
        entity_id=memo.id,
        details={
            "incident_id": incident.id,
            "version": memo.version,
            "decision": memo.decision,
            "brief_id": brief.id,
            "attendees": len(attendees),
            "clock_started": clock_started,
        },
    )
    db.commit()
    db.refresh(memo)
    db.refresh(incident)
    return _memo_out(memo, brief)


def _latest_memo(db: Session, incident: Incident) -> DeterminationMemo | None:
    return db.scalar(
        select(DeterminationMemo)
        .where(
            DeterminationMemo.tenant_id == incident.tenant_id,
            DeterminationMemo.incident_id == incident.id,
        )
        .order_by(DeterminationMemo.version.desc())
        .limit(1)
    )


@router.get("/{incident_id}/determination-memo", response_model=DeterminationMemoOut)
def get_determination_memo(
    incident_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DeterminationMemoOut:
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)
    memo = _latest_memo(db, incident)
    if memo is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "No determination memo recorded yet for this incident.",
        )
    return _memo_out(memo, db.get(DeterminationBrief, memo.brief_id))


@router.get("/{incident_id}/determination-memos", response_model=list[DeterminationMemoOut])
def list_determination_memos(
    incident_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DeterminationMemoOut]:
    """Full version history, newest first — the re-determination trail."""
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)
    memos = list(
        db.scalars(
            select(DeterminationMemo)
            .where(
                DeterminationMemo.tenant_id == incident.tenant_id,
                DeterminationMemo.incident_id == incident.id,
            )
            .order_by(DeterminationMemo.version.desc())
        ).all()
    )
    return [_memo_out(m, db.get(DeterminationBrief, m.brief_id)) for m in memos]


@router.get("/{incident_id}/determination-memo/export")
def export_determination_memo(
    incident_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    file_format: str = "pdf",
) -> Response:
    if file_format not in ("pdf", "docx"):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "format must be 'pdf' or 'docx'",
        )
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)
    memo = _latest_memo(db, incident)
    if memo is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "No determination memo recorded yet for this incident.",
        )
    brief = db.get(DeterminationBrief, memo.brief_id)
    org_profile = db.scalar(
        select(OrgProfile).where(OrgProfile.tenant_id == incident.tenant_id)
    )
    memo_data = {
        "organization": org_profile.name if org_profile else None,
        "incident_title": incident.title,
        "incident_description": incident.description,
        "version": memo.version,
        "decision": memo.decision,
        "rationale": memo.rationale,
        "attendees": memo.attendees or [],
        "decided_at": memo.decided_at.isoformat(),
        "materiality_determined_at": (
            incident.materiality_determined_at.isoformat()
            if incident.materiality_determined_at
            else None
        ),
        "disclosure_deadline": (
            disclosure_deadline(incident.materiality_determined_at).isoformat()
            if incident.materiality_determined_at
            else None
        ),
        "brief": {
            "recommendation": brief.recommendation,
            "confidence": brief.confidence,
            "summary": brief.summary,
            "factors": brief.factors,
            "gaps": brief.gaps,
            "committee_questions": brief.committee_questions,
            "created_at": brief.created_at.isoformat(),
        },
    }
    safe_name = incident.title.replace(" ", "-").replace("/", "-")[:60]
    if file_format == "pdf":
        content = render_memo_pdf(memo_data)
        media_type = "application/pdf"
    else:
        content = render_memo_docx(memo_data)
        media_type = (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="materiality-memo-{safe_name}-v{memo.version}.{file_format}"'
            )
        },
    )


@router.delete("/{incident_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_incident(
    incident_id: str,
    actor: User = Depends(require_roles(Role.admin)),
    db: Session = Depends(get_db),
) -> None:
    incident = _get_incident_or_404(db, incident_id, actor.tenant_id)
    audit(
        db,
        action="incident_deleted",
        tenant_id=incident.tenant_id,
        actor_id=actor.id,
        entity="incident",
        entity_id=incident.id,
        details={"title": incident.title},
    )
    db.delete(incident)
    db.commit()
