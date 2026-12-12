"""Incident intake API: the disclosure-clock workflow.

An incident owns an IR workspace project (IR report upload, findings,
context matching). The 4-business-day clock starts when materiality is
determined — that timestamp is immutable once set.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.business_days import disclosure_deadline
from app.db import get_db
from app.deps import get_current_user, require_roles
from app.materiality import build_determination_brief
from app.models import DeterminationBrief, Incident, IncidentStatus, Project, Role, User
from app.schemas import (
    DeterminationBriefOut,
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
