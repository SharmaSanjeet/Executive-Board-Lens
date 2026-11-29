from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import get_current_user, require_roles
from app.models import (
    Document,
    Finding,
    FindingGroup,
    Project,
    RawExtractItem,
    ReviewEvent,
    RiskStatement,
    Role,
    User,
    VerificationResult,
)
from app.schemas import ProjectCreate, ProjectOut

router = APIRouter(prefix="/api/projects", tags=["projects"])


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    actor: User = Depends(require_roles(Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
) -> Project:
    project = Project(
        tenant_id=actor.tenant_id,
        name=payload.name,
        description=payload.description,
        created_by=actor.id,
    )
    db.add(project)
    db.flush()
    audit(
        db,
        action="project_created",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="project",
        entity_id=project.id,
        details={"name": project.name},
    )
    db.commit()
    db.refresh(project)
    return project


@router.get("", response_model=list[ProjectOut])
def list_projects(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Project]:
    return list(
        db.scalars(
            select(Project).where(Project.tenant_id == actor.tenant_id)
        ).all()
    )


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: str,
    actor: User = Depends(require_roles(Role.admin)),
    db: Session = Depends(get_db),
) -> None:
    project = db.get(Project, project_id)
    if project is None or project.tenant_id != actor.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")

    statement_ids = list(
        db.scalars(
            select(RiskStatement.id).where(
                RiskStatement.project_id == project.id
            )
        ).all()
    )
    document_ids = list(
        db.scalars(
            select(Document.id).where(Document.project_id == project.id)
        ).all()
    )

    if statement_ids:
        db.query(VerificationResult).filter(
            VerificationResult.statement_id.in_(statement_ids)
        ).delete(synchronize_session=False)
        db.query(ReviewEvent).filter(
            ReviewEvent.statement_id.in_(statement_ids)
        ).delete(synchronize_session=False)
    db.query(RiskStatement).filter(
        RiskStatement.project_id == project.id
    ).delete(synchronize_session=False)
    db.query(FindingGroup).filter(
        FindingGroup.project_id == project.id
    ).delete(synchronize_session=False)
    db.query(Finding).filter(
        Finding.project_id == project.id
    ).delete(synchronize_session=False)
    if document_ids:
        db.query(RawExtractItem).filter(
            RawExtractItem.document_id.in_(document_ids)
        ).delete(synchronize_session=False)
    db.query(Document).filter(
        Document.project_id == project.id
    ).delete(synchronize_session=False)

    audit(
        db,
        action="project_deleted",
        tenant_id=project.tenant_id,
        actor_id=actor.id,
        entity="project",
        entity_id=project.id,
        details={
            "name": project.name,
            "documents_deleted": len(document_ids),
            "statements_deleted": len(statement_ids),
        },
    )
    db.delete(project)
    db.commit()
