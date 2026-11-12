from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.models import Finding, User
from app.schemas import FindingOut

router = APIRouter(prefix="/api/findings", tags=["findings"])


def _get_finding_or_404(db: Session, finding_id: str, tenant_id: str) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None or finding.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    return finding


@router.get("", response_model=list[FindingOut])
def list_findings(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    project_id: str | None = None,
    document_id: str | None = None,
) -> list[Finding]:
    query = select(Finding).where(Finding.tenant_id == actor.tenant_id)
    if project_id is not None:
        query = query.where(Finding.project_id == project_id)
    if document_id is not None:
        query = query.where(Finding.document_id == document_id)
    return list(db.scalars(query.order_by(Finding.created_at)).all())


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(
    finding_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Finding:
    return _get_finding_or_404(db, finding_id, actor.tenant_id)
