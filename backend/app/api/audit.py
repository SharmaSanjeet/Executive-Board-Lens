"""Audit-committee dashboard API: read-only disclosure oversight."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.dashboard import build_audit_dashboard
from app.db import get_db
from app.deps import get_current_user
from app.models import User

router = APIRouter(prefix="/api/audit-committee", tags=["audit-committee"])


@router.get("/dashboard")
def audit_dashboard(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Every incident, its disclosure clock, and the 8-K readiness
    checklist — the one screen the audit committee oversees from."""
    return build_audit_dashboard(db, actor.tenant_id)
