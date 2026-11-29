from __future__ import annotations

import hashlib

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import require_roles
from app.ingest import _save_findings
from app.jira import JiraError, jira_search, map_issue
from app.models import Document, DocumentStatus, IntegrationSetting, Project, Role, User
from app.schemas import DocumentOut

router = APIRouter(prefix="/api/integrations", tags=["integrations"])

JIRA_KIND = "jira_cloud"
WRITE_ROLES = (Role.admin, Role.analyst)


class JiraSettingsRequest(BaseModel):
    site: str = Field(min_length=1, max_length=255)
    email: str = Field(min_length=3, max_length=255)
    token: str = Field(min_length=8, max_length=512)


class JiraImportRequest(BaseModel):
    project_id: str
    jql: str = Field(min_length=1, max_length=2000)
    max_results: int = Field(default=100, ge=1, le=500)


def _get_settings(db: Session, tenant_id: str) -> IntegrationSetting | None:
    return db.scalar(
        select(IntegrationSetting).where(
            IntegrationSetting.tenant_id == tenant_id,
            IntegrationSetting.kind == JIRA_KIND,
        )
    )


@router.get("/jira")
def get_jira_settings(
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    settings = _get_settings(db, actor.tenant_id)
    if settings is None:
        return {"site": "", "email": "", "token_set": False}
    config = settings.config or {}
    return {
        "site": config.get("site", ""),
        "email": config.get("email", ""),
        "token_set": bool(config.get("token")),
    }


@router.put("/jira")
def set_jira_settings(
    payload: JiraSettingsRequest,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    settings = _get_settings(db, actor.tenant_id)
    if settings is None:
        settings = IntegrationSetting(
            tenant_id=actor.tenant_id, kind=JIRA_KIND, config={}
        )
        db.add(settings)
    settings.config = {
        "site": payload.site.strip(),
        "email": payload.email.strip(),
        "token": payload.token.strip(),
    }
    db.flush()
    audit(
        db,
        action="jira_settings_updated",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="integration_setting",
        entity_id=settings.id,
        details={"site": settings.config["site"], "email": settings.config["email"]},
    )
    db.commit()
    return {"site": settings.config["site"], "email": settings.config["email"], "token_set": True}


@router.post("/jira/import", response_model=DocumentOut)
def import_from_jira(
    payload: JiraImportRequest,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> Document:
    settings = _get_settings(db, actor.tenant_id)
    if settings is None or not (settings.config or {}).get("token"):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Jira connection is not configured — save the site, email and "
            "API token first",
        )
    project = db.get(Project, payload.project_id)
    if project is None or project.tenant_id != actor.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")

    config = settings.config
    try:
        issues = jira_search(
            config["site"], config["email"], config["token"],
            payload.jql, payload.max_results,
        )
    except JiraError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))

    # deterministic identity for the import: re-running the same JQL
    # refreshes the same document instead of duplicating it
    sha256 = hashlib.sha256(
        f"jira|{config['site']}|{payload.jql}".encode("utf-8")
    ).hexdigest()
    document = db.scalar(
        select(Document).where(
            Document.project_id == project.id, Document.sha256 == sha256
        )
    )
    if document is None:
        document = Document(
            tenant_id=actor.tenant_id,
            project_id=project.id,
            filename=f"Jira: {payload.jql}",
            mime_type="application/jira",
            sha256=sha256,
            storage_path=None,
            uploaded_by=actor.id,
        )
        db.add(document)
        db.flush()

    drafts = [map_issue(issue, config["site"]) for issue in issues]
    findings = _save_findings(db, document, drafts)
    document.status = DocumentStatus.extracted

    audit(
        db,
        action="jira_import",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="document",
        entity_id=document.id,
        details={
            "jql": payload.jql,
            "issues": len(issues),
            "findings": len(findings),
        },
    )
    db.commit()
    db.refresh(document)
    return document
