from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, require_roles
from app.llm import LlmNotConfiguredError, LlmProviderError, LlmValidationError
from app.models import (
    Finding,
    Project,
    RiskStatement,
    Role,
    StatementStatus,
    User,
    VerificationResult,
)
from app.schemas import (
    ReviewEventOut,
    ReviewRequest,
    RiskStatementOut,
    StatementDetailOut,
    StatementEditRequest,
    StatementTraceOut,
    TraceEntryOut,
    VerificationResultOut,
)
from app.review import ReviewError, edit_statement, review_events, submit_review
from app.translate import TranslationError, run_translation
from app.verify import VerificationError, run_verification

router = APIRouter(prefix="/api", tags=["risk-statements"])


def _get_project_or_404(db: Session, project_id: str, tenant_id: str) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


def _get_statement_or_404(
    db: Session, statement_id: str, tenant_id: str
) -> RiskStatement:
    statement = db.get(RiskStatement, statement_id)
    if statement is None or statement.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Risk statement not found")
    return statement


@router.post(
    "/projects/{project_id}/translate", response_model=list[str],
    status_code=status.HTTP_201_CREATED,
)
def translate_project(
    project_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
) -> list[str]:
    project = _get_project_or_404(db, project_id, actor.tenant_id)
    try:
        statements = run_translation(db, project)
    except TranslationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    except LlmNotConfiguredError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
    except LlmValidationError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    except LlmProviderError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    return [s.id for s in statements]


@router.get("/projects/{project_id}/risk-statements", response_model=list[RiskStatementOut])
def list_statements(
    project_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    include_retired: bool = False,
) -> list[RiskStatement]:
    _get_project_or_404(db, project_id, actor.tenant_id)
    query = select(RiskStatement).where(
        RiskStatement.project_id == project_id,
        RiskStatement.tenant_id == actor.tenant_id,
    )
    if not include_retired:
        query = query.where(RiskStatement.status != StatementStatus.retired)
    return list(
        db.scalars(
            query.order_by(RiskStatement.statement_key, RiskStatement.version)
        ).all()
    )


@router.get("/risk-statements/{statement_id}", response_model=StatementDetailOut)
def get_statement(
    statement_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    statement = _get_statement_or_404(db, statement_id, actor.tenant_id)
    verification = list(
        db.scalars(
            select(VerificationResult).where(
                VerificationResult.statement_id == statement.id
            ).order_by(VerificationResult.claim_ref)
        ).all()
    )
    return {
        **RiskStatementOut.model_validate(statement).model_dump(),
        "verification": [
            VerificationResultOut.model_validate(v).model_dump() for v in verification
        ],
    }


@router.post(
    "/risk-statements/{statement_id}/verify",
    response_model=list[VerificationResultOut],
)
def verify_statement(
    statement_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst, Role.reviewer)),
    db: Session = Depends(get_db),
) -> list[VerificationResult]:
    statement = _get_statement_or_404(db, statement_id, actor.tenant_id)
    try:
        return run_verification(db, statement)
    except VerificationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    except LlmNotConfiguredError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
    except LlmValidationError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    except LlmProviderError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))


@router.patch("/risk-statements/{statement_id}", response_model=RiskStatementOut)
def edit_statement_endpoint(
    statement_id: str,
    payload: StatementEditRequest,
    actor: User = Depends(require_roles(Role.admin, Role.analyst, Role.reviewer)),
    db: Session = Depends(get_db),
) -> RiskStatement:
    statement = _get_statement_or_404(db, statement_id, actor.tenant_id)
    try:
        return edit_statement(db, statement, actor, payload)
    except ReviewError as exc:
        raise HTTPException(exc.status_code, str(exc))


@router.post("/risk-statements/{statement_id}/review", response_model=RiskStatementOut)
def review_statement(
    statement_id: str,
    payload: ReviewRequest,
    actor: User = Depends(require_roles(Role.admin, Role.analyst, Role.reviewer)),
    db: Session = Depends(get_db),
) -> RiskStatement:
    statement = _get_statement_or_404(db, statement_id, actor.tenant_id)
    try:
        return submit_review(db, statement, actor, payload)
    except ReviewError as exc:
        raise HTTPException(exc.status_code, str(exc))


@router.get(
    "/risk-statements/{statement_id}/review-events",
    response_model=list[ReviewEventOut],
)
def list_review_events(
    statement_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list:
    statement = _get_statement_or_404(db, statement_id, actor.tenant_id)
    return review_events(db, statement)


@router.get("/risk-statements/{statement_id}/trace", response_model=StatementTraceOut)
def trace_statement(
    statement_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    statement = _get_statement_or_404(db, statement_id, actor.tenant_id)
    findings = list(
        db.scalars(
            select(Finding).where(
                Finding.tenant_id == actor.tenant_id,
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
        entries.append(
            TraceEntryOut(
                finding_id=f.id,
                title=f.title,
                severity_stated=f.severity_stated,
                affected_asset=f.affected_asset,
                filename=src.get("filename"),
                pages=src.get("pages", []),
                sections=src.get("sections", []),
            )
        )
    return {
        "statement_id": statement.id,
        "statement_key": statement.statement_key,
        "version": statement.version,
        "title": statement.title,
        "source_findings": [e.model_dump() for e in entries],
    }
