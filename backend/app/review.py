"""Human-in-the-loop review workflow for risk statements.

Nothing is board-ready without an explicit reviewer approval; every decision
is recorded in review_events and audit_log.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.models import ReviewEvent, RiskStatement, StatementStatus, User
from app.schemas import ReviewRequest, StatementEditRequest

REVIEW_ACTIONS = {"submit", "approve", "request_changes"}

# Roles allowed per action. Analysts can submit their own work for review but
# never approve it.
ACTION_ROLES = {
    "submit": {"admin", "analyst", "reviewer"},
    "approve": {"admin", "reviewer"},
    "request_changes": {"admin", "reviewer"},
    "edit": {"admin", "analyst", "reviewer"},
}

# Statuses each action may be applied to, and the resulting status.
TRANSITIONS = {
    "submit": {
        StatementStatus.draft: StatementStatus.in_review,
        StatementStatus.changes_requested: StatementStatus.in_review,
    },
    "approve": {
        StatementStatus.draft: StatementStatus.approved,
        StatementStatus.in_review: StatementStatus.approved,
        StatementStatus.changes_requested: StatementStatus.approved,
    },
    "request_changes": {
        StatementStatus.draft: StatementStatus.changes_requested,
        StatementStatus.in_review: StatementStatus.changes_requested,
        StatementStatus.changes_requested: StatementStatus.changes_requested,
    },
}


class ReviewError(Exception):
    def __init__(self, message: str, status_code: int = 409):
        super().__init__(message)
        self.status_code = status_code


def _unsupported_verdicts(db: Session, statement: RiskStatement) -> list[str]:
    from app.models import VerificationResult, VerificationVerdict

    rows = list(
        db.scalars(
            select(VerificationResult).where(
                VerificationResult.statement_id == statement.id,
                VerificationResult.verdict == VerificationVerdict.unsupported,
            )
        ).all()
    )
    return [r.claim_ref for r in rows]


def _verification_ran(db: Session, statement: RiskStatement) -> bool:
    from app.models import VerificationResult

    count = db.scalar(
        select(VerificationResult.id).where(
            VerificationResult.statement_id == statement.id
        ).limit(1)
    )
    return count is not None


def submit_review(
    db: Session,
    statement: RiskStatement,
    actor: User,
    request: ReviewRequest,
) -> RiskStatement:
    action = request.action

    if actor.role.value not in ACTION_ROLES[action]:
        raise ReviewError(
            f"Role '{actor.role.value}' may not {action} a risk statement", 403
        )

    allowed_statuses = TRANSITIONS[action]
    if statement.status not in allowed_statuses:
        raise ReviewError(
            f"Cannot {action} a statement in status "
            f"'{statement.status.value}'"
        )

    if action == "approve":
        if not _verification_ran(db, statement):
            raise ReviewError(
                "Run the verification pass before approving this statement; "
                "no verification results exist", 422
            )
        unsupported = _unsupported_verdicts(db, statement)
        if unsupported and not request.acknowledge_unsupported:
            raise ReviewError(
                f"{len(unsupported)} claim(s) are marked unsupported by the "
                "verification pass "
                f"({', '.join(unsupported[:5])}); approval requires "
                "acknowledge_unsupported=true", 422
            )

    statement.status = allowed_statuses[statement.status]
    if action == "approve":
        statement.reviewer_id = actor.id
        statement.approved_at = datetime.now(timezone.utc)

    db.add(ReviewEvent(
        tenant_id=statement.tenant_id,
        statement_id=statement.id,
        actor_id=actor.id,
        action=action,
        comment=request.comment,
    ))
    db.flush()
    audit(
        db,
        action="statement_reviewed",
        tenant_id=statement.tenant_id,
        entity="risk_statement",
        entity_id=statement.id,
        details={
            "review_action": action,
            "new_status": statement.status.value,
            "reviewer_id": actor.id,
            "comment": request.comment[:500],
        },
    )
    db.commit()
    return statement


def review_events(db: Session, statement: RiskStatement) -> list[ReviewEvent]:
    return list(
        db.scalars(
            select(ReviewEvent)
            .where(ReviewEvent.statement_id == statement.id)
            .order_by(ReviewEvent.created_at, ReviewEvent.id)
        ).all()
    )


def edit_statement(
    db: Session,
    statement: RiskStatement,
    actor: User,
    request: StatementEditRequest,
) -> RiskStatement:
    """Creates a new append-only version with the requested changes.

    Draft/in-review/changes-requested predecessors are retired; approved
    versions are preserved so the board view keeps showing them until the
    edited version is re-approved. The new version starts as draft with no
    verification results, so it must be re-verified before approval.
    """
    if actor.role.value not in ACTION_ROLES["edit"]:
        raise ReviewError(
            f"Role '{actor.role.value}' may not edit a risk statement", 403
        )
    if statement.status == StatementStatus.retired:
        raise ReviewError("Cannot edit a retired statement")

    new_title = statement.title if request.title is None else request.title
    new_likelihood = (
        statement.likelihood_level
        if request.likelihood_level is None
        else request.likelihood_level
    )
    new_confidence = (
        statement.confidence if request.confidence is None else request.confidence
    )
    content = dict(statement.content or {})
    if request.title is not None:
        content["title"] = request.title
    if request.what_could_happen is not None:
        content["what_could_happen"] = request.what_could_happen
    if request.business_function_affected is not None:
        content["business_function_affected"] = request.business_function_affected
    if request.likelihood_level is not None:
        likelihood = dict(content.get("likelihood") or {})
        likelihood["level"] = request.likelihood_level
        content["likelihood"] = likelihood
    if request.confidence is not None:
        content["confidence"] = request.confidence
    impact = dict(content.get("impact") or {})
    if request.impact_qualitative is not None:
        impact["qualitative"] = request.impact_qualitative
    if request.regulatory_exposure is not None:
        impact["regulatory_exposure"] = (
            request.regulatory_exposure or None
        )
    if request.financial_range is not None:
        impact["financial_range"] = request.financial_range.model_dump()
    content["impact"] = impact

    previous = list(
        db.scalars(
            select(RiskStatement).where(
                RiskStatement.tenant_id == statement.tenant_id,
                RiskStatement.statement_key == statement.statement_key,
            )
        ).all()
    )
    for s in previous:
        if s.status in (
            StatementStatus.draft,
            StatementStatus.in_review,
            StatementStatus.changes_requested,
        ):
            s.status = StatementStatus.retired
    db.flush()

    new = RiskStatement(
        tenant_id=statement.tenant_id,
        project_id=statement.project_id,
        group_id=statement.group_id,
        statement_key=statement.statement_key,
        version=max(s.version for s in previous) + 1,
        title=new_title,
        status=StatementStatus.draft,
        likelihood_level=new_likelihood,
        confidence=new_confidence,
        content=content,
        source_finding_ids=statement.source_finding_ids,
        missing_context=statement.missing_context,
        statement_schema_version=statement.statement_schema_version,
    )
    db.add(new)
    db.flush()
    db.add(ReviewEvent(
        tenant_id=new.tenant_id,
        statement_id=new.id,
        actor_id=actor.id,
        action="edit",
        comment=request.comment,
    ))
    db.flush()
    audit(
        db,
        action="risk_statement_edited",
        tenant_id=statement.tenant_id,
        entity="risk_statement",
        entity_id=new.id,
        details={
            "statement_key": new.statement_key,
            "from_version": statement.version,
            "to_version": new.version,
            "edited_by": actor.id,
            "comment": request.comment[:500],
        },
    )
    db.commit()
    return new
