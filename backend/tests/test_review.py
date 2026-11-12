import pytest
from fastapi import status
from sqlalchemy import select

from app.models import (
    AuditLog,
    ReviewEvent,
    RiskStatement,
    StatementStatus,
    VerificationResult,
    VerificationVerdict,
)
from app.review import ReviewError, submit_review
from app.schemas import ReviewRequest
from tests.conftest import auth_header


@pytest.fixture
def statement(session, tenant_a, users):
    project_id = "p1"
    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id=project_id,
        statement_key="finding-f1",
        version=1,
        title="Payment checkout data breach",
        status=StatementStatus.draft,
        likelihood_level="high",
        confidence="low",
        content={"title": "Payment checkout data breach"},
        source_finding_ids=["f1"],
    )
    session.add(statement)
    session.commit()
    return statement


def add_verification(session, statement, verdict, claim_ref="c1"):
    result = VerificationResult(
        tenant_id=statement.tenant_id,
        statement_id=statement.id,
        claim_ref=claim_ref,
        verdict=verdict,
        explanation="Explanation.",
        finding_refs=[],
    )
    session.add(result)
    session.commit()
    return result


def review(action, comment="", acknowledge=False):
    return ReviewRequest(
        action=action, comment=comment, acknowledge_unsupported=acknowledge
    )


# --- service-level ---


def test_approve_records_reviewer_and_event(session, statement, users):
    add_verification(session, statement, VerificationVerdict.supported)

    result = submit_review(session, statement, users["reviewer"], review("approve"))

    assert result.status == StatementStatus.approved
    assert result.reviewer_id == users["reviewer"].id
    assert result.approved_at is not None

    events = list(
        session.scalars(
            select(ReviewEvent).where(ReviewEvent.statement_id == statement.id)
        ).all()
    )
    assert len(events) == 1
    assert events[0].action == "approve"
    assert events[0].actor_id == users["reviewer"].id


def test_approval_writes_audit_log(session, statement, users):
    add_verification(session, statement, VerificationVerdict.supported)
    submit_review(session, statement, users["reviewer"], review("approve"))

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.entity_id == statement.id,
            AuditLog.action == "statement_reviewed",
        )
    )
    assert entry is not None
    assert entry.details["review_action"] == "approve"
    assert entry.details["new_status"] == "approved"


def test_submit_moves_draft_to_in_review(session, statement, users):
    result = submit_review(session, statement, users["analyst"], review("submit"))
    assert result.status == StatementStatus.in_review


def test_request_changes_from_in_review(session, statement, users):
    submit_review(session, statement, users["analyst"], review("submit"))
    result = submit_review(
        session, statement, users["reviewer"],
        review("request_changes", comment="Add revenue context"),
    )
    assert result.status == StatementStatus.changes_requested

    events = list(
        session.scalars(
            select(ReviewEvent).where(ReviewEvent.statement_id == statement.id)
        ).all()
    )
    assert [e.action for e in events] == ["submit", "request_changes"]
    assert events[1].comment == "Add revenue context"


def test_analyst_cannot_approve(session, statement, users):
    add_verification(session, statement, VerificationVerdict.supported)
    with pytest.raises(ReviewError) as exc:
        submit_review(session, statement, users["analyst"], review("approve"))
    assert exc.value.status_code == 403


def test_approval_requires_verification_results(session, statement, users):
    with pytest.raises(ReviewError) as exc:
        submit_review(session, statement, users["reviewer"], review("approve"))
    assert exc.value.status_code == 422
    assert "verification" in str(exc.value)


def test_unsupported_verdicts_block_approval_until_acknowledged(
    session, statement, users
):
    add_verification(session, statement, VerificationVerdict.unsupported, "c1")
    add_verification(session, statement, VerificationVerdict.unsupported, "c2")

    with pytest.raises(ReviewError) as exc:
        submit_review(session, statement, users["reviewer"], review("approve"))
    assert exc.value.status_code == 422
    assert "unsupported" in str(exc.value)

    result = submit_review(
        session, statement, users["reviewer"],
        review("approve", comment="Reviewed manually", acknowledge=True),
    )
    assert result.status == StatementStatus.approved


def test_cannot_approve_retired_statement(session, statement, users):
    add_verification(session, statement, VerificationVerdict.supported)
    statement.status = StatementStatus.retired
    session.commit()

    with pytest.raises(ReviewError):
        submit_review(session, statement, users["reviewer"], review("approve"))


def test_cannot_review_already_approved_statement(session, statement, users):
    add_verification(session, statement, VerificationVerdict.supported)
    submit_review(session, statement, users["reviewer"], review("approve"))
    with pytest.raises(ReviewError) as exc:
        submit_review(session, statement, users["reviewer"], review("approve"))
    assert exc.value.status_code == 409


# --- API ---


def test_review_endpoint_approves(client, tokens, statement, session):
    add_verification(session, statement, VerificationVerdict.supported)
    response = client.post(
        f"/api/risk-statements/{statement.id}/review",
        json={"action": "approve", "comment": "LGTM"},
        headers=auth_header(tokens["reviewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.json()["status"] == "approved"


def test_review_endpoint_forbidden_for_viewer(client, tokens, statement):
    response = client.post(
        f"/api/risk-statements/{statement.id}/review",
        json={"action": "approve"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN


def test_review_endpoint_blocks_analyst_approval(client, tokens, statement, session):
    add_verification(session, statement, VerificationVerdict.supported)
    response = client.post(
        f"/api/risk-statements/{statement.id}/review",
        json={"action": "approve"},
        headers=auth_header(tokens["analyst"]),
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert "may not approve" in response.json()["detail"]


def test_review_endpoint_unsupported_requires_acknowledgement(
    client, tokens, statement, session
):
    add_verification(session, statement, VerificationVerdict.unsupported)
    response = client.post(
        f"/api/risk-statements/{statement.id}/review",
        json={"action": "approve"},
        headers=auth_header(tokens["reviewer"]),
    )
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

    response = client.post(
        f"/api/risk-statements/{statement.id}/review",
        json={"action": "approve", "acknowledge_unsupported": True},
        headers=auth_header(tokens["reviewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.json()["status"] == "approved"


def test_review_endpoint_of_other_tenant_404(client, tokens, statement):
    response = client.post(
        f"/api/risk-statements/{statement.id}/review",
        json={"action": "approve"},
        headers=auth_header(tokens["admin_b"]),
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


def test_review_events_endpoint(client, tokens, statement, users, session):
    add_verification(session, statement, VerificationVerdict.supported)
    submit_review(
        session, statement, users["analyst"],
        review("submit", comment="Ready for review"),
    )
    submit_review(session, statement, users["reviewer"], review("approve"))

    response = client.get(
        f"/api/risk-statements/{statement.id}/review-events",
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    events = response.json()
    assert [e["action"] for e in events] == ["submit", "approve"]
    assert events[0]["comment"] == "Ready for review"


def test_regenerate_retires_changes_requested(session, tenant_a):
    from app.models import Finding, Project
    from app.translate import run_translation
    from tests.fakes import FakeLlm
    from tests.test_translate import make_finding, statement_payload

    project = Project(tenant_id=tenant_a.id, name="Pentest Q4")
    session.add(project)
    session.commit()
    finding = make_finding(session, project, "SQL Injection", "mail.example.com")
    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id=project.id,
        statement_key=f"finding-{finding.id}",
        version=1,
        title="Draft",
        status=StatementStatus.changes_requested,
        source_finding_ids=[finding.id],
    )
    session.add(statement)
    session.commit()

    new_statements = run_translation(
        session, project, client=FakeLlm([statement_payload()])
    )
    session.refresh(statement)
    assert statement.status == StatementStatus.retired
    assert new_statements[0].version == 2
