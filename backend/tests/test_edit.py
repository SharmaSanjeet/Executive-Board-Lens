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
from app.review import ReviewError, edit_statement, submit_review
from app.schemas import ReviewRequest, StatementEditRequest
from tests.conftest import auth_header


@pytest.fixture
def statement(session, tenant_a):
    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id="p1",
        statement_key="finding-f1",
        version=1,
        title="Payment checkout data breach",
        status=StatementStatus.draft,
        likelihood_level="high",
        confidence="low",
        content={
            "title": "Payment checkout data breach",
            "what_could_happen": "Card data exfiltrated",
            "business_function_affected": "Payments",
            "likelihood": {"level": "high", "rationale": "Internet-facing"},
            "impact": {
                "qualitative": "Severe",
                "financial_range": None,
                "regulatory_exposure": None,
            },
        },
        source_finding_ids=["f1"],
    )
    session.add(statement)
    session.commit()
    return statement


def edit(**kwargs):
    return StatementEditRequest(**kwargs)


def versions(session, tenant_a, key="finding-f1"):
    return list(
        session.scalars(
            select(RiskStatement).where(
                RiskStatement.tenant_id == tenant_a.id,
                RiskStatement.statement_key == key,
            )
        ).all()
    )


# --- service-level ---


def test_edit_creates_new_draft_version_and_retires_old(
    session, tenant_a, statement, users
):
    new = edit_statement(
        session, statement, users["analyst"],
        edit(title="Refined title", what_could_happen="Updated scenario"),
    )

    rows = versions(session, tenant_a)
    assert len(rows) == 2
    assert new.version == 2
    assert new.status == StatementStatus.draft
    assert new.title == "Refined title"
    assert new.content["what_could_happen"] == "Updated scenario"
    assert new.content["title"] == "Refined title"
    session.refresh(statement)
    assert statement.status == StatementStatus.retired
    # the original record is untouched
    assert statement.title == "Payment checkout data breach"
    assert statement.content["what_could_happen"] == "Card data exfiltrated"


def test_edit_updates_denormalized_columns(session, tenant_a, statement, users):
    new = edit_statement(
        session, statement, users["reviewer"],
        edit(likelihood_level="low", confidence="medium"),
    )
    assert new.likelihood_level == "low"
    assert new.confidence == "medium"
    assert new.content["likelihood"]["level"] == "low"
    assert new.content["confidence"] == "medium"
    # untouched nested fields survive
    assert new.content["likelihood"]["rationale"] == "Internet-facing"


def test_edit_financial_range(session, statement, users):
    new = edit_statement(
        session, statement, users["reviewer"],
        edit(financial_range={
            "low": 100_000, "likely": 500_000, "high": 900_000,
            "confidence": "high",
        }),
    )
    assert new.content["impact"]["financial_range"] == {
        "low": 100_000, "likely": 500_000, "high": 900_000,
        "confidence": "high",
    }
    assert new.content["impact"]["qualitative"] == "Severe"


def test_edit_clears_regulatory_exposure_with_empty_string(
    session, statement, users
):
    statement.content["impact"]["regulatory_exposure"] = "GDPR fine exposure"
    session.commit()
    new = edit_statement(
        session, statement, users["reviewer"],
        edit(regulatory_exposure=""),
    )
    assert new.content["impact"]["regulatory_exposure"] is None


def test_edit_preserves_approved_version(session, statement, users):
    session.add(VerificationResult(
        tenant_id=statement.tenant_id,
        statement_id=statement.id,
        claim_ref="c1",
        verdict=VerificationVerdict.supported,
        explanation="ok",
        finding_refs=[],
    ))
    session.commit()
    submit_review(session, statement, users["reviewer"], ReviewRequest(action="approve"))

    new = edit_statement(
        session, statement, users["reviewer"],
        edit(title="Approved then refined"),
    )

    session.refresh(statement)
    assert statement.status == StatementStatus.approved
    assert statement.title == "Payment checkout data breach"
    assert new.version == 2
    assert new.status == StatementStatus.draft


def test_edit_records_review_event_and_audit(session, tenant_a, statement, users):
    new = edit_statement(
        session, statement, users["analyst"],
        edit(title="New title", comment="Tightened wording"),
    )

    events = list(
        session.scalars(
            select(ReviewEvent).where(ReviewEvent.statement_id == new.id)
        ).all()
    )
    assert [e.action for e in events] == ["edit"]
    assert events[0].comment == "Tightened wording"
    assert events[0].actor_id == users["analyst"].id

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.entity_id == new.id,
            AuditLog.action == "risk_statement_edited",
        )
    )
    assert entry is not None
    assert entry.details["from_version"] == 1
    assert entry.details["to_version"] == 2


def test_viewer_cannot_edit(session, statement, users):
    with pytest.raises(ReviewError) as exc:
        edit_statement(session, statement, users["viewer"], edit(title="x"))
    assert exc.value.status_code == 403


def test_cannot_edit_retired(session, statement, users):
    statement.status = StatementStatus.retired
    session.commit()
    with pytest.raises(ReviewError) as exc:
        edit_statement(session, statement, users["admin"], edit(title="x"))
    assert "retired" in str(exc.value)


def test_edit_twice_versions_increment(session, tenant_a, statement, users):
    first = edit_statement(session, statement, users["analyst"], edit(title="v2"))
    second = edit_statement(session, first, users["analyst"], edit(title="v3"))
    assert second.version == 3
    assert len(versions(session, tenant_a)) == 3


# --- API ---


def test_patch_endpoint_edits(client, tokens, statement, session):
    response = client.patch(
        f"/api/risk-statements/{statement.id}",
        json={"title": "API edit", "likelihood_level": "low"},
        headers=auth_header(tokens["analyst"]),
    )
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["version"] == 2
    assert body["title"] == "API edit"
    assert body["likelihood_level"] == "low"
    assert body["status"] == "draft"


def test_patch_endpoint_forbidden_for_viewer(client, tokens, statement):
    response = client.patch(
        f"/api/risk-statements/{statement.id}",
        json={"title": "x"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN


def test_patch_endpoint_other_tenant_404(client, tokens, statement):
    response = client.patch(
        f"/api/risk-statements/{statement.id}",
        json={"title": "x"},
        headers=auth_header(tokens["admin_b"]),
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


def test_patch_endpoint_rejects_invalid_likelihood(client, tokens, statement):
    response = client.patch(
        f"/api/risk-statements/{statement.id}",
        json={"likelihood_level": "maybe"},
        headers=auth_header(tokens["admin"]),
    )
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
