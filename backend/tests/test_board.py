from fastapi import status

import pytest

from app.board import build_board_summary
from app.board_pack import render_docx, render_pdf
from app.models import (
    Finding,
    Project,
    RiskStatement,
    StatementStatus,
    VerificationResult,
    VerificationVerdict,
)
from app.review import submit_review
from app.schemas import ReviewRequest
from tests.conftest import auth_header

TITLE_A = "Customer data breach via payment API"
TITLE_B = "Weak encryption on legacy VPN"


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Pentest Q3")
    session.add(project)
    session.commit()
    return project


def make_statement(
    session, project, key, title, status=StatementStatus.draft, likelihood="high",
    financial=None, finding_ids=None,
):
    statement = RiskStatement(
        tenant_id=project.tenant_id,
        project_id=project.id,
        statement_key=key,
        version=1,
        title=title,
        status=status,
        likelihood_level=likelihood,
        confidence="low",
        content={
            "title": title,
            "what_could_happen": f"{title} could disrupt operations.",
            "likelihood": {"level": likelihood, "rationale": "Remote exploit."},
            "impact": {
                "qualitative": "Serious business impact.",
                "financial_range": financial,
                "regulatory_exposure": None,
            },
            "decision_options": [
                {"option": o, "cost": "n/a", "effort": "low",
                 "timeline": "now", "residual_risk": "retained"}
                for o in ("accept", "mitigate", "transfer", "avoid")
            ],
            "assumptions": ["one incident per year"],
        },
        source_finding_ids=finding_ids or [],
        missing_context=["Missing business context: processes."],
    )
    session.add(statement)
    session.commit()
    return statement


def make_finding(session, project, title, filename="report.pdf", page=4):
    finding = Finding(
        tenant_id=project.tenant_id,
        document_id="d1",
        project_id=project.id,
        title=title,
        affected_asset="api.payments.example.com",
        severity_stated="Critical",
        source_ref={"filename": filename, "pages": [page], "sections": []},
    )
    session.add(finding)
    session.commit()
    return finding


def approve(session, statement, reviewer):
    session.add(VerificationResult(
        tenant_id=statement.tenant_id,
        statement_id=statement.id,
        claim_ref="c1",
        verdict=VerificationVerdict.supported,
        explanation="Backed.",
        finding_refs=[],
    ))
    session.commit()
    return submit_review(
        session, statement, reviewer, ReviewRequest(action="approve")
    )


def test_board_summary_excludes_pending_and_counts_them(
    session, tenant_a, users, project
):
    approved = make_statement(session, project, "finding-f1", TITLE_A)
    approve(session, approved, users["reviewer"])
    make_statement(session, project, "finding-f2", TITLE_B,
                   status=StatementStatus.in_review)

    summary = build_board_summary(session, project)

    assert summary["board_ready"] is True
    assert summary["counts"]["statements_approved"] == 1
    assert summary["counts"]["statements_pending"] == 1
    assert [r["title"] for r in summary["risks"]] == [TITLE_A]
    assert summary["risks"][0]["approved_by"] == users["reviewer"].full_name


def test_board_summary_not_ready_without_approval(session, tenant_a, project):
    make_statement(session, project, "finding-f1", TITLE_A)

    summary = build_board_summary(session, project)

    assert summary["board_ready"] is False
    assert summary["risks"] == []
    assert summary["counts"]["statements_pending"] == 1


def test_board_summary_ranks_by_likelihood_and_range(session, tenant_a, users, project):
    low = make_statement(session, project, "finding-f1", TITLE_A, likelihood="low",
                         financial={"low": 1, "likely": 2, "high": 100,
                                    "confidence": "low", "assumptions": []})
    high = make_statement(session, project, "finding-f2", TITLE_B, likelihood="high")
    approve(session, low, users["reviewer"])
    approve(session, high, users["reviewer"])

    summary = build_board_summary(session, project)

    assert [r["title"] for r in summary["risks"]] == [TITLE_B, TITLE_A]


def test_board_summary_includes_source_refs_and_verification(
    session, tenant_a, users, project
):
    finding = make_finding(session, project, "SQL Injection")
    statement = make_statement(
        session, project, f"finding-{finding.id}", TITLE_A,
        finding_ids=[finding.id],
    )
    approve(session, statement, users["reviewer"])

    summary = build_board_summary(session, project)

    risk = summary["risks"][0]
    assert risk["source_findings"][0]["filename"] == "report.pdf"
    assert risk["source_findings"][0]["pages"] == [4]
    assert risk["verification"] == {
        "supported": 1, "unsupported": 0, "insufficient": 0, "claims": 1,
    }
    assert risk["financial_range"] is None


def test_board_summary_api(client, tokens, project, session, users):
    statement = make_statement(session, project, "finding-f1", TITLE_A)
    approve(session, statement, users["reviewer"])

    response = client.get(
        f"/api/projects/{project.id}/board-summary",
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["board_ready"] is True
    assert body["counts"]["statements_approved"] == 1
    assert body["risks"][0]["title"] == TITLE_A


def test_board_summary_other_tenant_404(client, tokens, project):
    response = client.get(
        f"/api/projects/{project.id}/board-summary",
        headers=auth_header(tokens["admin_b"]),
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


def test_timeline_accumulates_count_and_exposure(
    session, tenant_a, users, project
):
    from datetime import datetime, timezone

    first = make_statement(
        session, project, "finding-f1", TITLE_A,
        financial={"low": 100_000, "likely": 250_000, "high": 500_000,
                   "confidence": "low", "assumptions": []},
    )
    approve(session, first, users["reviewer"])
    first.approved_at = datetime(2026, 1, 15, tzinfo=timezone.utc)
    session.commit()

    second = make_statement(session, project, "finding-f2", TITLE_B)
    approve(session, second, users["reviewer"])
    second.approved_at = datetime(2026, 3, 2, tzinfo=timezone.utc)
    session.commit()

    summary = build_board_summary(session, project)
    timeline = summary["timeline"]

    assert [e["title"] for e in timeline] == [TITLE_A, TITLE_B]
    assert timeline[0]["cumulative"] == {
        "count": 1, "quantified": 1,
        "low": 100_000, "likely": 250_000, "high": 500_000,
    }
    # second statement has no financial range: totals unchanged, count grows
    assert timeline[1]["cumulative"] == {
        "count": 2, "quantified": 1,
        "low": 100_000, "likely": 250_000, "high": 500_000,
    }
    assert timeline[0]["date"].startswith("2026-01-15")
    assert timeline[1]["date"].startswith("2026-03-02")


def test_timeline_collapses_versions_to_latest(
    session, tenant_a, users, project
):
    from datetime import datetime, timezone

    from app.review import edit_statement
    from app.schemas import StatementEditRequest

    first = make_statement(
        session, project, "finding-f1", TITLE_A,
        financial={"low": 100_000, "likely": 250_000, "high": 500_000,
                   "confidence": "low", "assumptions": []},
    )
    approve(session, first, users["reviewer"])
    first.approved_at = datetime(2026, 1, 10, tzinfo=timezone.utc)
    session.commit()

    second = edit_statement(
        session, first, users["reviewer"],
        StatementEditRequest(title="Refined title", likelihood_level="low"),
    )
    approve(session, second, users["reviewer"])

    summary = build_board_summary(session, project)
    timeline = summary["timeline"]

    assert len(timeline) == 1
    assert timeline[0]["title"] == "Refined title"
    assert timeline[0]["likelihood_level"] == "low"
    # the register's history starts at the first approval date
    assert timeline[0]["date"].startswith("2026-01-10")


def test_timeline_empty_without_approvals(session, tenant_a, project):
    make_statement(session, project, "finding-f1", TITLE_A,
                   status=StatementStatus.in_review)

    summary = build_board_summary(session, project)
    assert summary["timeline"] == []


def test_board_pack_pdf_renders_approved_risk_with_sources(
    session, tenant_a, users, project
):
    finding = make_finding(session, project, "SQL Injection")
    statement = make_statement(
        session, project, f"finding-{finding.id}", TITLE_A,
        finding_ids=[finding.id],
        financial={"low": 100_000, "likely": 250_000, "high": 500_000,
                   "confidence": "low", "assumptions": ["one per year"]},
    )
    approve(session, statement, users["reviewer"])
    summary = build_board_summary(session, project)

    content = render_pdf(summary)

    assert content[:4] == b"%PDF"
    assert len(content) > 1000


def test_board_pack_docx_renders(session, tenant_a, users, project):
    finding = make_finding(session, project, "SQL Injection")
    statement = make_statement(
        session, project, f"finding-{finding.id}", TITLE_A, finding_ids=[finding.id]
    )
    approve(session, statement, users["reviewer"])
    summary = build_board_summary(session, project)

    content = render_docx(summary)

    assert content[:2] == b"PK"  # docx is a zip
    assert len(content) > 5000


def test_board_pack_api_blocks_without_approval(client, tokens, project, session):
    make_statement(session, project, "finding-f1", TITLE_A)

    response = client.get(
        f"/api/projects/{project.id}/board-pack",
        params={"file_format": "pdf"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_409_CONFLICT
    assert "approve" in response.json()["detail"]


def test_board_pack_api_returns_pdf(client, tokens, project, session, users):
    finding = make_finding(session, project, "SQL Injection")
    statement = make_statement(
        session, project, f"finding-{finding.id}", TITLE_A, finding_ids=[finding.id]
    )
    approve(session, statement, users["reviewer"])

    response = client.get(
        f"/api/projects/{project.id}/board-pack",
        params={"file_format": "pdf"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.headers["content-type"].startswith("application/pdf")
    assert response.content[:4] == b"%PDF"
    assert "attachment" in response.headers["content-disposition"]


def test_board_pack_api_returns_docx(client, tokens, project, session, users):
    finding = make_finding(session, project, "SQL Injection")
    statement = make_statement(
        session, project, f"finding-{finding.id}", TITLE_A, finding_ids=[finding.id]
    )
    approve(session, statement, users["reviewer"])

    response = client.get(
        f"/api/projects/{project.id}/board-pack",
        params={"file_format": "docx"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    assert "wordprocessingml" in response.headers["content-type"]
    assert response.content[:2] == b"PK"


def test_board_pack_api_rejects_unknown_format(client, tokens, project):
    response = client.get(
        f"/api/projects/{project.id}/board-pack",
        params={"file_format": "xlsx"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
