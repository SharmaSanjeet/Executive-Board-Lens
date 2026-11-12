import pytest
from fastapi import status

from app.models import (
    Finding,
    FindingGroup,
    GroupStatus,
    GroupType,
    Project,
    RiskStatement,
    VerificationResult,
    VerificationVerdict,
)
from tests.conftest import auth_header


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Pentest Q3")
    session.add(project)
    session.commit()
    return project


@pytest.fixture
def finding(session, project):
    finding = Finding(
        tenant_id=project.tenant_id,
        document_id="d1",
        project_id=project.id,
        title="SQL Injection",
        affected_asset="api.payments.example.com",
        severity_stated="Critical",
        source_ref={"filename": "report.pdf", "pages": [4], "sections": []},
    )
    session.add(finding)
    session.commit()
    return finding


@pytest.fixture
def group(session, project, finding):
    second = Finding(
        tenant_id=project.tenant_id,
        document_id="d1",
        project_id=project.id,
        title="MFA bypass",
        affected_asset="idp.example.com",
        severity_stated="High",
    )
    session.add(second)
    session.flush()
    group = FindingGroup(
        tenant_id=project.tenant_id,
        project_id=project.id,
        finding_ids=[finding.id, second.id],
        group_type=GroupType.attack_path,
        rationale="Chain to takeover",
        combined_severity="Critical",
        status=GroupStatus.proposed,
    )
    session.add(group)
    session.commit()
    return group


@pytest.fixture
def statement(session, project, finding):
    statement = RiskStatement(
        tenant_id=project.tenant_id,
        project_id=project.id,
        statement_key=f"finding-{finding.id}",
        version=1,
        title="Payment checkout data breach",
        status="draft",
        likelihood_level="high",
        confidence="low",
        content={
            "title": "Payment checkout data breach",
            "what_could_happen": "Data extraction and checkout disruption.",
            "likelihood": {"level": "high", "rationale": "Remote exploitation."},
            "impact": {"qualitative": "Data exposure.", "financial_range": None},
            "decision_options": [],
        },
        source_finding_ids=[finding.id],
        missing_context=["Missing business context: processes."],
    )
    session.add(statement)
    session.commit()
    return statement


# --- grouping API ---


def test_propose_groups_endpoint(client, users, tokens, project, group, monkeypatch):
    from app.api import groups as groups_api

    def fake_run_grouping(db, proj, client=None):
        return [group]

    monkeypatch.setattr(groups_api, "run_grouping", fake_run_grouping)
    response = client.post(
        f"/api/projects/{project.id}/group", headers=auth_header(tokens["analyst"])
    )
    assert response.status_code == status.HTTP_201_CREATED
    body = response.json()
    assert len(body) == 1
    assert body[0]["status"] == "proposed"
    assert body[0]["group_type"] == "attack_path"


def test_propose_groups_forbidden_for_viewer(client, tokens, project):
    response = client.post(
        f"/api/projects/{project.id}/group", headers=auth_header(tokens["viewer"])
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN


def test_propose_groups_project_of_other_tenant_404(client, tokens, project):
    response = client.post(
        f"/api/projects/{project.id}/group", headers=auth_header(tokens["admin_b"])
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


def test_list_groups_filters_by_status(client, tokens, project, group):
    response = client.get(
        f"/api/projects/{project.id}/finding-groups",
        params={"group_status": "proposed"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    assert len(response.json()) == 1

    response = client.get(
        f"/api/projects/{project.id}/finding-groups",
        params={"group_status": "confirmed"},
        headers=auth_header(tokens["viewer"]),
    )
    assert response.json() == []


def test_confirm_and_reject_group(client, tokens, group):
    confirm = client.post(
        f"/api/finding-groups/{group.id}/confirm",
        headers=auth_header(tokens["reviewer"]),
    )
    assert confirm.status_code == status.HTTP_200_OK
    assert confirm.json()["status"] == "confirmed"

    reject = client.post(
        f"/api/finding-groups/{group.id}/reject",
        headers=auth_header(tokens["analyst"]),
    )
    assert reject.status_code == status.HTTP_409_CONFLICT  # already confirmed


def test_group_of_other_tenant_404(client, tokens, group):
    response = client.post(
        f"/api/finding-groups/{group.id}/confirm",
        headers=auth_header(tokens["admin_b"]),
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


# --- statements API ---


def test_translate_endpoint(client, tokens, project, statement, monkeypatch):
    from app.api import statements as statements_api

    def fake_run_translation(db, proj, client=None):
        return [statement]

    monkeypatch.setattr(statements_api, "run_translation", fake_run_translation)
    response = client.post(
        f"/api/projects/{project.id}/translate",
        headers=auth_header(tokens["analyst"]),
    )
    assert response.status_code == status.HTTP_201_CREATED
    assert response.json() == [statement.id]


def test_translate_forbidden_for_viewer(client, tokens, project):
    response = client.post(
        f"/api/projects/{project.id}/translate", headers=auth_header(tokens["viewer"])
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN


def test_list_statements_excludes_retired_by_default(
    client, tokens, project, statement, session
):
    retired = RiskStatement(
        tenant_id=project.tenant_id,
        project_id=project.id,
        statement_key=statement.statement_key,
        version=0,
        title="Old draft",
        status="retired",
    )
    session.add(retired)
    session.commit()

    response = client.get(
        f"/api/projects/{project.id}/risk-statements",
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    ids = [s["id"] for s in response.json()]
    assert statement.id in ids
    assert retired.id not in ids

    response = client.get(
        f"/api/projects/{project.id}/risk-statements",
        params={"include_retired": True},
        headers=auth_header(tokens["viewer"]),
    )
    assert retired.id in [s["id"] for s in response.json()]


def test_statement_detail_includes_verification(
    client, tokens, statement, finding, session
):
    session.add(VerificationResult(
        tenant_id=statement.tenant_id,
        statement_id=statement.id,
        claim_ref="c1",
        verdict=VerificationVerdict.supported,
        explanation="Backed by the finding.",
        finding_refs=[finding.id],
    ))
    session.commit()

    response = client.get(
        f"/api/risk-statements/{statement.id}", headers=auth_header(tokens["viewer"])
    )
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["id"] == statement.id
    assert body["missing_context"] == ["Missing business context: processes."]
    assert len(body["verification"]) == 1
    assert body["verification"][0]["verdict"] == "supported"


def test_verify_endpoint(client, tokens, statement, finding, session, monkeypatch):
    from app.api import statements as statements_api

    result = VerificationResult(
        tenant_id=statement.tenant_id,
        statement_id=statement.id,
        claim_ref="c1",
        verdict=VerificationVerdict.supported,
        explanation="Backed.",
        finding_refs=[finding.id],
    )

    def fake_run_verification(db, stmt, client=None):
        session.add(result)
        session.flush()
        return [result]

    monkeypatch.setattr(statements_api, "run_verification", fake_run_verification)
    response = client.post(
        f"/api/risk-statements/{statement.id}/verify",
        headers=auth_header(tokens["reviewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.json()[0]["claim_ref"] == "c1"


def test_verify_forbidden_for_viewer(client, tokens, statement):
    response = client.post(
        f"/api/risk-statements/{statement.id}/verify",
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_403_FORBIDDEN


def test_trace_endpoint_links_findings_with_sources(
    client, tokens, statement, finding
):
    response = client.get(
        f"/api/risk-statements/{statement.id}/trace",
        headers=auth_header(tokens["viewer"]),
    )
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["statement_key"] == statement.statement_key
    assert len(body["source_findings"]) == 1
    entry = body["source_findings"][0]
    assert entry["finding_id"] == finding.id
    assert entry["filename"] == "report.pdf"
    assert entry["pages"] == [4]


def test_statement_of_other_tenant_404(client, tokens, statement):
    response = client.get(
        f"/api/risk-statements/{statement.id}",
        headers=auth_header(tokens["admin_b"]),
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND
