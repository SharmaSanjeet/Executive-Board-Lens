import pytest
from fastapi import status
from sqlalchemy import select

from app.api import integrations as integrations_api
from app.models import AuditLog, Finding, Project
from tests.conftest import auth_header


def make_issue(key, summary, priority, description_text):
    return {
        "key": key,
        "fields": {
            "summary": summary,
            "priority": {"name": priority},
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {"type": "paragraph", "content": [
                        {"type": "text", "text": description_text},
                    ]},
                ],
            },
        },
    }


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Jira project")
    session.add(project)
    session.commit()
    return project


@pytest.fixture
def jira_configured(client, tokens):
    client.put(
        "/api/integrations/jira",
        json={
            "site": "acme.atlassian.net",
            "email": "analyst@acme.com",
            "token": "att-token-0123456789",
        },
        headers=auth_header(tokens["analyst"]),
    )
    return True


def test_jira_settings_roundtrip_and_masked_token(client, tokens):
    empty = client.get("/api/integrations/jira", headers=auth_header(tokens["analyst"]))
    assert empty.status_code == status.HTTP_200_OK
    assert empty.json() == {"site": "", "email": "", "token_set": False}

    put = client.put(
        "/api/integrations/jira",
        json={
            "site": "https://acme.atlassian.net",
            "email": "analyst@acme.com",
            "token": "att-token-0123456789",
        },
        headers=auth_header(tokens["analyst"]),
    )
    assert put.status_code == status.HTTP_200_OK, put.text
    assert put.json() == {
        "site": "https://acme.atlassian.net",
        "email": "analyst@acme.com",
        "token_set": True,
    }

    got = client.get("/api/integrations/jira", headers=auth_header(tokens["admin"]))
    body = got.json()
    assert body["token_set"] is True
    assert "token" not in body


def test_jira_settings_requires_fields(client, tokens):
    resp = client.put(
        "/api/integrations/jira",
        json={"site": "acme.atlassian.net", "email": "a@b.com", "token": "short"},
        headers=auth_header(tokens["admin"]),
    )
    assert resp.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_jira_settings_viewer_forbidden(client, tokens):
    resp = client.get("/api/integrations/jira", headers=auth_header(tokens["viewer"]))
    assert resp.status_code == status.HTTP_403_FORBIDDEN
    resp = client.put(
        "/api/integrations/jira",
        json={"site": "s", "email": "a@b.com", "token": "longenough"},
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_jira_import_without_settings_conflicts(client, tokens, project):
    resp = client.post(
        "/api/integrations/jira/import",
        json={"project_id": project.id, "jql": "project = SEC"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_409_CONFLICT


def test_jira_import_maps_issues_to_findings(
    client, tokens, session, project, jira_configured, monkeypatch
):
    issues = [
        make_issue("SEC-1", "SQL injection in checkout", "Highest", "Injected via the id parameter."),
        make_issue("SEC-2", "Expired TLS certificate", "Low", "Certificate expired 2026-01-01."),
    ]
    monkeypatch.setattr(integrations_api, "jira_search", lambda *a, **k: issues)

    resp = client.post(
        "/api/integrations/jira/import",
        json={"project_id": project.id, "jql": "project = SEC"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_200_OK, resp.text
    doc = resp.json()
    assert doc["status"] == "extracted"
    assert doc["filename"].startswith("Jira: project = SEC")

    findings = list(
        session.scalars(
            select(Finding).where(Finding.document_id == doc["id"])
        ).all()
    )
    assert len(findings) == 2
    by_title = {f.title: f for f in findings}
    assert "SEC-1: SQL injection in checkout" in by_title
    assert by_title["SEC-1: SQL injection in checkout"].severity_stated == "Critical"
    assert by_title["SEC-2: Expired TLS certificate"].severity_stated == "Low"

    first = by_title["SEC-1: SQL injection in checkout"]
    assert first.source_ref["sections"] == ["SEC-1"]
    assert first.source_ref["url"] == "https://acme.atlassian.net/browse/SEC-1"
    assert "Injected via the id parameter" in first.evidence
    assert first.extraction_confidence == "high"

    entry = session.scalar(
        select(AuditLog).where(AuditLog.action == "jira_import")
    )
    assert entry.details["issues"] == 2
    assert entry.details["findings"] == 2


def test_jira_import_is_idempotent_and_refreshes(
    client, tokens, session, project, jira_configured, monkeypatch
):
    issues = [make_issue("SEC-1", "First issue", "High", "One issue")]
    monkeypatch.setattr(integrations_api, "jira_search", lambda *a, **k: issues)
    first = client.post(
        "/api/integrations/jira/import",
        json={"project_id": project.id, "jql": "project = SEC"},
        headers=auth_header(tokens["analyst"]),
    ).json()

    issues.append(make_issue("SEC-2", "Second issue", "Medium", "Two issues"))
    second = client.post(
        "/api/integrations/jira/import",
        json={"project_id": project.id, "jql": "project = SEC"},
        headers=auth_header(tokens["analyst"]),
    ).json()

    # same JQL -> same document, findings replaced not duplicated
    assert second["id"] == first["id"]
    findings = list(
        session.scalars(select(Finding).where(Finding.document_id == first["id"]))
    )
    assert len(findings) == 2


def test_jira_import_jira_error_maps_to_502(
    client, tokens, project, jira_configured, monkeypatch
):
    from app.jira import JiraError

    def boom(*a, **k):
        raise JiraError("Jira rejected the credentials")

    monkeypatch.setattr(integrations_api, "jira_search", boom)
    resp = client.post(
        "/api/integrations/jira/import",
        json={"project_id": project.id, "jql": "project = SEC"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_502_BAD_GATEWAY
    assert "credentials" in resp.json()["detail"]


def test_jira_import_project_of_other_tenant_404(
    client, tokens, session, tenant_b, jira_configured, monkeypatch
):
    other = Project(tenant_id=tenant_b.id, name="Their project")
    session.add(other)
    session.commit()
    monkeypatch.setattr(integrations_api, "jira_search", lambda *a, **k: [])

    resp = client.post(
        "/api/integrations/jira/import",
        json={"project_id": other.id, "jql": "project = SEC"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_404_NOT_FOUND
