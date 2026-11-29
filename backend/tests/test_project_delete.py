import pytest
from fastapi import status
from sqlalchemy import select

from app.models import (
    AuditLog,
    Document,
    DocumentStatus,
    Finding,
    FindingGroup,
    GroupStatus,
    GroupType,
    Project,
    RawExtractItem,
    ReviewEvent,
    RiskStatement,
    StatementStatus,
    VerificationResult,
    VerificationVerdict,
)
from tests.conftest import auth_header


@pytest.fixture
def full_project(session, tenant_a, users):
    """A project with the whole pipeline graph attached."""
    project = Project(tenant_id=tenant_a.id, name="Doomed project")
    session.add(project)
    session.flush()

    document = Document(
        tenant_id=tenant_a.id,
        project_id=project.id,
        filename="report.pdf",
        mime_type="application/pdf",
        sha256="a" * 64,
        status=DocumentStatus.extracted,
    )
    session.add(document)
    session.flush()

    session.add(RawExtractItem(
        document_id=document.id, page=1, text="raw text", item_index=0
    ))

    finding = Finding(
        tenant_id=tenant_a.id,
        document_id=document.id,
        project_id=project.id,
        title="SQL Injection",
    )
    session.add(finding)
    session.flush()

    group = FindingGroup(
        tenant_id=tenant_a.id,
        project_id=project.id,
        finding_ids=[finding.id],
        group_type=GroupType.attack_path,
        rationale="chain",
        combined_severity="High",
        status=GroupStatus.confirmed,
    )
    session.add(group)
    session.flush()

    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id=project.id,
        group_id=group.id,
        statement_key=f"finding-{finding.id}",
        version=1,
        title="Risk",
        status=StatementStatus.approved,
    )
    session.add(statement)
    session.flush()

    session.add(VerificationResult(
        tenant_id=tenant_a.id,
        statement_id=statement.id,
        claim_ref="c1",
        verdict=VerificationVerdict.supported,
        explanation="ok",
        finding_refs=[],
    ))
    session.add(ReviewEvent(
        tenant_id=tenant_a.id,
        statement_id=statement.id,
        actor_id=users["admin"].id,
        action="approve",
    ))
    session.commit()
    return project


def test_delete_removes_entire_graph(client, tokens, session, full_project, tenant_a):
    project_id = full_project.id
    doc_id = (
        session.query(Document)
        .filter(Document.project_id == project_id)
        .first()
        .id
    )

    response = client.delete(
        f"/api/projects/{project_id}", headers=auth_header(tokens["admin"])
    )
    assert response.status_code == status.HTTP_204_NO_CONTENT

    assert session.get(Project, project_id) is None
    assert (
        session.query(Document)
        .filter(Document.project_id == project_id)
        .count()
        == 0
    )
    assert (
        session.query(RawExtractItem)
        .filter(RawExtractItem.document_id == doc_id)
        .count()
        == 0
    )
    assert (
        session.query(Finding).filter(Finding.project_id == project_id).count() == 0
    )
    assert (
        session.query(FindingGroup)
        .filter(FindingGroup.project_id == project_id)
        .count()
        == 0
    )
    assert (
        session.query(RiskStatement)
        .filter(RiskStatement.project_id == project_id)
        .count()
        == 0
    )
    assert session.query(VerificationResult).count() == 0
    assert session.query(ReviewEvent).count() == 0


def test_delete_writes_audit_log(client, tokens, session, full_project):
    project_id = full_project.id
    client.delete(f"/api/projects/{project_id}", headers=auth_header(tokens["admin"]))

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "project_deleted",
            AuditLog.entity_id == project_id,
        )
    )
    assert entry is not None
    assert entry.details["name"] == "Doomed project"
    assert entry.details["documents_deleted"] == 1
    assert entry.details["statements_deleted"] == 1


def test_delete_is_admin_only(client, tokens, full_project):
    for role in ("analyst", "reviewer", "viewer"):
        response = client.delete(
            f"/api/projects/{full_project.id}", headers=auth_header(tokens[role])
        )
        assert response.status_code == status.HTTP_403_FORBIDDEN


def test_delete_other_tenant_404(client, tokens, full_project):
    response = client.delete(
        f"/api/projects/{full_project.id}", headers=auth_header(tokens["admin_b"])
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


def test_delete_unknown_project_404(client, tokens):
    response = client.delete(
        "/api/projects/nonexistent", headers=auth_header(tokens["admin"])
    )
    assert response.status_code == status.HTTP_404_NOT_FOUND


def test_deleted_project_disappears_from_list(
    client, tokens, session, full_project, tenant_a
):
    other = Project(tenant_id=tenant_a.id, name="Survivor")
    session.add(other)
    session.commit()

    client.delete(
        f"/api/projects/{full_project.id}", headers=auth_header(tokens["admin"])
    )

    names = [
        p["name"]
        for p in client.get(
            "/api/projects", headers=auth_header(tokens["admin"])
        ).json()
    ]
    assert names == ["Survivor"]
