import pytest
from fastapi import status
from sqlalchemy import select

from app.models import AuditLog, Project
from tests.conftest import auth_header


def test_analyst_creates_project(client, tokens, session, tenant_a):
    resp = client.post(
        "/api/projects",
        json={"name": "Q4 pentest", "description": "External test of the web app"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_201_CREATED, resp.text
    body = resp.json()
    assert body["name"] == "Q4 pentest"
    assert body["description"] == "External test of the web app"

    project = session.scalar(
        select(Project).where(
            Project.name == "Q4 pentest", Project.tenant_id == tenant_a.id
        )
    )
    assert project is not None

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "project_created", AuditLog.entity_id == body["id"]
        )
    )
    assert entry is not None
    assert entry.details["name"] == "Q4 pentest"


def test_viewer_cannot_create_project(client, tokens):
    resp = client.post(
        "/api/projects",
        json={"name": "Not allowed"},
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_project_requires_a_name(client, tokens):
    resp = client.post(
        "/api/projects",
        json={"name": ""},
        headers=auth_header(tokens["admin"]),
    )
    assert resp.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_created_project_scoped_to_own_tenant(client, tokens, session, tenant_b):
    from app.models import Role
    from tests.conftest import make_user
    from app.security import create_access_token

    created = client.post(
        "/api/projects",
        json={"name": "Tenant A project"},
        headers=auth_header(tokens["admin"]),
    )
    assert created.status_code == status.HTTP_201_CREATED

    other = make_user(session, tenant_b, "proj@betatest.com", Role.viewer)
    other_token = create_access_token(other.id, other.tenant_id, "viewer")

    listed = client.get("/api/projects", headers=auth_header(other_token))
    assert listed.status_code == status.HTTP_200_OK
    assert all(p["id"] != created.json()["id"] for p in listed.json())
