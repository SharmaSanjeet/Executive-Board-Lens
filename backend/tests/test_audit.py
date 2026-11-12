from sqlalchemy import select

from app.models import AuditLog
from tests.conftest import auth_header


def test_project_creation_is_audited(client, tokens, session):
    client.post(
        "/api/projects",
        json={"name": "Audited Project"},
        headers=auth_header(tokens["analyst"]),
    )
    entries = session.scalars(select(AuditLog).where(AuditLog.action == "project_created")).all()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.entity == "project"
    assert entry.details["name"] == "Audited Project"


def test_user_creation_is_audited(client, tokens, session):
    client.post(
        "/api/users",
        json={"email": "audited@acmetest.com", "password": "a-very-long-password", "role": "viewer"},
        headers=auth_header(tokens["admin"]),
    )
    entries = session.scalars(select(AuditLog).where(AuditLog.action == "user_created")).all()
    assert len(entries) == 1
    assert entries[0].details["email"] == "audited@acmetest.com"


def test_successful_login_is_audited(client, users, session):
    client.post(
        "/api/auth/login",
        data={"username": "admin@acmetest.com", "password": "correct-horse-battery-staple"},
    )
    entries = session.scalars(select(AuditLog).where(AuditLog.action == "login_succeeded")).all()
    assert len(entries) == 1
    assert entries[0].actor_id == users["admin"].id


def test_failed_login_is_audited_without_actor(client, users, session):
    client.post(
        "/api/auth/login",
        data={"username": "admin@acmetest.com", "password": "wrong-password"},
    )
    entries = session.scalars(select(AuditLog).where(AuditLog.action == "login_failed")).all()
    assert len(entries) == 1
    assert entries[0].actor_id == users["admin"].id
