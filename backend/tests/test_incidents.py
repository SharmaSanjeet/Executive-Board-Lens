import pytest
from datetime import datetime, timezone
from fastapi import status
from sqlalchemy import select

from app.business_days import add_business_days, disclosure_deadline, DISCLOSURE_BUSINESS_DAYS
from app.models import AuditLog, DisclosureCommitteeMember, Incident, Project
from tests.conftest import auth_header

UTC = timezone.utc


def make_incident(client, token, **overrides):
    payload = {
        "title": "Ransomware in payment network",
        "description": "Detected by SOC during overnight monitoring.",
        "discovered_at": "2026-12-08T02:30:00+00:00",
    }
    payload.update(overrides)
    return client.post("/api/incidents", json=payload, headers=auth_header(token))


def test_add_business_days_from_friday():
    result = add_business_days(datetime(2026, 12, 11, 9, 0, tzinfo=UTC), 4)
    # Fri -> Mon, Tue, Wed, Thu
    assert (result.year, result.month, result.day) == (2026, 12, 17)
    assert (result.hour, result.minute) == (9, 0)


def test_add_business_days_from_saturday():
    result = add_business_days(datetime(2026, 12, 12, 9, 0, tzinfo=UTC), 4)
    # Sat -> Mon, Tue, Wed, Thu
    assert (result.year, result.month, result.day) == (2026, 12, 17)


def test_add_business_days_from_monday():
    result = add_business_days(datetime(2026, 12, 14, 9, 0, tzinfo=UTC), 4)
    assert (result.year, result.month, result.day) == (2026, 12, 18)


def test_add_business_days_zero_is_noop():
    start = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)
    assert add_business_days(start, 0) == start


def test_add_business_days_negative_raises():
    with pytest.raises(ValueError):
        add_business_days(datetime(2026, 12, 12, tzinfo=UTC), -1)


def test_disclosure_deadline_is_four_business_days():
    start = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)
    assert disclosure_deadline(start) == add_business_days(start, DISCLOSURE_BUSINESS_DAYS)


def test_analyst_creates_incident_with_ir_workspace(client, tokens, session, tenant_a):
    resp = make_incident(client, tokens["analyst"])
    assert resp.status_code == status.HTTP_201_CREATED, resp.text
    body = resp.json()
    assert body["title"] == "Ransomware in payment network"
    assert body["status"] == "open"
    assert body["materiality_determined_at"] is None
    assert body["disclosure_deadline"] is None

    project = session.get(Project, body["project_id"])
    assert project is not None
    assert project.tenant_id == tenant_a.id
    assert project.name == "IR: Ransomware in payment network"

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "incident_created", AuditLog.entity_id == body["id"]
        )
    )
    assert entry is not None
    assert entry.details["project_id"] == project.id


def test_viewer_cannot_create_incident(client, tokens):
    resp = make_incident(client, tokens["viewer"])
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_viewer_can_list_incidents(client, tokens):
    make_incident(client, tokens["analyst"])
    resp = client.get("/api/incidents", headers=auth_header(tokens["viewer"]))
    assert resp.status_code == status.HTTP_200_OK
    assert len(resp.json()) == 1


def test_naive_discovered_at_is_rejected(client, tokens):
    resp = make_incident(client, tokens["analyst"],
                         discovered_at="2026-12-08T02:30:00")
    assert resp.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_patch_updates_status(client, tokens):
    incident = make_incident(client, tokens["analyst"]).json()
    resp = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"status": "monitoring"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_200_OK
    assert resp.json()["status"] == "monitoring"


def test_materiality_determination_starts_clock(client, tokens, session):
    incident = make_incident(client, tokens["analyst"]).json()
    determined = "2026-12-11T14:00:00+00:00"
    resp = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"materiality_determined_at": determined},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_200_OK, resp.text
    body = resp.json()
    assert body["materiality_determined_at"] is not None
    # Friday 2026-12-11 + 4 business days -> Thursday 2026-12-17
    assert body["disclosure_deadline"].startswith("2026-12-17T14:00:00")

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "incident_materiality_determined",
            AuditLog.entity_id == incident["id"],
        )
    )
    assert entry is not None
    assert entry.details["determined_at"] == determined
    assert entry.details["disclosure_deadline"].startswith("2026-12-17T14:00:00")


def test_materiality_timestamp_is_immutable(client, tokens):
    incident = make_incident(client, tokens["analyst"]).json()
    first = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"materiality_determined_at": "2026-12-11T14:00:00+00:00"},
        headers=auth_header(tokens["analyst"]),
    )
    assert first.status_code == status.HTTP_200_OK
    second = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"materiality_determined_at": "2026-12-15T14:00:00+00:00"},
        headers=auth_header(tokens["admin"]),
    )
    assert second.status_code == status.HTTP_409_CONFLICT


def test_viewer_cannot_patch_incident(client, tokens):
    incident = make_incident(client, tokens["analyst"]).json()
    resp = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"status": "closed"},
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_cross_tenant_incident_is_hidden(client, tokens):
    incident = make_incident(client, tokens["analyst"]).json()
    resp = client.get(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["admin_b"])
    )
    assert resp.status_code == status.HTTP_404_NOT_FOUND


def test_admin_deletes_incident_but_keeps_project(client, tokens, session):
    incident = make_incident(client, tokens["analyst"]).json()
    project_id = incident["project_id"]

    resp = client.delete(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["admin"])
    )
    assert resp.status_code == status.HTTP_204_NO_CONTENT
    assert session.get(Incident, incident["id"]) is None
    assert session.get(Project, project_id) is not None

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "incident_deleted", AuditLog.entity_id == incident["id"]
        )
    )
    assert entry is not None


def test_analyst_cannot_delete_incident(client, tokens):
    incident = make_incident(client, tokens["analyst"]).json()
    resp = client.delete(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["analyst"])
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_analyst_adds_committee_member(client, tokens, session):
    resp = client.post(
        "/api/context/disclosure-committee",
        json={"name": "Maria Chen", "role": "General Counsel", "email": "maria@acme.com"},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_201_CREATED, resp.text
    body = resp.json()
    assert body["name"] == "Maria Chen"

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "committee_member_added", AuditLog.entity_id == body["id"]
        )
    )
    assert entry is not None


def test_committee_members_are_listed_and_scoped(client, tokens):
    client.post(
        "/api/context/disclosure-committee",
        json={"name": "Maria Chen", "role": "General Counsel"},
        headers=auth_header(tokens["analyst"]),
    )
    listed = client.get(
        "/api/context/disclosure-committee", headers=auth_header(tokens["viewer"])
    )
    assert listed.status_code == status.HTTP_200_OK
    names = [m["name"] for m in listed.json()]
    assert names == ["Maria Chen"]

    other = client.get(
        "/api/context/disclosure-committee", headers=auth_header(tokens["admin_b"])
    )
    assert other.json() == []


def test_viewer_cannot_manage_committee(client, tokens):
    resp = client.post(
        "/api/context/disclosure-committee",
        json={"name": "Nope"},
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_remove_committee_member_cross_tenant_404(client, tokens):
    added = client.post(
        "/api/context/disclosure-committee",
        json={"name": "Maria Chen"},
        headers=auth_header(tokens["analyst"]),
    ).json()
    resp = client.delete(
        f"/api/context/disclosure-committee/{added['id']}",
        headers=auth_header(tokens["admin_b"]),
    )
    assert resp.status_code == status.HTTP_404_NOT_FOUND


def test_remove_committee_member_audits(client, tokens, session):
    added = client.post(
        "/api/context/disclosure-committee",
        json={"name": "Maria Chen"},
        headers=auth_header(tokens["analyst"]),
    ).json()
    resp = client.delete(
        f"/api/context/disclosure-committee/{added['id']}",
        headers=auth_header(tokens["admin"]),
    )
    assert resp.status_code == status.HTTP_204_NO_CONTENT
    assert session.get(DisclosureCommitteeMember, added["id"]) is None

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "committee_member_removed",
            AuditLog.entity_id == added["id"],
        )
    )
    assert entry is not None
