import pytest
from datetime import datetime, timezone
from fastapi import status

from tests.conftest import auth_header
from tests.test_materiality import make_incident, seed_context, seed_finding, seed_statement

UTC = timezone.utc


def make_member(client, token, name="Maria Chen", role="General Counsel"):
    return client.post(
        "/api/context/disclosure-committee",
        json={"name": name, "role": role, "email": ""},
        headers=auth_header(token),
    ).json()


def make_brief(client, token, incident_id):
    return client.post(
        f"/api/incidents/{incident_id}/determination-brief",
        headers=auth_header(token),
    )


def make_memo(client, token, incident_id, **overrides):
    payload = {
        "decision": "material",
        "rationale": (
            "Regulated personal data of EU customers is implicated and the "
            "estimated exposure reaches the financial materiality threshold."
        ),
    }
    payload.update(overrides)
    return client.post(
        f"/api/incidents/{incident_id}/determination-memo",
        json=payload,
        headers=auth_header(token),
    )


def full_setup(session, tenant_a, client, token):
    incident = make_incident(client, token)
    member = make_member(client, token)
    make_brief(client, token, incident["id"])
    return incident, member


def test_memo_requires_brief_first(client, tokens):
    incident = make_incident(client, tokens["analyst"])
    r = make_memo(client, tokens["analyst"], incident["id"])
    assert r.status_code == status.HTTP_409_CONFLICT
    assert "brief" in r.json()["detail"].lower()


def test_material_memo_starts_clock(session, tenant_a, client, tokens):
    incident, member = full_setup(session, tenant_a, client, tokens["analyst"])
    r = make_memo(
        client, tokens["analyst"], incident["id"], attendee_ids=[member["id"]]
    )
    assert r.status_code == status.HTTP_201_CREATED
    body = r.json()
    assert body["version"] == 1
    assert body["decision"] == "material"
    assert body["attendees"] == [{"name": "Maria Chen", "role": "General Counsel"}]
    assert body["brief"]["id"]
    assert body["brief"]["recommendation"] in (
        "material_indicated", "not_indicated", "inconclusive",
    )

    updated = client.get(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["viewer"])
    ).json()
    assert updated["materiality_determined_at"] is not None
    assert updated["disclosure_deadline"] is not None


def test_not_material_memo_does_not_start_clock(session, tenant_a, client, tokens):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    r = make_memo(client, tokens["analyst"], incident["id"], decision="not_material")
    assert r.status_code == status.HTTP_201_CREATED
    updated = client.get(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["viewer"])
    ).json()
    assert updated["materiality_determined_at"] is None
    assert updated["disclosure_deadline"] is None


def test_memo_before_decided_at_is_clock_backdated(
    session, tenant_a, client, tokens
):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    decided = "2026-12-03T15:30:00+00:00"
    r = make_memo(client, tokens["analyst"], incident["id"], decided_at=decided)
    assert r.status_code == status.HTTP_201_CREATED
    updated = client.get(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["viewer"])
    ).json()
    got = datetime.fromisoformat(updated["materiality_determined_at"])
    want = datetime.fromisoformat(decided)
    assert got.replace(tzinfo=None) == want.replace(tzinfo=None)


def test_naive_decided_at_rejected(session, tenant_a, client, tokens):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    r = make_memo(
        client, tokens["analyst"], incident["id"],
        decided_at="2026-12-03T15:30:00",
    )
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_rationale_is_required(session, tenant_a, client, tokens):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    r = make_memo(client, tokens["analyst"], incident["id"], rationale="")
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_unknown_attendee_rejected(session, tenant_a, client, tokens):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    r = make_memo(
        client, tokens["analyst"], incident["id"], attendee_ids=["nonexistent"]
    )
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert "nonexistent" in r.json()["detail"]


def test_cross_tenant_attendee_rejected(session, tenant_a, client, tokens, tenant_b):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    other = make_member(client, tokens["admin_b"], name="Other Tenant GC")
    r = make_memo(
        client, tokens["analyst"], incident["id"], attendee_ids=[other["id"]]
    )
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_redetermination_is_new_version_and_clock_immutable(
    session, tenant_a, client, tokens
):
    incident, member = full_setup(session, tenant_a, client, tokens["analyst"])
    first = make_memo(
        client, tokens["analyst"], incident["id"], attendee_ids=[member["id"]]
    ).json()
    assert first["version"] == 1

    seed_context(session, tenant_a)
    seed_finding(session, tenant_a, incident["project_id"])
    seed_statement(session, tenant_a, incident["project_id"], 400_000, 2_000_000)
    make_brief(client, tokens["analyst"], incident["id"])

    second = make_memo(
        client, tokens["analyst"], incident["id"],
        decision="material", rationale="New evidence confirms exfiltration.",
    ).json()
    assert second["version"] == 2
    assert second["id"] != first["id"]

    history = client.get(
        f"/api/incidents/{incident['id']}/determination-memos",
        headers=auth_header(tokens["viewer"]),
    ).json()
    assert [m["version"] for m in history] == [2, 1]

    latest = client.get(
        f"/api/incidents/{incident['id']}/determination-memo",
        headers=auth_header(tokens["viewer"]),
    ).json()
    assert latest["version"] == 2

    updated = client.get(
        f"/api/incidents/{incident['id']}", headers=auth_header(tokens["viewer"])
    ).json()
    assert updated["materiality_determined_at"] == first["decided_at"]


def test_viewer_cannot_record_memo(session, tenant_a, client, tokens):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    r = make_memo(client, tokens["viewer"], incident["id"])
    assert r.status_code == status.HTTP_403_FORBIDDEN


def test_memo_cross_tenant_hidden(client, tokens):
    incident = make_incident(client, tokens["analyst"])
    r = client.get(
        f"/api/incidents/{incident['id']}/determination-memo",
        headers=auth_header(tokens["admin_b"]),
    )
    assert r.status_code == status.HTTP_404_NOT_FOUND


def test_memo_before_recording_is_404(client, tokens):
    incident = make_incident(client, tokens["analyst"])
    r = client.get(
        f"/api/incidents/{incident['id']}/determination-memo",
        headers=auth_header(tokens["viewer"]),
    )
    assert r.status_code == status.HTTP_404_NOT_FOUND


def test_memo_export_pdf_and_docx(session, tenant_a, client, tokens):
    incident, member = full_setup(session, tenant_a, client, tokens["analyst"])
    make_memo(
        client, tokens["analyst"], incident["id"], attendee_ids=[member["id"]]
    )
    for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK\x03\x04")):
        r = client.get(
            f"/api/incidents/{incident['id']}/determination-memo/export",
            params={"file_format": fmt},
            headers=auth_header(tokens["viewer"]),
        )
        assert r.status_code == status.HTTP_200_OK
        assert r.content[: len(magic)] == magic
        assert f"v1.{fmt}" in r.headers["content-disposition"]


def test_memo_export_rejects_bad_format_and_missing_memo(
    session, tenant_a, client, tokens
):
    incident, _ = full_setup(session, tenant_a, client, tokens["analyst"])
    r = client.get(
        f"/api/incidents/{incident['id']}/determination-memo/export",
        params={"file_format": "rtf"},
        headers=auth_header(tokens["viewer"]),
    )
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    r = client.get(
        f"/api/incidents/{incident['id']}/determination-memo/export",
        headers=auth_header(tokens["viewer"]),
    )
    assert r.status_code == status.HTTP_404_NOT_FOUND


def test_memo_creation_is_audited(session, tenant_a, client, tokens):
    from sqlalchemy import select

    from app.models import AuditLog

    incident, member = full_setup(session, tenant_a, client, tokens["analyst"])
    make_memo(
        client, tokens["analyst"], incident["id"], attendee_ids=[member["id"]]
    )
    entries = list(
        session.scalars(
            select(AuditLog).where(
                AuditLog.tenant_id == tenant_a.id,
                AuditLog.action.in_(
                    ("determination_memo_recorded", "incident_materiality_determined")
                ),
            )
        ).all()
    )
    assert {e.action for e in entries} == {
        "determination_memo_recorded",
        "incident_materiality_determined",
    }
