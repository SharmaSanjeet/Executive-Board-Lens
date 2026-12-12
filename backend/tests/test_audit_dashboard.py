from datetime import datetime, timedelta, timezone
from fastapi import status

from tests.conftest import auth_header
from tests.test_materiality import make_incident, seed_finding, seed_statement
from tests.test_memos import make_brief, make_member, make_memo

UTC = timezone.utc


def get_dashboard(client, token):
    r = client.get("/api/audit-committee/dashboard", headers=auth_header(token))
    assert r.status_code == status.HTTP_200_OK
    return r.json()


def test_empty_dashboard(client, tokens):
    body = get_dashboard(client, tokens["viewer"])
    assert body["stats"] == {
        "incidents_total": 0,
        "incidents_open": 0,
        "clocks_running": 0,
        "overdue": 0,
        "awaiting_determination": 0,
        "memos_recorded": 0,
    }
    assert body["incidents"] == []
    assert body["committee"] == []


def test_incident_without_evidence_shows_unready_checklist(session, tenant_a, client, tokens):
    make_incident(client, tokens["analyst"])
    body = get_dashboard(client, tokens["viewer"])
    row = body["incidents"][0]
    checks = {c["item"]: c["done"] for c in row["checklist"]}
    assert checks == {
        "IR findings extracted in the incident workspace": False,
        "Determination brief generated": False,
        "Committee determination memo recorded": False,
        "Disclosure clock started (4 business days)": False,
        "Disclosure within the 4-business-day window": None,
    }
    assert row["latest_brief"] is None
    assert row["latest_memo"] is None
    assert row["days_remaining"] is None
    assert body["stats"]["awaiting_determination"] == 1


def test_ready_incident_full_checklist(session, tenant_a, client, tokens):
    incident = make_incident(client, tokens["analyst"])
    member = make_member(client, tokens["analyst"])
    make_brief(client, tokens["analyst"], incident["id"])
    seed_finding(session, tenant_a, incident["project_id"])
    make_memo(client, tokens["analyst"], incident["id"], attendee_ids=[member["id"]])

    body = get_dashboard(client, tokens["viewer"])
    row = next(r for r in body["incidents"] if r["id"] == incident["id"])
    checks = {c["item"]: c["done"] for c in row["checklist"]}
    assert checks["IR findings extracted in the incident workspace"] is True
    assert checks["Determination brief generated"] is True
    assert checks["Committee determination memo recorded"] is True
    assert checks["Disclosure clock started (4 business days)"] is True
    assert checks["Disclosure within the 4-business-day window"] is True
    assert row["latest_memo"]["decision"] == "material"
    assert row["latest_memo"]["version"] == 1
    assert row["latest_brief"]["recommendation"] in (
        "material_indicated", "not_indicated", "inconclusive",
    )
    assert row["days_remaining"] is not None and row["days_remaining"] >= 0
    assert body["stats"]["clocks_running"] == 1
    assert body["stats"]["memos_recorded"] == 1
    assert body["committee"] == [{"name": "Maria Chen", "role": "General Counsel"}]


def test_overdue_incident_counted(session, tenant_a, client, tokens):
    incident = make_incident(client, tokens["analyst"])
    decided = datetime.now(UTC) - timedelta(days=10)
    make_brief(client, tokens["analyst"], incident["id"])
    make_memo(
        client, tokens["analyst"], incident["id"], decided_at=decided.isoformat()
    )
    body = get_dashboard(client, tokens["viewer"])
    row = body["incidents"][0]
    assert body["stats"]["overdue"] == 1
    assert body["stats"]["clocks_running"] == 0
    assert row["days_remaining"] is not None and row["days_remaining"] < 0
    checks = {c["item"]: c["done"] for c in row["checklist"]}
    assert checks["Disclosure within the 4-business-day window"] is False


def test_not_material_memo_leaves_window_open(session, tenant_a, client, tokens):
    incident = make_incident(client, tokens["analyst"])
    make_brief(client, tokens["analyst"], incident["id"])
    make_memo(client, tokens["analyst"], incident["id"], decision="not_material")
    body = get_dashboard(client, tokens["viewer"])
    row = body["incidents"][0]
    checks = {c["item"]: c["done"] for c in row["checklist"]}
    assert checks["Disclosure clock started (4 business days)"] is False
    assert checks["Disclosure within the 4-business-day window"] is None
    assert body["stats"]["awaiting_determination"] == 1
    assert body["stats"]["memos_recorded"] == 1


def test_closed_incidents_not_counted_open(session, tenant_a, client, tokens):
    incident = make_incident(client, tokens["analyst"])
    client.patch(
        f"/api/incidents/{incident['id']}",
        json={"status": "closed"},
        headers=auth_header(tokens["analyst"]),
    )
    body = get_dashboard(client, tokens["viewer"])
    assert body["stats"]["incidents_total"] == 1
    assert body["stats"]["incidents_open"] == 0


def test_latest_brief_and_memo_win(session, tenant_a, client, tokens):
    incident = make_incident(client, tokens["analyst"])
    make_brief(client, tokens["analyst"], incident["id"])
    make_memo(client, tokens["analyst"], incident["id"])
    seed_finding(session, tenant_a, incident["project_id"])
    seed_statement(session, tenant_a, incident["project_id"], 400_000, 2_000_000)
    make_brief(client, tokens["analyst"], incident["id"])
    make_memo(
        client, tokens["analyst"], incident["id"],
        rationale="Re-determined on new evidence.",
    )
    body = get_dashboard(client, tokens["viewer"])
    row = body["incidents"][0]
    assert row["latest_memo"]["version"] == 2
    assert row["latest_memo"]["decision"] == "material"


def test_dashboard_is_tenant_scoped(session, tenant_a, client, tokens):
    make_incident(client, tokens["analyst"])
    body_b = get_dashboard(client, tokens["admin_b"])
    assert body_b["stats"]["incidents_total"] == 0
    body_a = get_dashboard(client, tokens["viewer"])
    assert body_a["stats"]["incidents_total"] == 1


def test_every_authenticated_role_can_view(client, tokens):
    for role in ("admin", "analyst", "reviewer", "viewer"):
        r = client.get(
            "/api/audit-committee/dashboard", headers=auth_header(tokens[role])
        )
        assert r.status_code == status.HTTP_200_OK
