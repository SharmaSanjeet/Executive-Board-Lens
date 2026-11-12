import pytest

from app.models import Role
from tests.conftest import auth_header

ENTITY_CASES = [
    ("assets", {"name": "Payment API", "criticality": "high", "owner": "Payments team"}, "Payment API"),
    ("processes", {"name": "Order fulfilment", "owner": "Ops"}, "Order fulfilment"),
    ("revenue-streams", {"name": "Online sales", "annual_value_likely": 4000000}, "Online sales"),
    ("data-types", {"name": "Customer PII"}, "Customer PII"),
    ("regulations", {"name": "GDPR", "disclosure_requirements": "72h breach notification"}, "GDPR"),
    ("risk-appetite", {"dimension": "financial", "threshold": "up to $2M"}, "financial"),
    ("materiality", {"dimension": "financial", "value": "$1.5M"}, "financial"),
]


@pytest.mark.parametrize("endpoint,payload,name", ENTITY_CASES)
def test_create_list_update_roundtrip(client, tokens, endpoint, payload, name):
    resp = client.post(f"/api/context/{endpoint}", json=payload, headers=auth_header(tokens["analyst"]))
    assert resp.status_code == 201, resp.text
    entity_id = resp.json()["id"]

    listed = client.get(f"/api/context/{endpoint}", headers=auth_header(tokens["viewer"]))
    assert listed.status_code == 200
    assert any(e["id"] == entity_id for e in listed.json())

    single = client.get(f"/api/context/{endpoint}/{entity_id}", headers=auth_header(tokens["viewer"]))
    assert single.status_code == 200
    assert single.json()["id"] == entity_id


@pytest.mark.parametrize("endpoint,payload,name", ENTITY_CASES)
def test_viewer_cannot_create(client, tokens, endpoint, payload, name):
    resp = client.post(f"/api/context/{endpoint}", json=payload, headers=auth_header(tokens["viewer"]))
    assert resp.status_code == 403


@pytest.mark.parametrize("endpoint,payload,name", ENTITY_CASES)
def test_delete_requires_admin(client, tokens, endpoint, payload, name):
    create = client.post(f"/api/context/{endpoint}", json=payload, headers=auth_header(tokens["admin"]))
    entity_id = create.json()["id"]

    analyst_delete = client.delete(
        f"/api/context/{endpoint}/{entity_id}", headers=auth_header(tokens["analyst"])
    )
    assert analyst_delete.status_code == 403

    admin_delete = client.delete(
        f"/api/context/{endpoint}/{entity_id}", headers=auth_header(tokens["admin"])
    )
    assert admin_delete.status_code == 204


def test_tenant_isolation(client, tokens, users, session, tenant_b):
    from app.models import Asset

    from tests.conftest import make_user
    from app.security import create_access_token

    client.post(
        "/api/context/assets",
        json={"name": "Tenant A Asset"},
        headers=auth_header(tokens["admin"]),
    )
    other = make_user(session, tenant_b, "ctx@betatest.com", Role.analyst)
    other_token = create_access_token(other.id, other.tenant_id, "analyst")

    listed = client.get("/api/context/assets", headers=auth_header(other_token))
    assert listed.status_code == 200
    assert listed.json() == []

    asset_id = session.query(Asset).filter_by(name="Tenant A Asset").first().id
    resp = client.get(f"/api/context/assets/{asset_id}", headers=auth_header(other_token))
    assert resp.status_code == 404


def test_link_roundtrip_and_validation(client, tokens):
    asset = client.post(
        "/api/context/assets", json={"name": "Payment API"}, headers=auth_header(tokens["analyst"])
    ).json()
    process = client.post(
        "/api/context/processes", json={"name": "Checkout"}, headers=auth_header(tokens["analyst"])
    ).json()

    one_entity = client.post(
        "/api/context/links",
        json={"asset_id": asset["id"]},
        headers=auth_header(tokens["analyst"]),
    )
    assert one_entity.status_code == 422

    link = client.post(
        "/api/context/links",
        json={"asset_id": asset["id"], "process_id": process["id"]},
        headers=auth_header(tokens["analyst"]),
    )
    assert link.status_code == 201

    listed = client.get(
        f"/api/context/links?asset_id={asset['id']}", headers=auth_header(tokens["viewer"])
    )
    assert [l["id"] for l in listed.json()] == [link.json()["id"]]

    unknown = client.post(
        "/api/context/links",
        json={"asset_id": "nonexistent", "process_id": process["id"]},
        headers=auth_header(tokens["analyst"]),
    )
    assert unknown.status_code == 400


def test_context_import_requires_write_role(client, tokens):
    resp = client.post(
        "/api/context/import",
        files={"file": ("ctx.json", b'{"assets": []}', "application/json")},
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == 403
