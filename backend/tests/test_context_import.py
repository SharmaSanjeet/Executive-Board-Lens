import json

from sqlalchemy import select

from app.models import Asset, ContextLink, Regulation
from tests.conftest import auth_header

IMPORT_PAYLOAD = {
    "assets": [
        {"name": "Payment API", "criticality": "critical", "owner": "Payments team"},
        {"name": "Customer Storage", "criticality": "high", "owner": "Data platform"},
    ],
    "business_processes": [
        {"name": "Online checkout", "owner": "Digital", "description": "Customer purchases"}
    ],
    "revenue_streams": [
        {
            "name": "Online sales",
            "currency": "USD",
            "annual_value_low": 3000000,
            "annual_value_likely": 4000000,
            "annual_value_high": 5200000,
        }
    ],
    "data_types": [{"name": "Customer PII", "description": "Names, addresses, emails"}],
    "regulations": [{"name": "GDPR", "disclosure_requirements": "72h breach notification"}],
    "risk_appetite": [{"dimension": "financial", "threshold": "up to $2M single loss"}],
    "materiality_thresholds": [{"dimension": "financial", "value": "$1.5M"}],
    "context_links": [
        {
            "asset": "Payment API",
            "process": "Online checkout",
            "revenue_stream": "Online sales",
            "data_type": "Customer PII",
            "regulation": "GDPR",
        },
        {"asset": "Customer Storage", "data_type": "Customer PII"},
    ],
}


def post_import(client, token, filename: str, content, content_type="application/json"):
    return client.post(
        "/api/context/import",
        files={"file": (filename, content, content_type)},
        headers=auth_header(token),
    )


def test_json_import_roundtrip(client, tokens, session):
    resp = post_import(client, tokens["analyst"], "ctx.json", json.dumps(IMPORT_PAYLOAD))
    assert resp.status_code == 200, resp.text
    report = resp.json()
    assert report["created"]["asset"] == 2
    assert report["links_created"] == 2
    assert report["errors"] == []

    asset = session.scalar(select(Asset).where(Asset.name == "Payment API"))
    assert asset is not None and asset.criticality == "critical"

    links = list(session.scalars(select(ContextLink)))
    assert len(links) == 2
    checkout_link = next(l for l in links if l.asset_id == asset.id)
    assert checkout_link.regulation_id is not None
    regulation = session.get(Regulation, checkout_link.regulation_id)
    assert regulation.name == "GDPR"


def test_json_import_is_idempotent(client, tokens, session):
    post_import(client, tokens["analyst"], "ctx.json", json.dumps(IMPORT_PAYLOAD))
    resp = post_import(client, tokens["analyst"], "ctx.json", json.dumps(IMPORT_PAYLOAD))
    report = resp.json()
    assert all(count == 0 for count in report["created"].values())
    assert report["links_created"] == 0  # links deduplicated
    assert len(list(session.scalars(select(ContextLink)))) == 2


def test_json_import_reports_unknown_link_names(client, tokens):
    payload = {
        "assets": [{"name": "Standalone Asset"}],
        "context_links": [{"asset": "Standalone Asset", "process": "Ghost Process"}],
    }
    resp = post_import(client, tokens["analyst"], "ctx.json", json.dumps(payload))
    report = resp.json()
    assert report["created"]["asset"] == 1
    assert "unknown process 'Ghost Process'" in report["errors"][0]


def test_csv_import(client, tokens, session):
    csv_text = (
        "type,name,criticality,owner\n"
        "asset,VPN Gateway,high,Infra\n"
        "asset,Mail Server,medium,IT\n"
        "process,Payments Processing,,Finance\n"
        "revenue_stream,Retail,USD\n"
    )
    resp = post_import(client, tokens["analyst"], "ctx.csv", csv_text, "text/csv")
    report = resp.json()
    assert report["created"]["asset"] == 2
    assert report["created"]["process"] == 1
    assert report["created"]["revenue_stream"] == 1
    assert report["errors"] == []

    vpn = session.scalar(select(Asset).where(Asset.name == "VPN Gateway"))
    assert vpn.owner == "Infra"


def test_csv_import_collects_errors_and_imports_valid_rows(client, tokens, session):
    csv_text = (
        "type,name,annual_value_low\n"
        "asset,Good Asset\n"
        "banana,Bad Type\n"
        "revenue_stream,Bad Numbers,not-a-number\n"
        "revenue_stream,Good Numbers,100\n"
    )
    resp = post_import(client, tokens["analyst"], "ctx.csv", csv_text, "text/csv")
    report = resp.json()
    assert report["created"]["asset"] == 1
    assert report["created"]["revenue_stream"] == 1
    assert len(report["errors"]) == 2

    good = session.scalar(
        select(Asset).where(Asset.name == "Good Asset")
    )
    assert good is not None


def test_csv_import_requires_type_column(client, tokens):
    csv_text = "name,criticality\nPayment API,high\n"
    resp = post_import(client, tokens["analyst"], "ctx.csv", csv_text, "text/csv")
    assert resp.status_code == 200
    assert "type" in resp.json()["errors"][0]


def test_import_is_tenant_scoped(client, tokens, session, users):
    post_import(client, tokens["admin"], "ctx.json", json.dumps(IMPORT_PAYLOAD))
    tenant_a_count = len(
        [a for a in session.scalars(select(Asset)) if a.tenant_id == users["admin"].tenant_id]
    )
    assert tenant_a_count == 2

    # tenant B has no assets of its own
    listed_b = client.get(
        "/api/context/assets",
        headers=auth_header(tokens["admin_b"]),
    )
    assert listed_b.status_code == 200
    assert listed_b.json() == []
