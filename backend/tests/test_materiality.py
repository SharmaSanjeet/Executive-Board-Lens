import pytest
from datetime import datetime, timezone
from fastapi import status
from sqlalchemy import select

from app.materiality import build_determination_brief, fmt_amount, parse_amount
from app.models import (
    Asset,
    AuditLog,
    ContextLink,
    DataType,
    DeterminationBrief,
    Document,
    DocumentStatus,
    Finding,
    Incident,
    MaterialityThreshold,
    Regulation,
    RiskStatement,
    StatementStatus,
)
from tests.conftest import auth_header

UTC = timezone.utc


def make_incident(client, token, **overrides):
    payload = {
        "title": "Payment network intrusion",
        "description": "Suspicious activity in the payment segment.",
        "discovered_at": "2026-12-10T02:30:00+00:00",
    }
    payload.update(overrides)
    return client.post("/api/incidents", json=payload, headers=auth_header(token)).json()


def seed_context(session, tenant_a, *, with_links=True, threshold="$1.5M annualized loss"):
    asset = Asset(tenant_id=tenant_a.id, name="Payment API", criticality="critical")
    data_type = DataType(tenant_id=tenant_a.id, name="Customer PII")
    regulation = Regulation(
        tenant_id=tenant_a.id,
        name="GDPR",
        disclosure_requirements="72-hour breach notification to the supervisory authority",
    )
    session.add_all([asset, data_type, regulation])
    session.flush()
    if threshold is not None:
        session.add(
            MaterialityThreshold(
                tenant_id=tenant_a.id, dimension="financial", value=threshold
            )
        )
    if with_links:
        session.add(ContextLink(tenant_id=tenant_a.id, asset_id=asset.id, data_type_id=data_type.id))
        session.add(ContextLink(tenant_id=tenant_a.id, data_type_id=data_type.id, regulation_id=regulation.id))
    session.commit()
    return asset, data_type, regulation


def seed_finding(session, tenant_a, project_id, asset="Payment API", severity="critical", cvss=9.1):
    document = Document(
        tenant_id=tenant_a.id,
        project_id=project_id,
        filename="ir-report.pdf",
        mime_type="application/pdf",
        sha256="0" * 64,
        status=DocumentStatus.extracted,
    )
    session.add(document)
    session.flush()
    finding = Finding(
        tenant_id=tenant_a.id,
        document_id=document.id,
        project_id=project_id,
        title="Unauthorized access to payment records",
        description="Attacker accessed customer payment records.",
        affected_asset=asset,
        severity_stated=severity,
        cvss_score=cvss,
    )
    session.add(finding)
    session.commit()
    return finding


def seed_statement(session, tenant_a, project_id, low, high):
    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id=project_id,
        statement_key="finding-1",
        title="Customer payment data exposure",
        status=StatementStatus.draft,
        content={
            "impact": {
                "financial_range": {
                    "low": low,
                    "likely": (low + high) // 2,
                    "high": high,
                }
            }
        },
    )
    session.add(statement)
    session.commit()
    return statement


# --- pure helpers ---

@pytest.mark.parametrize(
    "text,expected",
    [
        ("$1.5M annualized loss", 1_500_000),
        ("$2M single-loss event", 2_000_000),
        ("$500K", 500_000),
        ("€3.2B", 3_200_000_000),
        ("1,200,000 dollars", 1_200_000),
        ("up to 2.5 million", 2_500_000),
        ("", None),
    ],
)
def test_parse_amount(text, expected):
    assert parse_amount(text) == expected


def test_fmt_amount():
    assert fmt_amount(1_500_000) == "$1.5M"
    assert fmt_amount(500_000) == "$500K"
    assert fmt_amount(42) == "$42"


# --- engine ---

def test_engine_material_indicated_with_regulated_data(
    session, tenant_a, client, tokens
):
    incident = make_incident(client, tokens["analyst"])
    seed_context(session, tenant_a)
    seed_finding(session, tenant_a, incident["project_id"])
    seed_statement(session, tenant_a, incident["project_id"], 400_000, 2_000_000)

    row = session.scalar(select(Incident).where(Incident.id == incident["id"]))
    result = build_determination_brief(session, row)

    assert result.recommendation == "material_indicated"
    dimensions = {f["dimension"] for f in result.factors}
    assert "regulatory" in dimensions
    assert "financial" in dimensions
    assert "operational" in dimensions
    regulatory = next(f for f in result.factors if f["dimension"] == "regulatory")
    assert "GDPR" in regulatory["statement"]
    assert any("Customer PII" in e for e in regulatory["evidence"])
    financial = next(f for f in result.factors if f["dimension"] == "financial")
    assert financial["direction"] == "material"
    assert "$2.0M" in financial["statement"]
    assert result.confidence in ("high", "medium")
    assert result.gaps == []


def test_engine_not_indicated_when_exposure_low(
    session, tenant_a, client, tokens
):
    incident = make_incident(client, tokens["analyst"])
    seed_context(session, tenant_a, with_links=False)
    seed_finding(
        session, tenant_a, incident["project_id"],
        asset="Internal Wiki", severity="low", cvss=2.0,
    )
    seed_statement(session, tenant_a, incident["project_id"], 10_000, 100_000)

    row = session.scalar(select(Incident).where(Incident.id == incident["id"]))
    result = build_determination_brief(session, row)

    assert result.recommendation == "not_indicated"
    financial = next(f for f in result.factors if f["dimension"] == "financial")
    assert financial["direction"] == "immaterial"
    assert not any(f["dimension"] == "regulatory" for f in result.factors)
    # no data types linked (no links) and no regulation factors
    assert result.gaps


def test_engine_inconclusive_with_no_evidence(
    session, tenant_a, client, tokens
):
    incident = make_incident(client, tokens["analyst"])

    row = session.scalar(select(Incident).where(Incident.id == incident["id"]))
    result = build_determination_brief(session, row)

    assert result.recommendation == "inconclusive"
    assert result.factors == []
    assert result.confidence == "low"
    assert any("No findings" in g for g in result.gaps)
    assert result.committee_questions


def test_engine_financial_straddle_is_neutral(
    session, tenant_a, client, tokens
):
    incident = make_incident(client, tokens["analyst"])
    seed_context(session, tenant_a, with_links=False)
    seed_finding(session, tenant_a, incident["project_id"], severity="medium", cvss=5.0)
    seed_statement(session, tenant_a, incident["project_id"], 600_000, 1_000_000)

    row = session.scalar(select(Incident).where(Incident.id == incident["id"]))
    result = build_determination_brief(session, row)

    financial = next(f for f in result.factors if f["dimension"] == "financial")
    assert financial["direction"] == "neutral"
    assert "straddles" in financial["statement"]


def test_engine_unparseable_threshold_becomes_gap(
    session, tenant_a, client, tokens
):
    incident = make_incident(client, tokens["analyst"])
    seed_context(session, tenant_a, with_links=False, threshold="significant harm")
    seed_finding(session, tenant_a, incident["project_id"])
    seed_statement(session, tenant_a, incident["project_id"], 1, 2)

    row = session.scalar(select(Incident).where(Incident.id == incident["id"]))
    result = build_determination_brief(session, row)

    assert not any(f["dimension"] == "financial" for f in result.factors)
    assert any("could not be parsed" in g for g in result.gaps)


# --- API ---

def test_generate_and_get_brief(client, tokens, session):
    incident = make_incident(client, tokens["analyst"])
    resp = client.post(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_201_CREATED, resp.text
    body = resp.json()
    assert body["incident_id"] == incident["id"]
    assert body["recommendation"] == "inconclusive"
    assert body["factors"] == []
    assert body["committee_questions"]

    fetched = client.get(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["viewer"]),
    )
    assert fetched.status_code == status.HTTP_200_OK
    assert fetched.json()["id"] == body["id"]

    entry = session.scalar(
        select(AuditLog).where(
            AuditLog.action == "determination_brief_generated",
            AuditLog.entity_id == body["id"],
        )
    )
    assert entry is not None
    assert entry.details["recommendation"] == "inconclusive"


def test_brief_regeneration_returns_latest(client, tokens, session, tenant_a):
    incident = make_incident(client, tokens["analyst"])
    first = client.post(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["analyst"]),
    ).json()

    seed_context(session, tenant_a)
    seed_finding(session, tenant_a, incident["project_id"])
    seed_statement(session, tenant_a, incident["project_id"], 400_000, 2_000_000)

    second = client.post(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["analyst"]),
    )
    assert second.status_code == status.HTTP_201_CREATED
    assert second.json()["id"] != first["id"]
    assert second.json()["recommendation"] == "material_indicated"

    fetched = client.get(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["viewer"]),
    )
    assert fetched.json()["id"] == second.json()["id"]

    stored = list(
        session.scalars(
            select(DeterminationBrief).where(
                DeterminationBrief.incident_id == incident["id"]
            )
        ).all()
    )
    assert len(stored) == 2  # append-only: history retained


def test_viewer_cannot_generate_brief(client, tokens):
    incident = make_incident(client, tokens["analyst"])
    resp = client.post(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_brief_cross_tenant_is_hidden(client, tokens):
    incident = make_incident(client, tokens["analyst"])
    client.post(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["analyst"]),
    )
    resp = client.get(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["admin_b"]),
    )
    assert resp.status_code == status.HTTP_404_NOT_FOUND


def test_brief_before_generation_is_404(client, tokens):
    incident = make_incident(client, tokens["analyst"])
    resp = client.get(
        f"/api/incidents/{incident['id']}/determination-brief",
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_404_NOT_FOUND
