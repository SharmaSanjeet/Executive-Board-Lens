import pytest
from sqlalchemy import select

from app.context_service import context_for_finding, find_asset, normalize_name
from app.models import (
    Asset,
    BusinessProcess,
    ContextLink,
    DataType,
    Finding,
    Regulation,
    RevenueStream,
)


@pytest.fixture
def full_context(session, tenant_a):
    asset = Asset(tenant_id=tenant_a.id, name="Payment API", criticality="critical")
    process = BusinessProcess(tenant_id=tenant_a.id, name="Online checkout")
    revenue = RevenueStream(
        tenant_id=tenant_a.id, name="Online sales",
        annual_value_low=3_000_000, annual_value_likely=4_000_000, annual_value_high=5_200_000,
    )
    data_type = DataType(tenant_id=tenant_a.id, name="Customer PII")
    regulation = Regulation(tenant_id=tenant_a.id, name="GDPR")
    session.add_all([asset, process, revenue, data_type, regulation])
    session.flush()
    session.add(ContextLink(
        tenant_id=tenant_a.id, asset_id=asset.id, process_id=process.id,
        revenue_stream_id=revenue.id, data_type_id=data_type.id, regulation_id=regulation.id,
    ))
    session.commit()
    return asset


def make_finding(session, tenant_a, asset_name, document_id="d1"):
    finding = Finding(
        tenant_id=tenant_a.id,
        document_id=document_id,
        project_id="p1",
        affected_asset=asset_name,
        title="Test Finding",
        severity_stated="High",
    )
    session.add(finding)
    session.commit()
    return finding


def test_normalize_name_strips_host_qualifiers():
    assert normalize_name("api.payments.meridianretail.com") == "api payments meridianretail"
    assert normalize_name("Payment API") == "payment api"


def test_find_asset_exact_and_fuzzy(session, tenant_a, full_context):
    assert find_asset(session, tenant_a.id, "Payment API") is not None
    assert find_asset(session, tenant_a.id, "payment api") is not None
    # FQDN whose tokens cover the asset name matches (payments API host)
    assert find_asset(session, tenant_a.id, "api.payments.meridianretail.com") is not None
    # qualified display name containing the asset name
    assert find_asset(session, tenant_a.id, "Payment API (production)") is not None
    # unrelated host does not match
    assert find_asset(session, tenant_a.id, "mail.example.com") is None


def test_find_asset_no_match(session, tenant_a, full_context):
    assert find_asset(session, tenant_a.id, "totally unrelated host") is None


def test_context_for_finding_full_match(session, tenant_a, full_context):
    finding = make_finding(session, tenant_a, "Payment API")
    context = context_for_finding(session, finding)

    assert context["matched"] is True
    assert context["asset"].name == "Payment API"
    assert [p.name for p in context["processes"]] == ["Online checkout"]
    assert [r.name for r in context["revenue_streams"]] == ["Online sales"]
    assert [d.name for d in context["data_types"]] == ["Customer PII"]
    assert [r.name for r in context["regulations"]] == ["GDPR"]
    assert context["missing"] == []


def test_context_for_finding_partial_match(session, tenant_a, full_context):
    # asset exists, but no second link from it
    asset = Asset(tenant_id=tenant_a.id, name="Orphan Asset")
    session.add(asset)
    session.commit()
    finding = make_finding(session, tenant_a, "Orphan Asset")
    context = context_for_finding(session, finding)

    assert context["matched"] is True
    assert context["missing"] == [
        "processes", "revenue_streams", "data_types", "regulations",
    ]


def test_context_for_finding_unknown_asset(session, tenant_a, full_context):
    finding = make_finding(session, tenant_a, "mystery.example.com")
    context = context_for_finding(session, finding)

    assert context["matched"] is False
    assert context["asset"] is None
    assert "asset" in context["missing"]
    assert context["asset_name_sought"] == "mystery.example.com"


def test_context_for_finding_other_tenant(session, tenant_a, tenant_b, full_context):
    finding = make_finding(session, tenant_b, "Payment API")
    context = context_for_finding(session, finding)
    # tenant B has no assets, so nothing matches across the tenant boundary
    assert context["matched"] is False
