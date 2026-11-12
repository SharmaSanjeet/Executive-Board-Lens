import json

import pytest
from sqlalchemy import select

from app.models import (
    Asset,
    ContextLink,
    Finding,
    FindingGroup,
    GroupStatus,
    GroupType,
    Project,
    RevenueStream,
    RiskStatement,
    StatementStatus,
)
from app.translate import TranslationError, run_translation
from tests.fakes import FakeLlm


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Pentest Q3")
    session.add(project)
    session.commit()
    return project


@pytest.fixture
def payment_context(session, tenant_a):
    asset = Asset(tenant_id=tenant_a.id, name="Payment API", criticality="critical")
    revenue = RevenueStream(
        tenant_id=tenant_a.id, name="Online sales",
        annual_value_low=3_000_000, annual_value_likely=4_000_000,
        annual_value_high=5_200_000,
    )
    session.add_all([asset, revenue])
    session.flush()
    session.add(ContextLink(
        tenant_id=tenant_a.id, asset_id=asset.id, revenue_stream_id=revenue.id,
    ))
    session.commit()
    return asset


def make_finding(session, project, title, asset, severity="High"):
    finding = Finding(
        tenant_id=project.tenant_id,
        document_id="d1",
        project_id=project.id,
        title=title,
        affected_asset=asset,
        severity_stated=severity,
        description="A weakness in the target.",
        exploitability="Remote, low skill.",
        evidence="Proof of concept in report.",
        remediation="Patch.",
    )
    session.add(finding)
    session.commit()
    return finding


def money_range():
    return {
        "low": 100_000, "likely": 250_000, "high": 500_000,
        "confidence": "low", "assumptions": ["One incident per year"],
    }


def statement_payload(
    title="Payment checkout data breach",
    financial_range=None,
    confidence="medium",
    missing_context=None,
):
    return json.dumps({
        "title": title,
        "what_could_happen": (
            "An attacker could extract customer payment data and disrupt "
            "checkout for days."
        ),
        "business_function_affected": "Online sales",
        "likelihood": {
            "level": "high",
            "rationale": "Unauthenticated remote exploitation is demonstrated.",
        },
        "impact": {
            "qualitative": "Customer data exposure and checkout disruption.",
            "financial_range": financial_range,
            "regulatory_exposure": None,
        },
        "existing_controls_considered":
            "The source report does not describe existing controls.",
        "decision_options": [
            {"option": "accept", "cost": "None", "effort": "low",
             "timeline": "Immediate", "residual_risk": "Full risk retained."},
            {"option": "mitigate", "cost": "Engineering time", "effort": "medium",
             "timeline": "30 days", "residual_risk": "Reduced but nonzero."},
            {"option": "transfer", "cost": "Insurance premium", "effort": "low",
             "timeline": "60 days", "residual_risk": "Financial exposure transferred."},
            {"option": "avoid", "cost": "Service redesign", "effort": "high",
             "timeline": "6 months", "residual_risk": "Risk eliminated here."},
        ],
        "assumptions": ["Attack frequency assumption"],
        "missing_context": missing_context or [],
        "confidence": confidence,
    })


def test_translation_creates_statement_per_solo_finding(
    session, project, payment_context
):
    f1 = make_finding(session, project, "SQL Injection", "Payment API")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    client = FakeLlm([
        statement_payload(financial_range=money_range()),
        statement_payload(),
    ])

    statements = run_translation(session, project, client=client)

    assert len(statements) == 2
    keys = {s.statement_key for s in statements}
    assert keys == {f"finding-{f1.id}", f"finding-{f2.id}"}
    assert all(s.version == 1 for s in statements)
    assert all(s.status == StatementStatus.draft for s in statements)

    matched = next(s for s in statements if s.statement_key == f"finding-{f1.id}")
    assert matched.likelihood_level == "high"
    assert matched.confidence == "medium"
    assert matched.content["impact"]["financial_range"]["low"] == 100_000
    assert matched.source_finding_ids == [f1.id]


def test_unmatched_asset_caps_confidence_and_strips_range(session, project):
    finding = make_finding(session, project, "MFA bypass", "mail.example.com")
    client = FakeLlm([
        statement_payload(financial_range=money_range(), confidence="medium"),
    ])

    statements = run_translation(session, project, client=client)

    assert len(statements) == 1
    statement = statements[0]
    assert statement.confidence == "low"
    assert statement.content["impact"]["financial_range"] is None
    assert any(
        "No business context matched" in m for m in statement.missing_context
    )


def test_matched_asset_without_revenue_strips_range(session, tenant_a, project):
    asset = Asset(tenant_id=tenant_a.id, name="Inventory DB")
    session.add(asset)
    session.commit()
    finding = make_finding(session, project, "Default creds", "Inventory DB")
    client = FakeLlm([
        statement_payload(financial_range=money_range()),
    ])

    statements = run_translation(session, project, client=client)

    statement = statements[0]
    assert statement.content["impact"]["financial_range"] is None
    assert any(
        "No revenue stream linked" in m for m in statement.missing_context
    )


def test_missing_context_categories_propagate(session, project, payment_context):
    finding = make_finding(session, project, "SQL Injection", "Payment API")
    client = FakeLlm([statement_payload()])

    statements = run_translation(session, project, client=client)

    missing = statements[0].missing_context
    assert "Missing business context: processes for the affected asset." in missing
    assert "Missing business context: data_types for the affected asset." in missing


def test_regenerate_retires_draft_and_increments_version(
    session, project, payment_context
):
    finding = make_finding(session, project, "SQL Injection", "Payment API")
    first = run_translation(
        session, project, client=FakeLlm([statement_payload()])
    )
    second = run_translation(
        session, project, client=FakeLlm([statement_payload(title="Updated title")])
    )

    assert second[0].version == 2
    assert second[0].title == "Updated title"
    session.refresh(first[0])
    assert first[0].status == StatementStatus.retired

    rows = list(
        session.scalars(
            select(RiskStatement).where(
                RiskStatement.statement_key == f"finding-{finding.id}"
            )
        ).all()
    )
    assert len(rows) == 2


def test_confirmed_group_and_solo_finding_coverage(session, project):
    f1 = make_finding(session, project, "SQL Injection", "Payment API")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    f3 = make_finding(session, project, "TLS 1.0", "vpn.example.com")
    group = FindingGroup(
        tenant_id=project.tenant_id,
        project_id=project.id,
        finding_ids=[f1.id, f2.id],
        group_type=GroupType.attack_path,
        rationale="Chain to takeover",
        combined_severity="Critical",
        status=GroupStatus.confirmed,
    )
    session.add(group)
    session.commit()

    client = FakeLlm([
        statement_payload(title="Chained account takeover"),
        statement_payload(title="Weak transport encryption"),
    ])
    statements = run_translation(session, project, client=client)

    assert len(statements) == 2
    group_statement = next(
        s for s in statements if s.statement_key == f"group-{group.id}"
    )
    assert group_statement.group_id == group.id
    assert group_statement.source_finding_ids == [f1.id, f2.id]

    solo = next(s for s in statements if s.statement_key == f"finding-{f3.id}")
    assert solo.group_id is None
    assert solo.source_finding_ids == [f3.id]


def test_proposed_groups_are_not_translated(session, project):
    f1 = make_finding(session, project, "SQL Injection", "Payment API")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    session.add(FindingGroup(
        tenant_id=project.tenant_id,
        project_id=project.id,
        finding_ids=[f1.id, f2.id],
        group_type=GroupType.attack_path,
        rationale="Chain",
        combined_severity="Critical",
        status=GroupStatus.proposed,
    ))
    session.commit()

    statements = run_translation(
        session, project, client=FakeLlm([statement_payload(), statement_payload()])
    )
    assert {s.statement_key for s in statements} == {
        f"finding-{f1.id}", f"finding-{f2.id}"
    }


def test_disordered_range_triggers_retry(session, project, payment_context):
    make_finding(session, project, "SQL Injection", "Payment API")
    bad_range = dict(money_range(), low=500_000, high=100_000)
    client = FakeLlm([
        statement_payload(financial_range=bad_range),
        statement_payload(financial_range=money_range()),
    ])

    statements = run_translation(session, project, client=client)

    assert len(client.calls) == 2
    assert statements[0].content["impact"]["financial_range"]["high"] == 500_000


def test_missing_decision_option_triggers_retry(session, project, payment_context):
    make_finding(session, project, "SQL Injection", "Payment API")
    incomplete = json.loads(statement_payload())
    incomplete["decision_options"] = [
        o for o in incomplete["decision_options"] if o["option"] != "transfer"
    ]
    client = FakeLlm([
        json.dumps(incomplete),
        statement_payload(),
    ])

    statements = run_translation(session, project, client=client)

    assert len(client.calls) == 2
    assert len(statements[0].content["decision_options"]) == 4


def test_translation_without_findings_raises(session, project):
    with pytest.raises(TranslationError):
        run_translation(session, project, client=FakeLlm([]))
