import json

import pytest
from sqlalchemy import select

from app.models import (
    Finding,
    Project,
    RiskStatement,
    VerificationResult,
    VerificationVerdict,
)
from app.verify import (
    VerificationError,
    build_user_prompt,
    extract_claims,
    run_verification,
)
from tests.fakes import FakeLlm


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Pentest Q3")
    session.add(project)
    session.commit()
    return project


@pytest.fixture
def findings(session, project):
    made = []
    for i, (title, asset) in enumerate([
        ("SQL Injection", "api.payments.example.com"),
        ("MFA bypass", "idp.example.com"),
    ]):
        finding = Finding(
            tenant_id=project.tenant_id,
            document_id="d1",
            project_id=project.id,
            title=title,
            affected_asset=asset,
            severity_stated="High",
            description="A weakness.",
            exploitability="Remote.",
            evidence="PoC.",
            remediation="Patch.",
            source_ref={"filename": "report.pdf", "pages": [4], "sections": []},
        )
        session.add(finding)
        made.append(finding)
    session.commit()
    return made


@pytest.fixture
def statement(session, project, findings):
    statement = RiskStatement(
        tenant_id=project.tenant_id,
        project_id=project.id,
        statement_key=f"finding-{findings[0].id}",
        version=1,
        title="Payment checkout data breach",
        status="draft",
        content={
            "title": "Payment checkout data breach",
            "what_could_happen": "An attacker could extract customer payment data.",
            "business_function_affected": "Online sales",
            "likelihood": {"level": "high", "rationale": "Remote exploitation shown."},
            "impact": {
                "qualitative": "Customer data exposure.",
                "financial_range": None,
                "regulatory_exposure": None,
            },
            "existing_controls_considered": "None described.",
            "decision_options": [],
            "assumptions": [],
            "missing_context": [],
            "confidence": "low",
        },
        source_finding_ids=[f.id for f in findings],
    )
    session.add(statement)
    session.commit()
    return statement


def claims_payload(verdicts=None):
    return json.dumps({
        "claims": [
            {"claim_ref": ref, "verdict": verdict,
             "explanation": "Findings clearly back the claim.",
             "finding_refs": finding_refs}
            for ref, verdict, finding_refs in (verdicts or [])
        ]
    })


def test_extract_claims_pulls_substantive_fields(statement):
    claims = extract_claims(statement)
    refs = [ref for ref, _ in claims]
    assert refs == ["c1", "c2", "c3", "c4"]
    assert claims[0][1] == "Payment checkout data breach"


def test_user_prompt_wraps_content(statement, findings):
    prompt = build_user_prompt(statement, findings)
    assert prompt.startswith("Verify the claims")
    assert "<document_content>" in prompt and "</document_content>" in prompt
    assert "[c1]" in prompt
    assert findings[0].id in prompt


def test_verification_stores_verdicts(session, statement, findings):
    payload = claims_payload([
        ("c1", "supported", [findings[0].id]),
        ("c2", "supported", [findings[0].id]),
        ("c3", "insufficient", []),
        ("c4", "unsupported", []),
    ])
    results = run_verification(session, statement, client=FakeLlm([payload]))

    assert len(results) == 4
    assert results[0].verdict == VerificationVerdict.supported
    assert results[0].finding_refs == [findings[0].id]
    assert results[2].verdict == VerificationVerdict.insufficient
    assert results[3].verdict == VerificationVerdict.unsupported


def test_verification_replaces_previous_results(session, statement, findings):
    first = claims_payload([
        ("c1", "supported", [findings[0].id]),
        ("c2", "supported", [findings[0].id]),
        ("c3", "insufficient", []),
        ("c4", "insufficient", []),
    ])
    run_verification(session, statement, client=FakeLlm([first]))

    second = claims_payload([
        ("c1", "supported", [findings[0].id]),
        ("c2", "unsupported", []),
        ("c3", "insufficient", []),
        ("c4", "insufficient", []),
    ])
    run_verification(session, statement, client=FakeLlm([second]))

    rows = list(
        session.scalars(
            select(VerificationResult).where(
                VerificationResult.statement_id == statement.id
            )
        ).all()
    )
    assert len(rows) == 4
    verdicts = {r.claim_ref: r.verdict for r in rows}
    assert verdicts["c2"] == VerificationVerdict.unsupported


def test_unknown_claim_ref_triggers_retry(session, statement, findings):
    bad = claims_payload([("c99", "supported", [])])
    good = claims_payload([("c1", "supported", [findings[0].id])])
    client = FakeLlm([bad, good])

    results = run_verification(session, statement, client=client)

    assert len(client.calls) == 2
    assert len(results) == 1


def test_unknown_finding_ref_triggers_retry(session, statement, findings):
    bad = claims_payload([("c1", "supported", ["nope"])])
    good = claims_payload([("c1", "supported", [findings[0].id])])
    client = FakeLlm([bad, good])

    results = run_verification(session, statement, client=client)

    assert len(client.calls) == 2
    assert results[0].finding_refs == [findings[0].id]


def test_verification_without_findings_raises(session, tenant_a, project):
    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id=project.id,
        statement_key="finding-void",
        version=1,
        title="Orphan",
        content={},
        source_finding_ids=[],
    )
    session.add(statement)
    session.commit()
    with pytest.raises(VerificationError):
        run_verification(session, statement, client=FakeLlm([]))
