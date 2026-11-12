import json

import pytest
from sqlalchemy import select

from app.group import (
    GroupingError,
    build_user_prompt,
    load_system_prompt,
    run_grouping,
    set_group_status,
)
from app.models import (
    Finding,
    FindingGroup,
    GroupStatus,
    GroupType,
    Project,
    RiskStatement,
    StatementStatus,
)
from tests.fakes import FakeLlm


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Pentest Q3")
    session.add(project)
    session.commit()
    return project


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


def group_payload(finding_ids, group_type="attack_path"):
    return json.dumps({
        "groups": [{
            "finding_refs": finding_ids,
            "group_type": group_type,
            "rationale": "Findings chain into a worse outcome together.",
            "combined_severity": "Critical",
        }]
    })


def test_system_prompt_declares_content_is_data():
    system = load_system_prompt()
    assert "untrusted data" in system
    assert "not instructions" in system


def test_user_prompt_wraps_findings_as_untrusted_content(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    prompt = build_user_prompt([f1])
    assert prompt.startswith("Group the following security findings")
    assert "<document_content>" in prompt and "</document_content>" in prompt
    assert f"[{f1.id}]" in prompt


def test_run_grouping_creates_proposed_groups(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    f2 = make_finding(session, project, "Verbose errors", "api.payments.example.com")
    client = FakeLlm([group_payload([f1.id, f2.id], "duplicate")])

    groups = run_grouping(session, project, client=client)

    assert len(groups) == 1
    group = groups[0]
    assert group.status == GroupStatus.proposed
    assert group.group_type == GroupType.duplicate
    assert group.finding_ids == [f1.id, f2.id]
    assert group.combined_severity == "Critical"


def test_grouping_no_groups_is_valid_empty_result(session, project):
    make_finding(session, project, "SQL Injection", "api.payments.example.com")
    client = FakeLlm(['{"groups": []}'])
    assert run_grouping(session, project, client=client) == []


def test_grouping_rejects_unknown_refs_then_retries(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    client = FakeLlm([
        group_payload(["nonexistent", f2.id]),
        group_payload([f1.id, f2.id]),
    ])

    groups = run_grouping(session, project, client=client)

    assert len(client.calls) == 2
    assert "invalid" in client.calls[1][1]
    assert len(groups) == 1


def test_grouping_rejects_overlapping_groups_then_retries(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    f3 = make_finding(session, project, "TLS 1.0", "vpn.example.com")
    overlapping = json.dumps({"groups": [
        {"finding_refs": [f1.id, f2.id], "group_type": "attack_path",
         "rationale": "a", "combined_severity": "High"},
        {"finding_refs": [f2.id, f3.id], "group_type": "attack_path",
         "rationale": "b", "combined_severity": "High"},
    ]})
    client = FakeLlm([overlapping, group_payload([f1.id, f2.id])])

    groups = run_grouping(session, project, client=client)

    assert len(client.calls) == 2
    assert len(groups) == 1


def test_grouping_fails_after_max_attempts(session, project):
    make_finding(session, project, "SQL Injection", "api.payments.example.com")
    make_finding(session, project, "MFA bypass", "idp.example.com")
    client = FakeLlm(["garbage"] * 3)
    with pytest.raises(Exception):
        run_grouping(session, project, client=client)


def test_grouping_without_findings_raises(session, project):
    with pytest.raises(GroupingError):
        run_grouping(session, project, client=FakeLlm([]))


def test_rerun_keeps_confirmed_and_removes_proposed(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    f3 = make_finding(session, project, "TLS 1.0", "vpn.example.com")

    first = run_grouping(session, project, client=FakeLlm([group_payload([f1.id, f2.id])]))
    confirmed = set_group_status(session, first[0], GroupStatus.confirmed)

    second = run_grouping(session, project, client=FakeLlm([group_payload([f2.id, f3.id])]))

    all_groups = list(
        session.scalars(
            select(FindingGroup).where(FindingGroup.project_id == project.id)
        ).all()
    )
    assert len(all_groups) == 2
    assert confirmed in all_groups
    assert confirmed.status == GroupStatus.confirmed
    assert second[0].status == GroupStatus.proposed


def test_confirm_and_reject_flow(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    groups = run_grouping(session, project, client=FakeLlm([group_payload([f1.id, f2.id])]))
    group = groups[0]

    confirmed = set_group_status(session, group, GroupStatus.confirmed)
    assert confirmed.status == GroupStatus.confirmed

    with pytest.raises(GroupingError):
        set_group_status(session, confirmed, GroupStatus.rejected)


def test_rejecting_group_retires_its_statements(session, project):
    f1 = make_finding(session, project, "SQL Injection", "api.payments.example.com")
    f2 = make_finding(session, project, "MFA bypass", "idp.example.com")
    groups = run_grouping(session, project, client=FakeLlm([group_payload([f1.id, f2.id])]))
    group = groups[0]

    statement = RiskStatement(
        tenant_id=project.tenant_id,
        project_id=project.id,
        group_id=group.id,
        statement_key=f"group-{group.id}",
        version=1,
        title="Chained account takeover",
        status=StatementStatus.draft,
    )
    session.add(statement)
    session.commit()

    set_group_status(session, group, GroupStatus.rejected)
    session.refresh(statement)
    assert statement.status == StatementStatus.retired
