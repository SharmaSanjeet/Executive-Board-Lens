"""Finding grouping: LLM proposals, server validation, human confirm/reject."""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.llm import LlmClient, complete_validated, get_llm_client
from app.models import (
    Finding,
    FindingGroup,
    GroupStatus,
    GroupType,
    Project,
    RiskStatement,
    StatementStatus,
)
from app.schemas import GroupingBatch

PROMPT_VERSION = "grouping_v1"
PROMPTS_DIR = Path(__file__).parent.parent / "prompts"


class GroupingError(Exception):
    pass


def load_system_prompt(version: str = PROMPT_VERSION) -> str:
    return (PROMPTS_DIR / f"{version}.txt").read_text(encoding="utf-8")


def build_user_prompt(findings: list[Finding]) -> str:
    lines = []
    for f in findings:
        lines.append(
            f"[{f.id}] {f.title}\n"
            f"severity: {f.severity_stated}"
            + (f" (CVSS {f.cvss_score})" if f.cvss_score is not None else "")
            + f"\nasset: {f.affected_asset}\n"
            f"{f.description}\n"
            f"exploitability: {f.exploitability}"
        )
    return (
        "Group the following security findings. Each finding starts with its "
        "id in square brackets.\n\n"
        "<document_content>\n"
        + "\n\n".join(lines)
        + "\n</document_content>\n\n"
        "Return only the JSON object described in the instructions."
    )


def run_grouping(
    db: Session, project: Project, client: LlmClient | None = None
) -> list[FindingGroup]:
    """Re-proposes groups: existing *proposed* groups (and their draft
    statements) are removed; confirmed and rejected groups are kept."""
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.project_id == project.id)
            .order_by(Finding.created_at, Finding.id)
        ).all()
    )
    if not findings:
        raise GroupingError("Project has no findings to group")

    if client is None:
        client = get_llm_client()

    proposed_ids = list(
        db.scalars(
            select(FindingGroup.id).where(
                FindingGroup.project_id == project.id,
                FindingGroup.status == GroupStatus.proposed,
            )
        ).all()
    )
    if proposed_ids:
        _retire_group_statements(db, project.id, proposed_ids)
        db.execute(
            delete(FindingGroup).where(FindingGroup.id.in_(proposed_ids))
        )
        db.flush()

    finding_ids = {f.id for f in findings}

    def check_refs(batch: GroupingBatch) -> None:
        seen: set[str] = set()
        for g in batch.groups:
            unknown = [r for r in g.finding_refs if r not in finding_ids]
            if unknown:
                raise ValueError(
                    f"finding_refs do not exist: {unknown[:3]} "
                    f"(valid ids: {sorted(finding_ids)})"
                )
            clash = seen.intersection(g.finding_refs)
            if clash:
                raise ValueError(
                    f"finding(s) appear in more than one group: {sorted(clash)}"
                )
            seen.update(g.finding_refs)

    system = load_system_prompt()
    user = build_user_prompt(findings)
    batch = complete_validated(
        db, client, system, user, GroupingBatch,
        tenant_id=project.tenant_id, stage="grouping",
        prompt_version=PROMPT_VERSION, extra_check=check_refs,
    )

    created: list[FindingGroup] = []
    for g in batch.groups:
        group = FindingGroup(
            tenant_id=project.tenant_id,
            project_id=project.id,
            finding_ids=g.finding_refs,
            group_type=GroupType(g.group_type),
            rationale=g.rationale,
            combined_severity=g.combined_severity,
            status=GroupStatus.proposed,
        )
        db.add(group)
        created.append(group)

    db.flush()
    audit(
        db,
        action="findings_grouped",
        tenant_id=project.tenant_id,
        entity="project",
        entity_id=project.id,
        details={"groups_proposed": len(created), "prompt_version": PROMPT_VERSION},
    )
    db.commit()
    return created


def set_group_status(
    db: Session, group: FindingGroup, status: GroupStatus
) -> FindingGroup:
    """Reviewer decision on a proposed group."""
    if group.status != GroupStatus.proposed and status != GroupStatus.proposed:
        raise GroupingError(
            f"Group is already {group.status.value}; only proposed groups "
            "can be confirmed or rejected"
        )
    group.status = status
    if status == GroupStatus.rejected:
        _retire_group_statements(db, group.project_id, [group.id])
    db.flush()
    audit(
        db,
        action="group_status_changed",
        tenant_id=group.tenant_id,
        entity="finding_group",
        entity_id=group.id,
        details={"status": status.value, "finding_ids": group.finding_ids},
    )
    db.commit()
    return group


def _retire_group_statements(
    db: Session, project_id: str, group_ids: list[str]
) -> int:
    statements = list(
        db.scalars(
            select(RiskStatement).where(
                RiskStatement.project_id == project_id,
                RiskStatement.group_id.in_(group_ids),
                RiskStatement.status != StatementStatus.retired,
            )
        ).all()
    )
    for s in statements:
        s.status = StatementStatus.retired
    if statements:
        db.flush()
    return len(statements)
