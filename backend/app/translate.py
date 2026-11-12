"""Risk statement translation: findings + business context -> board statement.

No false precision: financial ranges only when the matched context supports
them; unmatched assets cap confidence and suppress quantification.
"""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.context_service import context_for_finding
from app.llm import LlmClient, complete_validated, get_llm_client
from app.models import (
    Finding,
    FindingGroup,
    GroupStatus,
    MaterialityThreshold,
    Project,
    RiskAppetite,
    RiskStatement,
    StatementStatus,
)
from app.schemas import RiskStatementContent

PROMPT_VERSION = "translation_v1"
PROMPTS_DIR = Path(__file__).parent.parent / "prompts"
STATEMENT_SCHEMA_VERSION = "1.0"


class TranslationError(Exception):
    pass


def load_system_prompt(version: str = PROMPT_VERSION) -> str:
    return (PROMPTS_DIR / f"{version}.txt").read_text(encoding="utf-8")


def _finding_block(finding: Finding) -> str:
    src = finding.source_ref or {}
    refs = []
    if src.get("pages"):
        refs.append("page(s) " + ", ".join(str(p) for p in src["pages"]))
    if src.get("sections"):
        refs.append("section(s) " + ", ".join(f"'{s}'" for s in src["sections"]))
    header = f"Finding: {finding.title}"
    if refs:
        header += f" ({'; '.join(refs)})"
    return (
        f"{header}\n"
        f"severity: {finding.severity_stated}"
        + (f" (CVSS {finding.cvss_score})" if finding.cvss_score is not None else "")
        + f"\nasset: {finding.affected_asset}\n"
        f"description: {finding.description}\n"
        f"exploitability: {finding.exploitability}\n"
        f"evidence: {finding.evidence}\n"
        f"remediation: {finding.remediation}"
    )


def _format_money(value: int) -> str:
    return f"${value:,}"


def _context_section(merged: dict, appetite: list, materiality: list) -> str:
    lines = ["Organisation business context (trusted reference data):"]
    asset = merged["asset"]
    if asset is not None:
        lines.append(
            f"- Asset: {asset.name}"
            + (f", criticality {asset.criticality}" if asset.criticality else "")
            + (f", owner {asset.owner}" if asset.owner else "")
        )
    else:
        lines.append(
            f"- No business asset matches the affected asset "
            f"'{merged.get('asset_name_sought', '')}'."
        )
    for p in merged["processes"]:
        lines.append(f"- Business process: {p.name}" + (f" ({p.owner})" if p.owner else ""))
    for r in merged["revenue_streams"]:
        values = []
        for label, v in (
            ("low", r.annual_value_low),
            ("likely", r.annual_value_likely),
            ("high", r.annual_value_high),
        ):
            if v is not None:
                values.append(f"{label} {_format_money(v)}")
        annual = f", annual value {' / '.join(values)}" if values else ""
        lines.append(f"- Revenue stream: {r.name}{annual}")
    for d in merged["data_types"]:
        lines.append(f"- Data type: {d.name}")
    for reg in merged["regulations"]:
        extra = f" — {reg.disclosure_requirements}" if reg.disclosure_requirements else ""
        lines.append(f"- Regulation: {reg.name}{extra}")
    for a in appetite:
        lines.append(f"- Risk appetite: {a.dimension} threshold {a.threshold}")
    for m in materiality:
        lines.append(f"- Materiality: {m.dimension} {m.value}")
    if len(lines) == 1:
        lines.append("- No business context has been captured for this organisation.")
    return "\n".join(lines)


def _merge_context(contexts: list[dict]) -> dict:
    merged = {
        "matched": any(c["matched"] for c in contexts),
        "asset": next((c["asset"] for c in contexts if c["asset"] is not None), None),
        "asset_name_sought": ", ".join(
            c["asset_name_sought"] for c in contexts if c.get("asset_name_sought")
        ),
        "processes": [],
        "revenue_streams": [],
        "data_types": [],
        "regulations": [],
        "missing": set(),
    }
    for c in contexts:
        merged["missing"].update(c["missing"])
        for key in ("processes", "revenue_streams", "data_types", "regulations"):
            existing = {o.id for o in merged[key]}
            for obj in c[key]:
                if obj.id not in existing:
                    merged[key].append(obj)
                    existing.add(obj.id)
    merged["missing"] = sorted(merged["missing"])
    return merged


def _units(db: Session, project: Project) -> list[tuple[str, str | None, list[Finding]]]:
    """(statement_key, group_id, findings) for every risk the project holds."""
    findings = list(
        db.scalars(
            select(Finding).where(Finding.project_id == project.id)
        ).all()
    )
    if not findings:
        raise TranslationError("Project has no findings to translate")

    by_id = {f.id: f for f in findings}
    units: list[tuple[str, str | None, list[Finding]]] = []

    groups = list(
        db.scalars(
            select(FindingGroup).where(
                FindingGroup.project_id == project.id,
                FindingGroup.status == GroupStatus.confirmed,
            )
        ).all()
    )
    grouped_ids: set[str] = set()
    for g in groups:
        members = [by_id[fid] for fid in g.finding_ids if fid in by_id]
        if len(members) < 1:
            continue
        grouped_ids.update(m.id for m in members)
        units.append((f"group-{g.id}", g.id, members))

    for f in findings:
        if f.id not in grouped_ids:
            units.append((f"finding-{f.id}", None, [f]))
    return units


def run_translation(
    db: Session, project: Project, client: LlmClient | None = None
) -> list[RiskStatement]:
    """Generates (or regenerates) draft statements for every risk unit.

    Coverage rule: every finding ends up in exactly one statement - either its
    confirmed group's statement or its own. Previous drafts of the same
    statement_key are retired; approved versions are preserved.
    """
    if client is None:
        client = get_llm_client()

    units = _units(db, project)
    appetite = list(
        db.scalars(
            select(RiskAppetite).where(RiskAppetite.tenant_id == project.tenant_id)
        ).all()
    )
    materiality = list(
        db.scalars(
            select(MaterialityThreshold).where(
                MaterialityThreshold.tenant_id == project.tenant_id
            )
        ).all()
    )

    system = load_system_prompt()
    created: list[RiskStatement] = []

    for statement_key, group_id, members in units:
        contexts = [context_for_finding(db, f) for f in members]
        merged = _merge_context(contexts)

        doc = "<document_content>\n" + "\n\n".join(_finding_block(f) for f in members)
        doc += "\n</document_content>"
        user = (
            "Translate the following technical finding(s) into a business risk "
            "statement using the reference context.\n\n"
            + doc
            + "\n\n"
            + _context_section(merged, appetite, materiality)
            + "\n\nReturn only the JSON object described in the instructions."
        )

        content = complete_validated(
            db, client, system, user, RiskStatementContent,
            tenant_id=project.tenant_id, stage="translation",
            prompt_version=PROMPT_VERSION,
        )

        server_missing = []
        if not merged["matched"]:
            server_missing.append(
                "No business context matched the affected asset "
                f"({merged['asset_name_sought'] or 'unknown'}); the impact could "
                "not be quantified."
            )
            content.impact.financial_range = None
            content.confidence = "low"
        for category in merged["missing"]:
            server_missing.append(
                f"Missing business context: {category} for the affected asset."
            )
        missing_context = content.missing_context + [
            m for m in server_missing if m not in content.missing_context
        ]

        if merged["matched"] and not merged["revenue_streams"] and content.impact.financial_range is not None:
            content.impact.financial_range = None
            missing_context.append(
                "No revenue stream linked to the affected asset; the financial "
                "range was removed."
            )

        previous = list(
            db.scalars(
                select(RiskStatement).where(
                    RiskStatement.tenant_id == project.tenant_id,
                    RiskStatement.statement_key == statement_key,
                )
            ).all()
        )
        for s in previous:
            if s.status in (StatementStatus.draft, StatementStatus.changes_requested):
                s.status = StatementStatus.retired
        version = max((s.version for s in previous), default=0) + 1
        db.flush()

        statement = RiskStatement(
            tenant_id=project.tenant_id,
            project_id=project.id,
            group_id=group_id,
            statement_key=statement_key,
            version=version,
            title=content.title.strip(),
            status=StatementStatus.draft,
            likelihood_level=content.likelihood.level,
            confidence=content.confidence,
            content=content.model_dump(),
            source_finding_ids=[f.id for f in members],
            missing_context=missing_context,
            statement_schema_version=STATEMENT_SCHEMA_VERSION,
        )
        db.add(statement)
        created.append(statement)
        db.flush()
        audit(
            db,
            action="risk_statement_generated",
            tenant_id=project.tenant_id,
            entity="risk_statement",
            entity_id=statement.id,
            details={
                "statement_key": statement_key,
                "version": version,
                "group_id": group_id,
                "findings": len(members),
                "prompt_version": PROMPT_VERSION,
            },
        )

    db.commit()
    return created
