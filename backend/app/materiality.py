"""Deterministic materiality determination engine.

Decision support, never a legal conclusion: the engine gathers factors
from the incident's IR-workspace findings and the tenant's business
context so the disclosure committee can make its call with a documented,
evidence-linked trail. Same inputs always produce the same factors —
that reproducibility is the point.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    Asset,
    ContextLink,
    DataType,
    Finding,
    Incident,
    MaterialityThreshold,
    Regulation,
    RiskStatement,
    StatementStatus,
)

RECOMMENDATION_VALUES = ("material_indicated", "not_indicated", "inconclusive")
CONFIDENCE_VALUES = ("high", "medium", "low")

AMOUNT_RE = re.compile(
    r"[$€£]?\s*([\d,]+(?:\.\d+)?)\s*(thousand|million|billion|[kKmMbB])?\b"
)
MULTIPLIERS = {
    "k": 1_000,
    "m": 1_000_000,
    "b": 1_000_000_000,
    "thousand": 1_000,
    "million": 1_000_000,
    "billion": 1_000_000_000,
}

COMMITTEE_QUESTIONS = [
    "How many records or data subjects are affected?",
    "Was data actually exfiltrated, or only accessible?",
    "What is the current containment and recovery status?",
    "Are law enforcement or regulators already engaged?",
]


def parse_amount(text: str) -> int | None:
    """Best-effort parse of a threshold like '$1.5M annualized loss'."""
    match = AMOUNT_RE.search(text or "")
    if not match:
        return None
    try:
        base = float(match.group(1).replace(",", ""))
    except ValueError:
        return None
    suffix = (match.group(2) or "").lower()
    return int(base * MULTIPLIERS.get(suffix, 1))


def fmt_amount(amount: int) -> str:
    if amount >= 1_000_000:
        return f"${amount / 1_000_000:.1f}M"
    if amount >= 1_000:
        return f"${amount / 1_000:.0f}K"
    return f"${amount}"


def _norm(name: str) -> str:
    return re.sub(r"\s+", " ", (name or "").strip().lower())


@dataclass
class BriefResult:
    recommendation: str
    confidence: str
    summary: str
    factors: list[dict] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    committee_questions: list[str] = field(
        default_factory=lambda: list(COMMITTEE_QUESTIONS)
    )


def _factor(
    dimension: str, direction: str, statement: str, evidence: list[str]
) -> dict:
    return {
        "dimension": dimension,
        "direction": direction,
        "statement": statement,
        "evidence": evidence,
    }


def _matched_assets(db: Session, tenant_id: str, findings: list[Finding]) -> list[Asset]:
    assets = list(
        db.scalars(select(Asset).where(Asset.tenant_id == tenant_id)).all()
    )
    if not assets or not findings:
        return []
    by_name = {_norm(a.name): a for a in assets}
    matched: dict[str, Asset] = {}
    for finding in findings:
        target = _norm(finding.affected_asset)
        if not target:
            continue
        for name, asset in by_name.items():
            if name and (name in target or target in name):
                matched[name] = asset
    return list(matched.values())


def _linked(
    db: Session, tenant_id: str, asset_ids: list[str]
) -> tuple[list[DataType], list[Regulation]]:
    data_types: dict[str, DataType] = {}
    regulations: dict[str, Regulation] = {}
    if asset_ids:
        links = list(
            db.scalars(
                select(ContextLink).where(
                    ContextLink.tenant_id == tenant_id,
                    ContextLink.asset_id.in_(asset_ids),
                )
            ).all()
        )
        dt_ids = {l.data_type_id for l in links if l.data_type_id}
        reg_ids = {l.regulation_id for l in links if l.regulation_id}
        for dt in db.scalars(
            select(DataType).where(DataType.id.in_(dt_ids))
        ).all():
            data_types[dt.id] = dt
        if dt_ids:
            dt_links = list(
                db.scalars(
                    select(ContextLink).where(
                        ContextLink.tenant_id == tenant_id,
                        ContextLink.data_type_id.in_(dt_ids),
                        ContextLink.regulation_id.is_not(None),
                    )
                ).all()
            )
            reg_ids |= {l.regulation_id for l in dt_links}
        for reg in db.scalars(
            select(Regulation).where(Regulation.id.in_(reg_ids))
        ).all():
            regulations[reg.id] = reg
    return list(data_types.values()), list(regulations.values())


def _statement_exposure(
    db: Session, project_id: str | None
) -> tuple[int, int, int]:
    """Sum low and high exposure across non-retired statements."""
    if not project_id:
        return 0, 0, 0
    statements = list(
        db.scalars(
            select(RiskStatement).where(
                RiskStatement.project_id == project_id,
                RiskStatement.status != StatementStatus.retired,
            )
        ).all()
    )
    total_low = total_high = count = 0
    for statement in statements:
        financial = ((statement.content or {}).get("impact") or {}).get(
            "financial_range"
        ) or {}
        low, high = financial.get("low"), financial.get("high")
        if isinstance(low, (int, float)) and isinstance(high, (int, float)):
            total_low += int(low)
            total_high += int(high)
            count += 1
    return total_low, total_high, count


def build_determination_brief(db: Session, incident: Incident) -> BriefResult:
    tenant_id = incident.tenant_id
    factors: list[dict] = []
    gaps: list[str] = []

    findings: list[Finding] = []
    if incident.project_id:
        findings = list(
            db.scalars(
                select(Finding).where(
                    Finding.tenant_id == tenant_id,
                    Finding.project_id == incident.project_id,
                )
            ).all()
        )
    if not findings:
        gaps.append(
            "No findings in the IR workspace yet — upload the IR report and "
            "extract findings before relying on this brief."
        )

    assets = _matched_assets(db, tenant_id, findings)
    if findings and not assets:
        gaps.append(
            "Affected assets could not be matched to business-context assets "
            "(name mismatch) — asset-dependent factors are missing."
        )

    data_types, regulations = _linked(
        db, tenant_id, [a.id for a in assets]
    )
    if assets and not data_types:
        gaps.append(
            "No data types linked to the affected assets in business context."
        )

    threshold_row = db.scalar(
        select(MaterialityThreshold).where(
            MaterialityThreshold.tenant_id == tenant_id,
            MaterialityThreshold.dimension.ilike("financial"),
        )
    )
    threshold = (
        parse_amount(threshold_row.value) if threshold_row is not None else None
    )
    has_threshold = threshold is not None and threshold > 0
    if threshold_row is not None and not has_threshold:
        gaps.append(
            f"Financial materiality threshold '{threshold_row.value}' could "
            "not be parsed into an amount — financial comparison skipped."
        )
    elif threshold_row is None:
        gaps.append(
            "No financial materiality threshold set in business context."
        )

    # --- factors ---

    for reg in sorted(regulations, key=lambda r: r.name):
        if not reg.disclosure_requirements:
            continue
        related = sorted(
            dt.name for dt in data_types
        )
        factors.append(
            _factor(
                "regulatory",
                "material",
                f"{reg.name} disclosure duties apply to data in scope: "
                f"{reg.disclosure_requirements[:200]}",
                [f"regulation: {reg.name}"]
                + [f"data type: {n}" for n in related],
            )
        )

    for asset in sorted(assets, key=lambda a: a.name):
        if (asset.criticality or "").lower() in ("critical", "high"):
            factors.append(
                _factor(
                    "operational",
                    "material",
                    f"Affected asset '{asset.name}' is classified "
                    f"{asset.criticality} in business context.",
                    [f"asset: {asset.name} ({asset.criticality})"],
                )
            )

    severe = [
        f for f in findings
        if (f.severity_stated or "").lower() in ("critical", "high")
        or (f.cvss_score is not None and f.cvss_score >= 8.0)
    ]
    if severe:
        factors.append(
            _factor(
                "technical",
                "material",
                f"{len(severe)} of {len(findings)} findings are rated "
                "critical/high severity in the IR workspace.",
                [f"finding: {f.title}" for f in severe[:5]],
            )
        )

    total_low, total_high, stmt_count = _statement_exposure(
        db, incident.project_id
    )
    financial_comparable = has_threshold and stmt_count > 0
    if financial_comparable:
        if total_high >= threshold:
            factors.append(
                _factor(
                    "financial",
                    "material",
                    f"Aggregate estimated exposure {fmt_amount(total_low)}–"
                    f"{fmt_amount(total_high)} reaches the financial "
                    f"materiality threshold {fmt_amount(threshold)}.",
                    [
                        f"{stmt_count} risk statement(s) in the IR workspace",
                        f"threshold: {threshold_row.value}",
                    ],
                )
            )
        elif total_high < threshold // 2:
            factors.append(
                _factor(
                    "financial",
                    "immaterial",
                    f"Aggregate estimated exposure {fmt_amount(total_low)}–"
                    f"{fmt_amount(total_high)} is well below the financial "
                    f"materiality threshold {fmt_amount(threshold)}.",
                    [
                        f"{stmt_count} risk statement(s) in the IR workspace",
                        f"threshold: {threshold_row.value}",
                    ],
                )
            )
        else:
            factors.append(
                _factor(
                    "financial",
                    "neutral",
                    f"Aggregate estimated exposure {fmt_amount(total_low)}–"
                    f"{fmt_amount(total_high)} straddles the financial "
                    f"materiality threshold {fmt_amount(threshold)} — the "
                    "committee's judgment is decisive here.",
                    [
                        f"{stmt_count} risk statement(s) in the IR workspace",
                        f"threshold: {threshold_row.value}",
                    ],
                )
            )
    elif has_threshold and not findings:
        pass  # already covered by the no-findings gap
    elif has_threshold:
        gaps.append(
            "No quantified risk statements in the IR workspace — financial "
            "exposure could not be compared to the threshold."
        )

    if data_types and not regulations:
        gaps.append(
            "Data types are in scope but no regulations are linked to them "
            "in business context."
        )

    # --- recommendation ---

    material_factors = [f for f in factors if f["direction"] == "material"]
    immaterial_factors = [f for f in factors if f["direction"] == "immaterial"]
    strong_material = any(
        f["dimension"] == "regulatory" for f in material_factors
    ) or any(f["dimension"] == "financial" for f in material_factors)

    if strong_material:
        recommendation = "material_indicated"
    elif (
        immaterial_factors
        and not any(f["dimension"] == "regulatory" for f in factors)
    ):
        recommendation = "not_indicated"
    else:
        recommendation = "inconclusive"

    evidence_dimensions = sum(
        (
            bool(data_types),
            financial_comparable,
            bool(assets),
        )
    )
    if evidence_dimensions >= 2 and len(gaps) <= 1:
        confidence = "high"
    elif evidence_dimensions >= 1:
        confidence = "medium"
    else:
        confidence = "low"

    material_count = len(material_factors)
    immaterial_count = len(immaterial_factors)
    summary = (
        f"{material_count} material-leaning and {immaterial_count} "
        f"immaterial-leaning factors across "
        f"{len({f['dimension'] for f in factors}) or 'no'} dimensions. "
    )
    if recommendation == "material_indicated":
        summary += (
            "Factors indicating materiality are present; the committee "
            "should weigh them against the evidence gaps below."
        )
    elif recommendation == "not_indicated":
        summary += (
            "No regulatory or threshold-reaching factors found; treat as "
            "support for an immateriality conclusion, subject to the gaps."
        )
    else:
        summary += (
            "The evidence does not clearly point either way — resolve the "
            "gaps below before the committee decides."
        )
    if gaps:
        summary += f" {len(gaps)} evidence gap(s) remain."

    return BriefResult(
        recommendation=recommendation,
        confidence=confidence,
        summary=summary,
        factors=factors,
        gaps=gaps,
    )
