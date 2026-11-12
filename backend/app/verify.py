"""Verification pass: an independent LLM checks each statement claim against
the cited findings; verdicts are stored per claim."""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.llm import LlmClient, complete_validated, get_llm_client
from app.models import Finding, RiskStatement, VerificationResult, VerificationVerdict
from app.schemas import VerificationBatch

PROMPT_VERSION = "verification_v1"
PROMPTS_DIR = Path(__file__).parent.parent / "prompts"


class VerificationError(Exception):
    pass


def load_system_prompt(version: str = PROMPT_VERSION) -> str:
    return (PROMPTS_DIR / f"{version}.txt").read_text(encoding="utf-8")


def extract_claims(statement: RiskStatement) -> list[tuple[str, str]]:
    """(claim_ref, claim text) pairs for the substantive parts of a statement."""
    content = statement.content or {}
    candidates = [
        content.get("title", ""),
        content.get("what_could_happen", ""),
        (content.get("impact") or {}).get("qualitative", ""),
        (content.get("likelihood") or {}).get("rationale", ""),
        (content.get("impact") or {}).get("regulatory_exposure") or "",
    ]
    return [
        (f"c{i}", text.strip())
        for i, text in enumerate(candidates, start=1)
        if text and text.strip()
    ]


def _finding_block(finding: Finding) -> str:
    src = finding.source_ref or {}
    refs = []
    if src.get("pages"):
        refs.append("page(s) " + ", ".join(str(p) for p in src["pages"]))
    if src.get("sections"):
        refs.append("section(s) " + ", ".join(f"'{s}'" for s in src["sections"]))
    header = f"Finding {finding.id}"
    if refs:
        header += f" ({'; '.join(refs)})"
    return (
        f"{header}\n"
        f"severity: {finding.severity_stated}\n"
        f"asset: {finding.affected_asset}\n"
        f"description: {finding.description}\n"
        f"exploitability: {finding.exploitability}\n"
        f"evidence: {finding.evidence}"
    )


def build_user_prompt(statement: RiskStatement, findings: list[Finding]) -> str:
    claims = extract_claims(statement)
    claim_lines = [
        f"[{ref}] {text}" for ref, text in claims
    ]
    return (
        "Verify the claims of the following risk statement against the source "
        "findings.\n\n"
        "<document_content>\n"
        "RISK STATEMENT CLAIMS:\n"
        + "\n".join(claim_lines)
        + "\n\nSOURCE FINDINGS:\n"
        + "\n\n".join(_finding_block(f) for f in findings)
        + "\n</document_content>\n\n"
        "Return only the JSON object described in the instructions."
    )


def run_verification(
    db: Session, statement: RiskStatement, client: LlmClient | None = None
) -> list[VerificationResult]:
    if client is None:
        client = get_llm_client()

    finding_ids = statement.source_finding_ids or []
    findings = list(
        db.scalars(
            select(Finding).where(
                Finding.tenant_id == statement.tenant_id,
                Finding.id.in_(finding_ids),
            )
        ).all()
    )
    if not findings:
        raise VerificationError(
            "Statement cites no findings that exist; regenerate the statement first"
        )
    valid_ids = {f.id for f in findings}
    claim_refs = {ref for ref, _ in extract_claims(statement)}

    def check(batch: VerificationBatch) -> None:
        for c in batch.claims:
            if c.claim_ref not in claim_refs:
                raise ValueError(
                    f"unknown claim_ref '{c.claim_ref}' "
                    f"(valid: {sorted(claim_refs)})"
                )
            unknown = [r for r in c.finding_refs if r not in valid_ids]
            if unknown:
                raise ValueError(
                    f"finding_refs do not exist for claim '{c.claim_ref}': "
                    f"{unknown[:3]}"
                )

    system = load_system_prompt()
    user = build_user_prompt(statement, findings)
    batch = complete_validated(
        db, client, system, user, VerificationBatch,
        tenant_id=statement.tenant_id, stage="verification",
        prompt_version=PROMPT_VERSION, extra_check=check,
    )

    db.execute(
        delete(VerificationResult).where(
            VerificationResult.statement_id == statement.id
        )
    )
    db.flush()

    results = []
    for c in batch.claims:
        result = VerificationResult(
            tenant_id=statement.tenant_id,
            statement_id=statement.id,
            claim_ref=c.claim_ref,
            verdict=VerificationVerdict(c.verdict),
            explanation=c.explanation,
            finding_refs=c.finding_refs,
        )
        db.add(result)
        results.append(result)

    db.flush()
    verdicts = {r.claim_ref: r.verdict.value for r in results}
    audit(
        db,
        action="statement_verified",
        tenant_id=statement.tenant_id,
        entity="risk_statement",
        entity_id=statement.id,
        details={
            "claims": len(results),
            "verdicts": verdicts,
            "prompt_version": PROMPT_VERSION,
        },
    )
    db.commit()
    return results
