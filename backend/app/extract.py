"""Extraction pipeline: LLM + schema validation with retry, full call logging."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.llm import LlmClient, LlmResponse, get_llm_client
from app.models import Document, DocumentStatus, Finding, LlmCallLog, RawExtractItem

PROMPT_VERSION = "extraction_v1"
PROMPTS_DIR = Path(__file__).parent.parent / "prompts"
MAX_ATTEMPTS = 3
CHUNK_CHAR_LIMIT = 12000

from app.schemas import ExtractionBatch  # noqa: E402


class ExtractionError(Exception):
    pass


def load_system_prompt(version: str = PROMPT_VERSION) -> str:
    path = PROMPTS_DIR / f"{version}.txt"
    return path.read_text(encoding="utf-8")


def build_user_prompt(items: list[RawExtractItem]) -> str:
    lines = []
    for item in items:
        location = []
        if item.page is not None:
            location.append(f"page {item.page}")
        if item.section:
            location.append(f"section '{item.section}'")
        loc = f" ({', '.join(location)})" if location else ""
        lines.append(f"[{item.item_index}]{loc}\n{item.text}")
    return (
        "Extract the security findings from the following report items. "
        "Each item starts with its id in square brackets.\n\n"
        "<document_content>\n"
        + "\n\n".join(lines)
        + "\n</document_content>\n\n"
        "Return only the JSON object described in the instructions."
    )


def parse_json_block(text: str) -> dict:
    """Accepts raw JSON or a fenced ```json block."""
    stripped = text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", stripped, re.S)
    candidate = fenced.group(1) if fenced else stripped
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("Response is not a JSON object")
    return parsed


def _chunk_items(items: list[RawExtractItem]) -> list[list[RawExtractItem]]:
    chunks: list[list[RawExtractItem]] = []
    current: list[RawExtractItem] = []
    size = 0
    for item in items:
        if current and size + len(item.text) > CHUNK_CHAR_LIMIT:
            chunks.append(current)
            current = []
            size = 0
        current.append(item)
        size += len(item.text)
    if current:
        chunks.append(current)
    return chunks


def _log_call(
    db: Session,
    document: Document,
    response: LlmResponse,
    duration_ms: int,
    outcome: str,
) -> None:
    db.add(
        LlmCallLog(
            tenant_id=document.tenant_id,
            stage="extraction",
            prompt_version=PROMPT_VERSION,
            model=response.model,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            duration_ms=duration_ms,
            validation_outcome=outcome,
        )
    )


def _extract_chunk(
    db: Session, client: LlmClient, document: Document, items: list[RawExtractItem]
) -> ExtractionBatch:
    system = load_system_prompt()
    user = build_user_prompt(items)
    feedback = ""
    last_error = ""

    for attempt in range(1, MAX_ATTEMPTS + 1):
        prompt = user + (f"\n\nYour previous response was invalid: {last_error}\n"
                         "Return corrected JSON only." if feedback else "")
        start = time.perf_counter()
        response = client.complete(system, prompt)
        duration_ms = int((time.perf_counter() - start) * 1000)

        try:
            parsed = parse_json_block(response.text)
            batch = ExtractionBatch.model_validate(parsed)
            invalid = [
                f.title for f in batch.findings
                if any(r < 0 or r >= len(items) for r in f.item_refs)
            ]
            if invalid:
                raise ValueError(
                    f"item_refs out of range for findings: {invalid[:3]} "
                    f"(valid ids: 0-{len(items) - 1})"
                )
            _log_call(db, document, response, duration_ms, "valid")
            return batch
        except (ValueError, ValidationError, json.JSONDecodeError) as exc:
            last_error = str(exc)[:500]
            _log_call(db, document, response, duration_ms, f"invalid_attempt_{attempt}")
            feedback = last_error

    raise ExtractionError(
        f"Extraction failed after {MAX_ATTEMPTS} attempts for a chunk of "
        f"document {document.filename}: {last_error}"
    )


def run_extraction(db: Session, document: Document, client: LlmClient | None = None) -> list[Finding]:
    """Runs LLM extraction over the document's raw items, replacing prior findings."""
    items = list(
        db.scalars(
            select(RawExtractItem)
            .where(RawExtractItem.document_id == document.id)
            .order_by(RawExtractItem.item_index)
        ).all()
    )
    if not items:
        raise ExtractionError("Document has no ingested raw items")

    if client is None:
        client = get_llm_client()

    db.execute(delete(Finding).where(Finding.document_id == document.id))
    document.status = DocumentStatus.extracting
    db.flush()

    created: list[Finding] = []
    try:
        for chunk in _chunk_items(items):
            batch = _extract_chunk(db, client, document, chunk)
            index_by_id = {item.item_index: item for item in chunk}
            for extracted in batch.findings:
                refs = [index_by_id[r] for r in extracted.item_refs]
                source_ref = {
                    "document_id": document.id,
                    "filename": document.filename,
                    "pages": sorted({r.page for r in refs if r.page is not None}),
                    "sections": sorted({r.section for r in refs if r.section}),
                }
                finding = Finding(
                    tenant_id=document.tenant_id,
                    document_id=document.id,
                    project_id=document.project_id,
                    source_ref=source_ref,
                    title=extracted.title.strip(),
                    description=extracted.description,
                    affected_asset=extracted.affected_asset,
                    severity_stated=extracted.severity_stated,
                    cvss_score=extracted.cvss_score,
                    cvss_vector=extracted.cvss_vector,
                    exploitability=extracted.exploitability,
                    evidence=extracted.evidence,
                    remediation=extracted.remediation,
                    extraction_confidence=extracted.extraction_confidence,
                )
                db.add(finding)
                created.append(finding)
    except ExtractionError:
        document.status = DocumentStatus.failed
        db.commit()
        raise

    document.status = DocumentStatus.extracted
    db.flush()
    audit(
        db,
        action="document_extracted",
        tenant_id=document.tenant_id,
        entity="document",
        entity_id=document.id,
        details={"findings": len(created), "prompt_version": PROMPT_VERSION},
    )
    db.commit()
    return created
