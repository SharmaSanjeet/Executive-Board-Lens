import json

import pytest
from sqlalchemy import select

from app.extract import (
    ExtractionError,
    build_user_prompt,
    parse_json_block,
    run_extraction,
)
from app.llm import LlmResponse
from app.models import Document, DocumentStatus, Finding, LlmCallLog, RawExtractItem
from tests.test_ingest import make_document  # noqa: F401
import samples_generator as sg


class FakeLlm:
    def __init__(self, responses: list[str]):
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str, max_tokens: int = 4096) -> LlmResponse:
        self.calls.append((system, user))
        return LlmResponse(
            text=self.responses.pop(0), model="fake-model",
            input_tokens=10, output_tokens=20,
        )


def valid_batch(item_refs: list[int], title="SQL Injection in Payment Checkout API"):
    return json.dumps({
        "findings": [{
            "item_refs": item_refs,
            "title": title,
            "description": "UNION-based SQL injection in order_id.",
            "affected_asset": "api.payments.meridianretail.com",
            "severity_stated": "Critical",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "exploitability": "Unauthenticated remote exploitation.",
            "evidence": "UNION SELECT returned database rows.",
            "remediation": "Parameterised queries.",
            "extraction_confidence": "high",
        }]
    })


@pytest.fixture
def pdf_document(session, make_document):  # noqa: F811
    doc = make_document("report.pdf")
    from app.ingest import ingest_document

    ingest_document(session, doc, sg.build_pdf())
    return doc


def test_user_prompt_wraps_content_and_lists_item_ids(pdf_document, session):
    items = list(
        session.scalars(
            select(RawExtractItem)
            .where(RawExtractItem.document_id == pdf_document.id)
            .order_by(RawExtractItem.item_index)
        ).all()
    )
    prompt = build_user_prompt(items)
    assert prompt.startswith("Extract the security findings")
    assert "<document_content>" in prompt and "</document_content>" in prompt
    assert "[0]" in prompt
    assert "page 4" in prompt


def test_system_prompt_declares_content_is_data():
    from app.extract import load_system_prompt

    system = load_system_prompt()
    assert "untrusted data" in system
    assert "not instructions" in system


def test_parse_json_block_accepts_fenced_json():
    assert parse_json_block('```json\n{"findings": []}\n```') == {"findings": []}
    assert parse_json_block('{"findings": []}') == {"findings": []}


def test_extraction_creates_findings_with_source_refs(
    session, pdf_document, make_document  # noqa: F811
):
    client = FakeLlm([valid_batch([3])])
    findings = run_extraction(session, pdf_document, client=client)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.title == "SQL Injection in Payment Checkout API"
    assert finding.severity_stated == "Critical"
    assert finding.cvss_score == 9.8
    # item 3 is page 4 of the PDF
    assert finding.source_ref["pages"] == [4]
    assert finding.source_ref["filename"] == "report.pdf"
    assert pdf_document.status == DocumentStatus.extracted


def test_extraction_retries_invalid_then_succeeds(session, pdf_document):
    client = FakeLlm([
        '{"findings": [{"title": "No refs field"}]}',   # missing item_refs -> invalid
        "not json at all",                                # unparseable
        valid_batch([3]),
    ])
    findings = run_extraction(session, pdf_document, client=client)

    assert len(client.calls) == 3
    assert len(findings) == 1
    assert "invalid" in client.calls[1][1]  # retry prompt contains the error
    logs = list(session.scalars(select(LlmCallLog)))
    assert [l.validation_outcome for l in logs] == [
        "invalid_attempt_1", "invalid_attempt_2", "valid",
    ]


def test_extraction_fails_after_max_attempts(session, pdf_document):
    client = FakeLlm(["garbage"] * 3)
    with pytest.raises(ExtractionError):
        run_extraction(session, pdf_document, client=client)
    assert pdf_document.status == DocumentStatus.failed


def test_extraction_replaces_previous_findings(session, pdf_document):
    run_extraction(session, pdf_document, client=FakeLlm([valid_batch([3])]))
    run_extraction(session, pdf_document, client=FakeLlm([valid_batch([3])]))
    count = len(
        list(session.scalars(select(Finding).where(Finding.document_id == pdf_document.id)))
    )
    assert count == 1


def test_item_refs_out_of_range_is_rejected(session, pdf_document):
    client = FakeLlm([valid_batch([99]), valid_batch([3])])
    findings = run_extraction(session, pdf_document, client=client)
    assert len(findings) == 1
    assert len(client.calls) == 2
