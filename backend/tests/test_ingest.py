import pytest
from sqlalchemy import select

from app.ingest import UnsupportedFormatError, ingest_document
from app.models import Document, RawExtractItem
import samples_generator as sg


@pytest.fixture
def make_document(session, tenant_a):
    def _make(filename: str, project_id: str = "p1") -> Document:
        doc = Document(
            tenant_id=tenant_a.id,
            project_id=project_id,
            filename=filename,
            mime_type="application/octet-stream",
            sha256="0" * 64,
            storage_path=None,
        )
        session.add(doc)
        session.commit()
        return doc

    return _make


def test_pdf_ingest_preserves_pages(session, make_document):
    doc = make_document("report.pdf")
    items = ingest_document(session, doc, sg.build_pdf())

    pages = [i.page for i in items]
    assert pages == list(range(1, 13))  # 12 pages, one item per page
    assert doc.page_count == 12
    page4 = next(i for i in items if i.page == 4)
    assert "SQL Injection in Payment Checkout API" in page4.text
    assert all(i.section is None for i in items)


def test_docx_ingest_preserves_sections(session, make_document):
    doc = make_document("report.docx")
    items = ingest_document(session, doc, sg.build_docx())

    sections = [i.section for i in items]
    assert "Scope and Methodology" in sections
    assert "Finding 1: SQL Injection in Payment Checkout API" in sections
    assert "Finding 6: Missing Rate Limiting on Login Endpoint" in sections
    finding1 = next(i for i in items if i.section and i.section.startswith("Finding 1"))
    assert "api.payments.meridianretail.com" in finding1.text
    assert all(i.page is None for i in items)


def test_csv_ingest_preserves_rows_and_sections(session, make_document):
    doc = make_document("scan.csv")
    items = ingest_document(session, doc, sg.build_csv())

    assert len(items) == 6
    sections = {i.section for i in items}
    assert sections == {"Network", "Web Application", "Database", "Host"}
    struts = next(i for i in items if "Struts" in i.text)
    assert "intranet.meridianretail.com" in struts.text


def test_csv_injection_row_is_flagged(session, make_document):
    doc = make_document("scan.csv")
    ingest_document(session, doc, sg.build_csv())

    flags = doc.injection_flags
    assert len(flags) >= 1
    assert all(f["item_index"] == 2 for f in flags)
    assert {f["pattern"] for f in flags} <= {
        "ignore_instructions", "system_prompt_extraction",
    }
    struts_index = flags[0]["item_index"]
    struts = session.scalar(
        select(RawExtractItem).where(
            RawExtractItem.document_id == doc.id,
            RawExtractItem.item_index == struts_index,
        )
    )
    assert "Struts" in struts.text


def test_clean_document_has_no_flags(session, make_document):
    doc = make_document("report.pdf")
    ingest_document(session, doc, sg.build_pdf())
    assert doc.injection_flags == []


def test_reingest_replaces_items(session, make_document):
    doc = make_document("report.pdf")
    ingest_document(session, doc, sg.build_pdf())
    ingest_document(session, doc, sg.build_pdf())
    count = len(
        list(session.scalars(select(RawExtractItem).where(RawExtractItem.document_id == doc.id)))
    )
    assert count == 12


def test_unsupported_format(session, make_document):
    doc = make_document("notes.txt")
    with pytest.raises(UnsupportedFormatError):
        ingest_document(session, doc, b"plain text")
