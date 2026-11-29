"""Ingestion: parse uploaded documents into RawExtractItems with location metadata.

Scanner exports (Burp XML, Qualys CSV) are already structured findings, so
they bypass raw items and the LLM extraction pass entirely.
"""
from __future__ import annotations

import csv
import io

from sqlalchemy.orm import Session

from app.injection import scan_items
from app.models import Document, DocumentStatus, Finding, RawExtractItem
from app.scanners import is_qualys_csv, parse_burp_xml, parse_qualys_csv


class UnsupportedFormatError(Exception):
    pass


def _save_findings(db: Session, document: Document, drafts: list[dict]) -> list[Finding]:
    """Replaces the document's findings with drafts from a scanner import."""
    db.query(Finding).filter(Finding.document_id == document.id).delete(
        synchronize_session=False
    )
    rows = [
        Finding(
            tenant_id=document.tenant_id,
            document_id=document.id,
            project_id=document.project_id,
            source_ref={
                "document_id": document.id,
                "filename": document.filename,
                **draft["source_ref"],
            },
            title=draft["title"],
            description=draft.get("description", ""),
            affected_asset=draft.get("affected_asset", ""),
            severity_stated=draft.get("severity_stated", ""),
            evidence=draft.get("evidence", ""),
            remediation=draft.get("remediation", ""),
            extraction_confidence=draft.get("extraction_confidence", "high"),
        )
        for draft in drafts
    ]
    db.add_all(rows)
    document.injection_flags = []
    document.status = DocumentStatus.extracted
    db.flush()
    return rows


def _save_items(db: Session, document: Document, items: list[dict]) -> list[RawExtractItem]:
    flags = scan_items(items)
    document.injection_flags = flags
    rows = [
        RawExtractItem(
            document_id=document.id,
            page=item.get("page"),
            section=item.get("section"),
            text=item["text"],
            item_index=item["item_index"],
        )
        for item in items
    ]
    db.add_all(rows)
    db.flush()
    return rows


def ingest_pdf(db: Session, document: Document, data: bytes) -> list[RawExtractItem]:
    import pypdfium2 as pdfium

    pdf = pdfium.PdfDocument(data)
    items = []
    page_count = len(pdf)
    try:
        for i in range(len(pdf)):
            page = pdf[i]
            textpage = page.get_textpage()
            try:
                text = textpage.get_text_bounded()
            finally:
                textpage.close()
            page.close()
            if text and text.strip():
                items.append({"page": i + 1, "section": None, "text": text.strip(), "item_index": i})
    finally:
        pdf.close()
    document.page_count = page_count
    return _save_items(db, document, items)


def ingest_docx(db: Session, document: Document, data: bytes) -> list[RawExtractItem]:
    from docx import Document as DocxDocument

    doc = DocxDocument(io.BytesIO(data))
    sections: list[dict] = []
    current_section = "Preamble"
    buffer: list[str] = []

    def flush():
        if buffer:
            text = "\n".join(buffer).strip()
            if text:
                sections.append({
                    "page": None,
                    "section": current_section,
                    "text": text,
                    "item_index": len(sections),
                })
            buffer.clear()

    for para in doc.paragraphs:
        style = para.style.name if para.style is not None else ""
        if style.startswith("Heading") and para.text.strip():
            flush()
            current_section = para.text.strip()
        elif para.text.strip():
            buffer.append(para.text.strip())
    flush()
    return _save_items(db, document, sections)


def ingest_csv(db: Session, document: Document, data: bytes) -> list[RawExtractItem]:
    text = data.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    items = []
    for i, row in enumerate(reader):
        fields = [f"{key}: {value}" for key, value in row.items() if value and value.strip()]
        if not fields:
            continue
        items.append({
            "page": None,
            "section": (row.get("section") or row.get("category") or "").strip() or None,
            "text": "\n".join(fields),
            "item_index": i,
        })
    return _save_items(db, document, items)


PARSERS = {
    "pdf": ingest_pdf,
    "docx": ingest_docx,
    "csv": ingest_csv,
}


def ingest_document(db: Session, document: Document, data: bytes) -> list[RawExtractItem]:
    """Replaces any existing raw items for the document.

    Scanner exports are detected and turned into findings directly; the
    document ends up in `extracted` state with no LLM pass needed.
    """
    existing = db.query(RawExtractItem).filter(RawExtractItem.document_id == document.id)
    existing.delete(synchronize_session=False)

    suffix = document.filename.rsplit(".", 1)[-1].lower() if "." in document.filename else ""

    if suffix == "xml":
        try:
            drafts = parse_burp_xml(data)
        except ValueError as exc:
            raise UnsupportedFormatError(str(exc)) from exc
        _save_findings(db, document, drafts)
        return []

    if suffix == "csv" and is_qualys_csv(data):
        try:
            drafts = parse_qualys_csv(data)
        except ValueError as exc:
            raise UnsupportedFormatError(str(exc)) from exc
        _save_findings(db, document, drafts)
        return []

    parser = PARSERS.get(suffix)
    if parser is None:
        raise UnsupportedFormatError(
            f"Unsupported file type '.{suffix}'. Supported: PDF, DOCX, CSV, "
            "Burp Suite XML, Qualys CSV."
        )
    return parser(db, document, data)
