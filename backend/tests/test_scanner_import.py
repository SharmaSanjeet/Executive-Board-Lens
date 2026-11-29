import pytest
from fastapi import status
from sqlalchemy import select

from app.ingest import UnsupportedFormatError, ingest_document
from app.models import Document, DocumentStatus, Finding, Project, RawExtractItem
from tests.conftest import auth_header

BURP_XML = b"""<?xml version="1.0"?>
<issues>
  <issue>
    <name>SQL injection</name>
    <severity>High</severity>
    <host ip="10.0.1.5">https://shop.example.com</host>
    <path>/products</path>
    <confidence>Certain</confidence>
    <issue_detail>The id parameter is injectable via UNION SELECT.</issue_detail>
    <issue_background>SQL injection arises when user input is unsafely concatenated.</issue_background>
    <remediation_background>Use parameterized queries.</remediation_background>
  </issue>
  <issue>
    <name>Cross-site scripting (reflected)</name>
    <severity>Medium</severity>
    <host ip="10.0.1.5">https://shop.example.com</host>
    <path>/search</path>
    <confidence>Firm</confidence>
    <issue_detail>The q parameter is reflected without encoding.</issue_detail>
    <issue_background>XSS arises when untrusted input reaches a page.</issue_background>
  </issue>
</issues>
"""

QUALYS_CSV = b"""IP,DNS,QID,Severity,Title,Solution
10.0.2.10,db.internal,90001,5,Oracle TNS listener unauthenticated,Apply the April CPU
10.0.2.11,web.internal,90002,3,Apache outdated version,Upgrade to current httpd
10.0.2.11,web.internal,90003,2,HTTP TRACE method enabled,Disable the TRACE method
"""

PLAIN_CSV = b"""title,severity,notes
"Old library","High","uses struts 2.3"
"Missing rate limit","Medium","login endpoint"
"""


@pytest.fixture
def make_document(session, tenant_a):
    def _make(filename: str, project_id: str) -> Document:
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


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Scanner project")
    session.add(project)
    session.commit()
    return project


def findings_for(session, document_id):
    return list(
        session.scalars(select(Finding).where(Finding.document_id == document_id))
    )


def test_burp_xml_ingest_creates_findings_directly(session, make_document, project):
    doc = make_document("burp-export.xml", project.id)

    items = ingest_document(session, doc, BURP_XML)

    assert items == []  # no raw items: nothing goes to the LLM
    assert doc.status == DocumentStatus.extracted
    assert doc.injection_flags == []

    findings = findings_for(session, doc.id)
    assert len(findings) == 2
    by_title = {f.title: f for f in findings}
    sqli = by_title["SQL injection"]
    assert sqli.severity_stated == "High"
    assert sqli.affected_asset == "https://shop.example.com"
    assert "UNION SELECT" in sqli.evidence
    assert sqli.remediation == "Use parameterized queries."
    assert sqli.source_ref["sections"] == ["https://shop.example.com/products"]
    assert sqli.source_ref["filename"] == "burp-export.xml"
    assert sqli.extraction_confidence == "high"
    assert by_title["Cross-site scripting (reflected)"].remediation == ""


def test_burp_reingest_replaces_findings(session, make_document, project):
    doc = make_document("burp-export.xml", project.id)
    ingest_document(session, doc, BURP_XML)
    assert len(findings_for(session, doc.id)) == 2

    single_issue = b"""<?xml version="1.0"?>
<issues>
  <issue>
    <name>SQL injection</name>
    <severity>High</severity>
    <host ip="10.0.1.5">https://shop.example.com</host>
    <path>/products</path>
    <issue_detail>The id parameter is injectable.</issue_detail>
  </issue>
</issues>
"""
    ingest_document(session, doc, single_issue)
    findings = findings_for(session, doc.id)
    assert len(findings) == 1  # replaced, not appended
    assert findings[0].title == "SQL injection"


def test_unknown_xml_rejected(session, make_document, project):
    doc = make_document("random.xml", project.id)
    with pytest.raises(UnsupportedFormatError, match="Burp"):
        ingest_document(session, doc, b"<catalog><book/></catalog>")


def test_qualys_csv_ingest_creates_findings(session, make_document, project):
    doc = make_document("qualys-report.csv", project.id)

    items = ingest_document(session, doc, QUALYS_CSV)

    assert items == []
    assert doc.status == DocumentStatus.extracted

    findings = findings_for(session, doc.id)
    assert len(findings) == 3
    by_title = {f.title: f for f in findings}
    assert by_title["Oracle TNS listener unauthenticated"].severity_stated == "Critical"
    assert by_title["Apache outdated version"].severity_stated == "Medium"
    assert by_title["HTTP TRACE method enabled"].severity_stated == "Low"
    oracle = by_title["Oracle TNS listener unauthenticated"]
    assert oracle.source_ref["sections"] == ["QID 90001", "10.0.2.10"]
    assert oracle.remediation == "Apply the April CPU"
    assert oracle.affected_asset == "10.0.2.10"


def test_plain_csv_still_goes_through_raw_items(session, make_document, project):
    doc = make_document("scan.csv", project.id)

    items = ingest_document(session, doc, PLAIN_CSV)

    assert len(items) == 2
    assert findings_for(session, doc.id) == []
    assert session.scalar(
        select(RawExtractItem).where(RawExtractItem.document_id == doc.id)
    ) is not None


def test_upload_and_ingest_burp_via_api(client, tokens, session, project):
    upload = client.post(
        f"/api/documents?project_id={project.id}",
        files={"file": ("burp-export.xml", BURP_XML, "application/xml")},
        headers=auth_header(tokens["analyst"]),
    )
    assert upload.status_code == status.HTTP_201_CREATED, upload.text
    doc = upload.json()

    resp = client.post(
        f"/api/documents/{doc['id']}/ingest",
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_200_OK
    assert resp.json()["status"] == "extracted"
    assert len(findings_for(session, doc["id"])) == 2


def test_upload_and_ingest_qualys_via_api(client, tokens, session, project):
    upload = client.post(
        f"/api/documents?project_id={project.id}",
        files={"file": ("qualys-report.csv", QUALYS_CSV, "text/csv")},
        headers=auth_header(tokens["analyst"]),
    )
    assert upload.status_code == status.HTTP_201_CREATED
    doc = upload.json()

    resp = client.post(
        f"/api/documents/{doc['id']}/ingest",
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_200_OK
    assert len(findings_for(session, doc["id"])) == 3


def test_upload_rejects_disallowed_extension(client, tokens, project):
    resp = client.post(
        f"/api/documents?project_id={project.id}",
        files={"file": ("report.txt", b"hello", "text/plain")},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == status.HTTP_400_BAD_REQUEST
