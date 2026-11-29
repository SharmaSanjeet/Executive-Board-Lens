import io
import re
import zipfile
import zlib
from datetime import datetime, timezone

from fastapi import status

import pytest

from app.board import build_board_summary
from app.board_pack import render_docx, render_pdf
from app.models import OrgProfile, Project, RiskStatement, StatementStatus
from tests.conftest import auth_header


def _docx_text(content: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        return zf.read("word/document.xml").decode("utf-8")


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Pentest Q3")
    session.add(project)
    session.commit()
    return project


@pytest.fixture
def approved_statement(session, project, tenant_a, users):
    statement = RiskStatement(
        tenant_id=tenant_a.id,
        project_id=project.id,
        statement_key="finding-f1",
        version=1,
        statement_schema_version="1.0",
        title="Customer data breach via payment API",
        status=StatementStatus.approved,
        approved_at=datetime(2026, 3, 1, tzinfo=timezone.utc),
        reviewer_id=users["reviewer"].id,
        likelihood_level="high",
        confidence="low",
        content={
            "title": "Customer data breach via payment API",
            "what_could_happen": "Disruption of payment operations.",
            "likelihood": {"level": "high", "rationale": "Remote exploit."},
            "impact": {"qualitative": "Serious.", "financial_range": None,
                       "regulatory_exposure": None},
            "decision_options": [],
            "assumptions": [],
        },
        source_finding_ids=[],
        missing_context=[],
    )
    session.add(statement)
    session.commit()
    return statement


def test_organization_defaults_to_empty(client, tokens):
    resp = client.get("/api/context/organization", headers=auth_header(tokens["viewer"]))
    assert resp.status_code == status.HTTP_200_OK
    assert resp.json() == {"name": ""}


def test_organization_upsert_roundtrip(client, tokens, session, tenant_a):
    put = client.put(
        "/api/context/organization",
        json={"name": "Meridian Retail Group"},
        headers=auth_header(tokens["analyst"]),
    )
    assert put.status_code == status.HTTP_200_OK, put.text
    assert put.json()["name"] == "Meridian Retail Group"

    got = client.get("/api/context/organization", headers=auth_header(tokens["viewer"]))
    assert got.json()["name"] == "Meridian Retail Group"
    profile_id = got.json()["id"]

    updated = client.put(
        "/api/context/organization",
        json={"name": "Meridian Holdings"},
        headers=auth_header(tokens["admin"]),
    )
    assert updated.status_code == status.HTTP_200_OK
    # singleton upsert: same row, new name
    assert updated.json()["id"] == profile_id
    assert updated.json()["name"] == "Meridian Holdings"

    rows = session.query(OrgProfile).filter_by(tenant_id=tenant_a.id).all()
    assert len(rows) == 1


def test_organization_rejects_blank_name(client, tokens):
    resp = client.put(
        "/api/context/organization",
        json={"name": "   "},
        headers=auth_header(tokens["admin"]),
    )
    assert resp.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_organization_viewer_cannot_write(client, tokens):
    resp = client.put(
        "/api/context/organization",
        json={"name": "Should not save"},
        headers=auth_header(tokens["viewer"]),
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN


def test_board_summary_includes_organization(session, tenant_a, project):
    session.add(OrgProfile(tenant_id=tenant_a.id, name="Meridian Retail Group"))
    session.commit()

    summary = build_board_summary(session, project)
    assert summary["organization"] == "Meridian Retail Group"


def test_board_summary_organization_absent_by_default(session, tenant_a, project):
    summary = build_board_summary(session, project)
    assert summary["organization"] is None


def test_docx_pack_carries_branding(session, tenant_a, project, approved_statement):
    session.add(OrgProfile(tenant_id=tenant_a.id, name="Meridian Retail Group"))
    session.commit()

    content = render_docx(build_board_summary(session, project))

    assert content[:2] == b"PK"
    text = _docx_text(content)
    assert "Meridian Retail Group" in text
    assert "CONFIDENTIAL - BOARD DISTRIBUTION" in text
    assert "Board Risk Summary" in text


def test_pdf_pack_carries_branding(session, tenant_a, project, approved_statement):
    session.add(OrgProfile(tenant_id=tenant_a.id, name="Meridian Retail Group"))
    session.commit()

    content = render_pdf(build_board_summary(session, project))

    assert content[:4] == b"%PDF"
    # page content streams are zlib-compressed; decompress and search there
    text = b"".join(
        zlib.decompress(m) for m in re.findall(rb"stream\r?\n(.*?)endstream", content, re.S)
    )
    assert "Meridian Retail Group".encode("latin-1") in text
    assert "CONFIDENTIAL - BOARD DISTRIBUTION".encode("latin-1") in text
