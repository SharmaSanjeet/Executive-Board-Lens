import pytest
from sqlalchemy import select

from app.models import Project, Role
from app.security import create_access_token
import samples_generator as sg
from tests.conftest import auth_header, make_user

from tests.test_ingest import make_document  # noqa: F401


class FakeLlm:
    def __init__(self, response: str):
        self.response = response

    def complete(self, system, user, max_tokens=4096):
        from app.llm import LlmResponse

        return LlmResponse(text=self.response, model="fake", input_tokens=1, output_tokens=1)


VALID_BATCH = (
    '{"findings": [{"item_refs": [0], "title": "TLS Version 1.0 Protocol Detection",'
    ' "description": "d", "affected_asset": "fw-edge-01.meridianretail.com",'
    ' "severity_stated": "Medium", "cvss_score": 5.3, "cvss_vector": null,'
    ' "exploitability": "e", "evidence": "ev", "remediation": "r",'
    ' "extraction_confidence": "high"}]}'
)


@pytest.fixture
def project(session, tenant_a):
    project = Project(tenant_id=tenant_a.id, name="Eval Project")
    session.add(project)
    session.commit()
    return project


@pytest.fixture
def storage(tmp_path, monkeypatch):
    class Settings:
        storage_dir = str(tmp_path / "docs")

    monkeypatch.setattr("app.storage.get_settings", lambda: Settings())
    return Settings.storage_dir


def upload_csv(client, token, project, filename="scan.csv"):
    return client.post(
        f"/api/documents?project_id={project.id}",
        files={"file": (filename, sg.build_csv(), "text/csv")},
        headers=auth_header(token),
    )


def test_upload_and_retrieve_document(client, tokens, project, storage, session):
    resp = upload_csv(client, tokens["analyst"], project)
    assert resp.status_code == 201
    doc = resp.json()
    assert doc["status"] == "pending"
    assert doc["injection_flags"] == []

    listed = client.get(
        f"/api/documents?project_id={project.id}", headers=auth_header(tokens["viewer"])
    )
    assert listed.status_code == 200
    assert [d["id"] for d in listed.json()] == [doc["id"]]


def test_upload_rejects_unsupported_format(client, tokens, project, storage):
    resp = client.post(
        f"/api/documents?project_id={project.id}",
        files={"file": ("notes.txt", b"plain text", "text/plain")},
        headers=auth_header(tokens["analyst"]),
    )
    assert resp.status_code == 400


def test_upload_requires_analyst_role(client, tokens, project, storage):
    resp = upload_csv(client, tokens["viewer"], project)
    assert resp.status_code == 403


def test_full_pipeline_ingest_extract_list_findings(
    client, tokens, project, storage, session, monkeypatch
):
    doc_id = upload_csv(client, tokens["analyst"], project).json()["id"]

    ingested = client.post(
        f"/api/documents/{doc_id}/ingest", headers=auth_header(tokens["analyst"])
    )
    assert ingested.status_code == 200
    assert len(ingested.json()["injection_flags"]) >= 1

    items = client.get(f"/api/documents/{doc_id}/items", headers=auth_header(tokens["viewer"]))
    assert items.status_code == 200
    assert len(items.json()) == 6

    monkeypatch.setattr(
        "app.extract.get_llm_client", lambda: FakeLlm(VALID_BATCH)
    )
    extracted = client.post(
        f"/api/documents/{doc_id}/extract", headers=auth_header(tokens["analyst"])
    )
    assert extracted.status_code == 200
    assert len(extracted.json()) == 1

    findings = client.get(
        f"/api/findings?document_id={doc_id}", headers=auth_header(tokens["viewer"])
    )
    assert findings.status_code == 200
    finding = findings.json()[0]
    assert finding["severity_stated"] == "Medium"
    assert finding["source_ref"]["sections"] == ["Network"]


def test_tenant_isolation_on_documents(client, tokens, project, storage, session, tenant_b):
    doc_id = upload_csv(client, tokens["analyst"], project).json()["id"]

    other = make_user(session, tenant_b, "probe@betatest.com", Role.admin)
    other_token = create_access_token(other.id, other.tenant_id, "admin")
    resp = client.get(
        f"/api/documents?project_id={project.id}", headers=auth_header(other_token)
    )
    assert resp.status_code == 200
    assert resp.json() == []

    resp = client.get(f"/api/documents/{doc_id}", headers=auth_header(other_token))
    assert resp.status_code == 404

    findings = client.get(f"/api/findings?document_id={doc_id}", headers=auth_header(other_token))
    assert findings.status_code == 200
    assert findings.json() == []
