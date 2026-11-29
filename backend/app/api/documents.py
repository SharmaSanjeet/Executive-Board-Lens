from fastapi import APIRouter, Depends, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import get_current_user, require_roles
from app.extract import ExtractionError, run_extraction
from app.ingest import UnsupportedFormatError, ingest_document
from app.llm import LlmNotConfiguredError, LlmProviderError
from app.models import Document, Project, RawExtractItem, Role, User
from app.schemas import DocumentOut, RawItemOut
from app.storage import MAX_UPLOAD_BYTES, load_document, store_document

router = APIRouter(prefix="/api/documents", tags=["documents"])


def _get_document_or_404(db: Session, document_id: str, tenant_id: str) -> Document:
    document = db.get(Document, document_id)
    if document is None or document.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Document not found")
    return document


@router.post("", response_model=DocumentOut, status_code=status.HTTP_201_CREATED)
def upload_document(
    project_id: str,
    file: UploadFile,
    actor: User = Depends(require_roles(Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
) -> Document:
    project = db.get(Project, project_id)
    if project is None or project.tenant_id != actor.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")

    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "File exceeds 50MB limit"
        )
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Empty file")

    suffix = (file.filename or "").rsplit(".", 1)[-1].lower() if "." in (file.filename or "") else ""
    if suffix not in ("pdf", "docx", "csv", "xml"):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Supported formats: PDF, DOCX, CSV, Burp Suite XML, Qualys CSV",
        )

    sha256, rel_path = store_document(data)
    document = Document(
        tenant_id=actor.tenant_id,
        project_id=project.id,
        filename=file.filename or "upload",
        mime_type=file.content_type or "application/octet-stream",
        sha256=sha256,
        storage_path=rel_path,
        uploaded_by=actor.id,
    )
    db.add(document)
    db.flush()
    audit(
        db,
        action="document_uploaded",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="document",
        entity_id=document.id,
        details={"filename": document.filename, "sha256": sha256},
    )
    db.commit()
    db.refresh(document)
    return document


@router.get("", response_model=list[DocumentOut])
def list_documents(
    project_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Document]:

    return list(
        db.scalars(
            select(Document).where(
                Document.tenant_id == actor.tenant_id,
                Document.project_id == project_id,
            )
        ).all()
    )


@router.get("/{document_id}", response_model=DocumentOut)
def get_document(
    document_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Document:

    return _get_document_or_404(db, document_id, actor.tenant_id)


@router.get("/{document_id}/items", response_model=list[RawItemOut])
def get_document_items(
    document_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RawExtractItem]:

    document = _get_document_or_404(db, document_id, actor.tenant_id)
    return list(
        db.scalars(
            select(RawExtractItem)
            .where(RawExtractItem.document_id == document.id)
            .order_by(RawExtractItem.item_index)
        ).all()
    )


@router.post("/{document_id}/ingest", response_model=DocumentOut)
def ingest(
    document_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
) -> Document:
    document = _get_document_or_404(db, document_id, actor.tenant_id)
    try:
        data = load_document(document.storage_path)
        ingest_document(db, document, data)
    except FileNotFoundError:
        raise HTTPException(status.HTTP_410_GONE, "Stored file no longer available")
    except UnsupportedFormatError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    audit(
        db,
        action="document_ingested",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="document",
        entity_id=document.id,
        details={"injection_flags": len(document.injection_flags or [])},
    )
    db.commit()
    db.refresh(document)
    return document


@router.post("/{document_id}/extract", response_model=list[str])
def extract(
    document_id: str,
    actor: User = Depends(require_roles(Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
) -> list[str]:
    document = _get_document_or_404(db, document_id, actor.tenant_id)
    try:
        findings = run_extraction(db, document)
    except ExtractionError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    except LlmNotConfiguredError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
    except LlmProviderError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    return [f.id for f in findings]
