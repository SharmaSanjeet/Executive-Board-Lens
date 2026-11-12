import enum
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.models import Role


class LoginToken(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12)
    full_name: str = ""
    role: Role


class UserOut(BaseModel):
    id: str
    email: str
    full_name: str
    role: Role
    is_active: bool

    model_config = {"from_attributes": True}


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DocumentOut(BaseModel):
    id: str
    project_id: str
    filename: str
    mime_type: str
    sha256: str
    page_count: int | None
    status: str
    injection_flags: list
    created_at: datetime

    model_config = {"from_attributes": True}


class RawItemOut(BaseModel):
    id: str
    page: int | None
    section: str | None
    item_index: int
    text: str

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: str
    document_id: str
    project_id: str
    source_ref: dict
    title: str
    description: str
    affected_asset: str
    severity_stated: str
    cvss_score: float | None
    cvss_vector: str | None
    exploitability: str
    evidence: str
    evidence_redacted: bool
    remediation: str
    extraction_confidence: str
    schema_version: str

    model_config = {"from_attributes": True}


class ExtractedFinding(BaseModel):
    item_refs: list[int] = Field(min_length=1)
    title: str = Field(min_length=1, max_length=300)
    description: str = ""
    affected_asset: str = ""
    severity_stated: str
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    exploitability: str = ""
    evidence: str = ""
    remediation: str = ""
    extraction_confidence: str


class ExtractionBatch(BaseModel):
    findings: list[ExtractedFinding]
