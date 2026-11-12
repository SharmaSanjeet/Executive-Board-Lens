import enum
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, model_validator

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


# --- Business context ---

class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    criticality: str = ""
    owner: str = ""
    description: str = ""


class AssetOut(AssetCreate):
    id: str

    model_config = {"from_attributes": True}


class ProcessCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    owner: str = ""
    description: str = ""


class ProcessOut(ProcessCreate):
    id: str

    model_config = {"from_attributes": True}


class RevenueStreamCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    currency: str = "USD"
    annual_value_low: int | None = None
    annual_value_likely: int | None = None
    annual_value_high: int | None = None


class RevenueStreamOut(RevenueStreamCreate):
    id: str

    model_config = {"from_attributes": True}


class DataTypeCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""


class DataTypeOut(DataTypeCreate):
    id: str

    model_config = {"from_attributes": True}


class RegulationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    disclosure_requirements: str = ""


class RegulationOut(RegulationCreate):
    id: str

    model_config = {"from_attributes": True}


class LinkCreate(BaseModel):
    asset_id: str | None = None
    process_id: str | None = None
    revenue_stream_id: str | None = None
    data_type_id: str | None = None
    regulation_id: str | None = None

    @model_validator(mode="after")
    def check_at_least_two(self):
        filled = [
            f for f in (self.asset_id, self.process_id, self.revenue_stream_id,
                        self.data_type_id, self.regulation_id) if f
        ]
        if len(filled) < 2:
            raise ValueError("A link must connect at least two entities")
        return self


class LinkOut(BaseModel):
    id: str
    asset_id: str | None
    process_id: str | None
    revenue_stream_id: str | None
    data_type_id: str | None
    regulation_id: str | None

    model_config = {"from_attributes": True}


class AppetiteCreate(BaseModel):
    dimension: str = Field(min_length=1, max_length=64)
    threshold: str
    description: str = ""


class AppetiteOut(AppetiteCreate):
    id: str

    model_config = {"from_attributes": True}


class MaterialityCreate(BaseModel):
    dimension: str = Field(min_length=1, max_length=64)
    value: str


class MaterialityOut(MaterialityCreate):
    id: str

    model_config = {"from_attributes": True}


class ImportReport(BaseModel):
    created: dict[str, int]
    updated: dict[str, int]
    links_created: int
    errors: list[str]
