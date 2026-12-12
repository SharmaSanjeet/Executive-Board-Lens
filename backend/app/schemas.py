import enum
from datetime import datetime
from typing import Literal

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


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    description: str = ""
    discovered_at: datetime


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = None
    discovered_at: datetime | None = None
    status: Literal["open", "monitoring", "closed"] | None = None
    materiality_determined_at: datetime | None = None


class IncidentOut(BaseModel):
    id: str
    title: str
    description: str
    discovered_at: datetime
    status: str
    materiality_determined_at: datetime | None
    disclosure_deadline: datetime | None
    project_id: str | None
    created_at: datetime


class CommitteeMemberCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    role: str = Field(default="", max_length=255)
    email: str = Field(default="", max_length=255)


class CommitteeMemberOut(BaseModel):
    id: str
    name: str
    role: str
    email: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DeterminationFactor(BaseModel):
    dimension: str
    direction: Literal["material", "immaterial", "neutral"]
    statement: str
    evidence: list[str] = Field(default_factory=list)


class DeterminationBriefOut(BaseModel):
    id: str
    incident_id: str
    recommendation: Literal["material_indicated", "not_indicated", "inconclusive"]
    confidence: Literal["low", "medium", "high"]
    summary: str
    factors: list[DeterminationFactor] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    committee_questions: list[str] = Field(default_factory=list)
    created_at: datetime

    model_config = {"from_attributes": True}


class MemoAttendee(BaseModel):
    name: str
    role: str = ""


class DeterminationMemoCreate(BaseModel):
    decision: Literal["material", "not_material"]
    rationale: str = Field(min_length=1, max_length=8000)
    attendee_ids: list[str] = Field(default_factory=list)
    decided_at: datetime | None = None


class DeterminationMemoOut(BaseModel):
    id: str
    incident_id: str
    version: int
    decision: Literal["material", "not_material"]
    rationale: str
    attendees: list[MemoAttendee] = Field(default_factory=list)
    brief: DeterminationBriefOut
    decided_at: datetime
    created_at: datetime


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


# --- Phase 4: grouping, translation, verification ---

class FinancialRange(BaseModel):
    low: int = Field(ge=0)
    likely: int = Field(ge=0)
    high: int = Field(ge=0)
    confidence: Literal["low", "medium", "high"]
    assumptions: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_ordering(self):
        if not (self.low <= self.likely <= self.high):
            raise ValueError("financial range must satisfy low <= likely <= high")
        return self


class Likelihood(BaseModel):
    level: Literal["high", "medium", "low"]
    rationale: str = ""


class Impact(BaseModel):
    qualitative: str = ""
    financial_range: FinancialRange | None = None
    regulatory_exposure: str | None = None


class DecisionOption(BaseModel):
    option: Literal["accept", "mitigate", "transfer", "avoid"]
    cost: str = ""
    effort: Literal["low", "medium", "high"] = "low"
    timeline: str = ""
    residual_risk: str = ""


DECISION_OPTION_TYPES = {"accept", "mitigate", "transfer", "avoid"}


class RiskStatementContent(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    what_could_happen: str = ""
    business_function_affected: str = ""
    likelihood: Likelihood
    impact: Impact
    existing_controls_considered: str = ""
    decision_options: list[DecisionOption]
    assumptions: list[str] = Field(default_factory=list)
    missing_context: list[str] = Field(default_factory=list)
    confidence: Literal["low", "medium", "high"] = "low"

    @model_validator(mode="after")
    def check_decision_options(self):
        types = {o.option for o in self.decision_options}
        if types != DECISION_OPTION_TYPES:
            raise ValueError(
                f"decision_options must cover exactly {sorted(DECISION_OPTION_TYPES)}, "
                f"got {sorted(types)}"
            )
        return self


class GroupProposal(BaseModel):
    finding_refs: list[str] = Field(min_length=2)
    group_type: Literal["duplicate", "attack_path"]
    rationale: str = ""
    combined_severity: Literal["Critical", "High", "Medium", "Low"]


class GroupingBatch(BaseModel):
    groups: list[GroupProposal] = Field(default_factory=list)


class ClaimCheck(BaseModel):
    claim_ref: str
    verdict: Literal["supported", "unsupported", "insufficient"]
    explanation: str = ""
    finding_refs: list[str] = Field(default_factory=list)


class VerificationBatch(BaseModel):
    claims: list[ClaimCheck] = Field(default_factory=list)


class GroupOut(BaseModel):
    id: str
    project_id: str
    finding_ids: list[str]
    group_type: str
    rationale: str
    combined_severity: str
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class VerificationResultOut(BaseModel):
    claim_ref: str
    verdict: str
    explanation: str
    finding_refs: list

    model_config = {"from_attributes": True}


class RiskStatementOut(BaseModel):
    id: str
    project_id: str
    group_id: str | None
    statement_key: str
    version: int
    title: str
    status: str
    likelihood_level: str
    confidence: str
    content: dict
    source_finding_ids: list
    missing_context: list
    statement_schema_version: str
    created_at: datetime

    model_config = {"from_attributes": True}


class StatementDetailOut(RiskStatementOut):
    verification: list[VerificationResultOut] = Field(default_factory=list)


class TraceEntryOut(BaseModel):
    finding_id: str
    title: str
    severity_stated: str
    affected_asset: str
    filename: str | None = None
    pages: list = Field(default_factory=list)
    sections: list = Field(default_factory=list)


class StatementTraceOut(BaseModel):
    statement_id: str
    statement_key: str
    version: int
    title: str
    source_findings: list[TraceEntryOut]


class ReviewRequest(BaseModel):
    action: Literal["submit", "approve", "request_changes"]
    comment: str = ""
    acknowledge_unsupported: bool = False


class FinancialRangeEdit(BaseModel):
    low: int = Field(ge=0)
    likely: int = Field(ge=0)
    high: int = Field(ge=0)
    confidence: Literal["low", "medium", "high"]


class StatementEditRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    what_could_happen: str | None = None
    business_function_affected: str | None = None
    likelihood_level: Literal["high", "medium", "low"] | None = None
    confidence: Literal["low", "medium", "high"] | None = None
    impact_qualitative: str | None = None
    regulatory_exposure: str | None = None
    financial_range: FinancialRangeEdit | None = None
    comment: str = ""


class ReviewEventOut(BaseModel):
    id: str
    statement_id: str
    actor_id: str
    action: str
    comment: str
    created_at: datetime

    model_config = {"from_attributes": True}
