from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def new_id() -> str:
    return uuid.uuid4().hex


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Role(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    reviewer = "reviewer"
    viewer = "viewer"


class DocumentStatus(str, enum.Enum):
    pending = "pending"
    extracting = "extracting"
    extracted = "extracted"
    failed = "failed"


class GroupType(str, enum.Enum):
    duplicate = "duplicate"
    attack_path = "attack_path"


class GroupStatus(str, enum.Enum):
    proposed = "proposed"
    confirmed = "confirmed"
    rejected = "rejected"


class StatementStatus(str, enum.Enum):
    draft = "draft"
    in_review = "in_review"
    changes_requested = "changes_requested"
    approved = "approved"
    retired = "retired"


class VerificationVerdict(str, enum.Enum):
    supported = "supported"
    unsupported = "unsupported"
    insufficient = "insufficient"


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "email"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    role: Mapped[Role] = mapped_column(nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str | None] = mapped_column(String(32), ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Document(Base):
    __tablename__ = "documents"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(127), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    page_count: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[DocumentStatus] = mapped_column(default=DocumentStatus.pending)
    storage_path: Mapped[str | None] = mapped_column(String(1024))
    injection_flags: Mapped[list] = mapped_column(JSON, default=list)
    uploaded_by: Mapped[str | None] = mapped_column(String(32), ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RawExtractItem(Base):
    __tablename__ = "raw_extract_items"
    __table_args__ = (Index("ix_raw_items_document", "document_id", "item_index"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    document_id: Mapped[str] = mapped_column(String(32), ForeignKey("documents.id"), nullable=False)
    page: Mapped[int | None] = mapped_column(Integer)
    section: Mapped[str | None] = mapped_column(String(512))
    text: Mapped[str] = mapped_column(Text, nullable=False)
    item_index: Mapped[int] = mapped_column(Integer, nullable=False)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    document_id: Mapped[str] = mapped_column(String(32), ForeignKey("documents.id"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), nullable=False, index=True)
    source_ref: Mapped[dict] = mapped_column(JSON, default=dict)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    affected_asset: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    severity_stated: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(255))
    exploitability: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    extraction_confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FindingGroup(Base):
    __tablename__ = "finding_groups"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), nullable=False, index=True)
    finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    group_type: Mapped[GroupType] = mapped_column(nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    combined_severity: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[GroupStatus] = mapped_column(default=GroupStatus.proposed)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --- Business context model ---

class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    criticality: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    owner: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")


class BusinessProcess(Base):
    __tablename__ = "business_processes"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    owner: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")


class RevenueStream(Base):
    __tablename__ = "revenue_streams"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="USD")
    annual_value_low: Mapped[int | None] = mapped_column(Integer)
    annual_value_likely: Mapped[int | None] = mapped_column(Integer)
    annual_value_high: Mapped[int | None] = mapped_column(Integer)


class DataType(Base):
    __tablename__ = "data_types"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")


class Regulation(Base):
    __tablename__ = "regulations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    disclosure_requirements: Mapped[str] = mapped_column(Text, nullable=False, default="")


class ContextLink(Base):
    """Mapping fabric between assets, processes, revenue, data types and regulations."""
    __tablename__ = "context_links"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    asset_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("assets.id"))
    process_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("business_processes.id"))
    revenue_stream_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("revenue_streams.id"))
    data_type_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("data_types.id"))
    regulation_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("regulations.id"))


class OrgProfile(Base):
    """One per tenant: the organization the board pack is branded for."""
    __tablename__ = "org_profiles"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class IntegrationSetting(Base):
    """Per-tenant credentials for external integrations (e.g. Jira Cloud).

    Tokens are stored in `config` as plain JSON — a known MVP limitation
    documented in the threat model; the DB is tenant-local.
    """
    __tablename__ = "integration_settings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (UniqueConstraint("tenant_id", "kind"),)


class RiskAppetite(Base):
    __tablename__ = "risk_appetite"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    dimension: Mapped[str] = mapped_column(String(64), nullable=False)
    threshold: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")


class MaterialityThreshold(Base):
    __tablename__ = "materiality_thresholds"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    dimension: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)


# --- Risk statements and review workflow ---

class RiskStatement(Base):
    """Append-only versioned statements: (statement_key, version) is unique.

    Queryable columns are denormalized from `content`, which holds the full
    Business Risk Statement schema payload.
    """
    __tablename__ = "risk_statements"
    __table_args__ = (
        UniqueConstraint("tenant_id", "statement_key", "version"),
        Index("ix_risk_statements_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False)
    project_id: Mapped[str] = mapped_column(String(32), ForeignKey("projects.id"), nullable=False, index=True)
    group_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("finding_groups.id"))
    statement_key: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[StatementStatus] = mapped_column(default=StatementStatus.draft)
    likelihood_level: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    content: Mapped[dict] = mapped_column(JSON, default=dict)
    source_finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    missing_context: Mapped[list] = mapped_column(JSON, default=list)
    reviewer_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("users.id"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    statement_schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    statement_id: Mapped[str] = mapped_column(String(32), ForeignKey("risk_statements.id"), nullable=False, index=True)
    claim_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    verdict: Mapped[VerificationVerdict] = mapped_column(nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    finding_refs: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReviewEvent(Base):
    __tablename__ = "review_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    statement_id: Mapped[str] = mapped_column(String(32), ForeignKey("risk_statements.id"), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(32), ForeignKey("users.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_tenant_time", "tenant_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("tenants.id"))
    actor_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    entity: Mapped[str | None] = mapped_column(String(64))
    entity_id: Mapped[str | None] = mapped_column(String(32))
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LlmCallLog(Base):
    """Observability for LLM calls: metadata only, never request payloads."""
    __tablename__ = "llm_call_log"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    stage: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    model: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    validation_outcome: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --- Incident intake (Phase 9: disclosure-clock workflow) ---

class IncidentStatus(str, enum.Enum):
    open = "open"
    monitoring = "monitoring"
    closed = "closed"


class Incident(Base):
    """A security incident under disclosure assessment.

    `materiality_determined_at` is immutable once set: it starts the
    4-business-day disclosure clock and is part of the legal trail.
    The incident's project is the IR workspace (IR report upload,
    findings, context matching).
    """
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_tenant_status", "tenant_id", "status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[IncidentStatus] = mapped_column(default=IncidentStatus.open)
    materiality_determined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    project_id: Mapped[str | None] = mapped_column(String(32), ForeignKey("projects.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DisclosureCommitteeMember(Base):
    """Who sits on the disclosure committee for this tenant."""
    __tablename__ = "disclosure_committee_members"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False, default="")
    email: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DeterminationBrief(Base):
    """Evidence-linked factors supporting a materiality determination.

    Append-only: every generation stores a new row; the latest is the
    active brief. This engine is decision support — it never concludes
    legal materiality. Regenerating after new evidence arrives is
    expected; the history is the trail.
    """
    __tablename__ = "determination_briefs"
    __table_args__ = (
        Index("ix_determination_briefs_tenant_incident", "tenant_id", "incident_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False)
    incident_id: Mapped[str] = mapped_column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    recommendation: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    factors: Mapped[list] = mapped_column(JSON, default=list)
    gaps: Mapped[list] = mapped_column(JSON, default=list)
    committee_questions: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DeterminationMemo(Base):
    """The committee's formal materiality determination, with versions.

    Append-only like the briefs: every recording stores a new row and
    increments the version; the latest row is the active memo. The version
    history documents what the committee knew, decided, and when — decision
    support with a documented trail, never a legal conclusion. The memo
    snapshots the brief (by reference — brief rows are immutable) and the
    attendees roster, so later edits to either cannot rewrite the record.
    """
    __tablename__ = "determination_memos"
    __table_args__ = (
        UniqueConstraint("incident_id", "version", name="uq_determination_memos_version"),
        Index("ix_determination_memos_tenant_incident", "tenant_id", "incident_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=False)
    incident_id: Mapped[str] = mapped_column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    attendees: Mapped[list] = mapped_column(JSON, default=list)
    brief_id: Mapped[str] = mapped_column(String(32), ForeignKey("determination_briefs.id"), nullable=False)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


