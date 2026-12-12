"""Business context API: generic CRUD for context entities + links + import.

Entity routes are built by a factory. Because FastAPI resolves parameter
annotations from module globals (not closures), request bodies are declared
as dicts and validated explicitly against each entity's Pydantic schema.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, UploadFile, status
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.context_import import import_csv_text, import_json_payload
from app.db import get_db
from app.deps import get_current_user, require_roles
from app.models import (
    Asset,
    BusinessProcess,
    ContextLink,
    DataType,
    DisclosureCommitteeMember,
    MaterialityThreshold,
    OrgProfile,
    Regulation,
    RevenueStream,
    RiskAppetite,
    Role,
    User,
)
from app.schemas import (
    AppetiteCreate,
    AppetiteOut,
    AssetCreate,
    AssetOut,
    CommitteeMemberCreate,
    CommitteeMemberOut,
    DataTypeCreate,
    DataTypeOut,
    ImportReport,
    LinkCreate,
    LinkOut,
    MaterialityCreate,
    MaterialityOut,
    ProcessCreate,
    ProcessOut,
    RegulationCreate,
    RegulationOut,
    RevenueStreamCreate,
    RevenueStreamOut,
)

context_router = APIRouter(prefix="/api/context", tags=["context"])

WRITE_ROLES = (Role.admin, Role.analyst)


def _validated(schema: type[BaseModel], data: Any) -> BaseModel:
    try:
        return schema.model_validate(data)
    except ValidationError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=[
                {"loc": e["loc"], "msg": e["msg"]} for e in exc.errors(include_url=False)
            ],
        )


def _make_crud_router(
    *,
    entity_name: str,
    prefix: str,
    model: type,
    create_schema: type[BaseModel],
    out_schema: type[BaseModel],
) -> APIRouter:
    router = APIRouter(prefix=f"/{prefix}")

    @router.post("", response_model=out_schema, status_code=status.HTTP_201_CREATED)
    def create(
        payload: dict,
        actor: User = Depends(require_roles(*WRITE_ROLES)),
        db: Session = Depends(get_db),
    ):
        body = _validated(create_schema, payload)
        obj = model(tenant_id=actor.tenant_id, **body.model_dump())
        db.add(obj)
        db.flush()
        audit(
            db,
            action=f"{entity_name}_created",
            tenant_id=actor.tenant_id,
            actor_id=actor.id,
            entity=entity_name,
            entity_id=obj.id,
        )
        db.commit()
        db.refresh(obj)
        return obj

    @router.get("", response_model=list[out_schema])
    def list_all(
        actor: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        return list(
            db.scalars(
                select(model).where(model.tenant_id == actor.tenant_id)
            ).all()
        )

    @router.get("/{entity_id}", response_model=out_schema)
    def get_one(
        entity_id: str,
        actor: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        obj = db.get(model, entity_id)
        if obj is None or obj.tenant_id != actor.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"{entity_name} not found")
        return obj

    @router.put("/{entity_id}", response_model=out_schema)
    def update(
        entity_id: str,
        payload: dict,
        actor: User = Depends(require_roles(*WRITE_ROLES)),
        db: Session = Depends(get_db),
    ):
        db.get(model, entity_id)
        if obj is None or obj.tenant_id != actor.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"{entity_name} not found")
        body = _validated(create_schema, payload)
        for key, value in body.model_dump().items():
            setattr(obj, key, value)
        db.flush()
        audit(
            db,
            action=f"{entity_name}_updated",
            tenant_id=actor.tenant_id,
            actor_id=actor.id,
            entity=entity_name,
            entity_id=obj.id,
        )
        db.commit()
        db.refresh(obj)
        return obj

    @router.delete("/{entity_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete(
        entity_id: str,
        actor: User = Depends(require_roles(Role.admin)),
        db: Session = Depends(get_db),
    ):
        obj = db.get(model, entity_id)
        if obj is None or obj.tenant_id != actor.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"{entity_name} not found")
        db.delete(obj)
        audit(
            db,
            action=f"{entity_name}_deleted",
            tenant_id=actor.tenant_id,
            actor_id=actor.id,
            entity=entity_name,
            entity_id=entity_id,
        )
        db.commit()

    return router


ASSET_ROUTES = _make_crud_router(
    entity_name="asset", prefix="assets", model=Asset,
    create_schema=AssetCreate, out_schema=AssetOut,
)
PROCESS_ROUTES = _make_crud_router(
    entity_name="process", prefix="processes", model=BusinessProcess,
    create_schema=ProcessCreate, out_schema=ProcessOut,
)
REVENUE_ROUTES = _make_crud_router(
    entity_name="revenue_stream", prefix="revenue-streams", model=RevenueStream,
    create_schema=RevenueStreamCreate, out_schema=RevenueStreamOut,
)
DATA_TYPE_ROUTES = _make_crud_router(
    entity_name="data_type", prefix="data-types", model=DataType,
    create_schema=DataTypeCreate, out_schema=DataTypeOut,
)
REGULATION_ROUTES = _make_crud_router(
    entity_name="regulation", prefix="regulations", model=Regulation,
    create_schema=RegulationCreate, out_schema=RegulationOut,
)
APPETITE_ROUTES = _make_crud_router(
    entity_name="risk_appetite", prefix="risk-appetite", model=RiskAppetite,
    create_schema=AppetiteCreate, out_schema=AppetiteOut,
)
MATERIALITY_ROUTES = _make_crud_router(
    entity_name="materiality_threshold", prefix="materiality", model=MaterialityThreshold,
    create_schema=MaterialityCreate, out_schema=MaterialityOut,
)


@context_router.post("/links", response_model=LinkOut, status_code=status.HTTP_201_CREATED)
def create_link(
    payload: dict,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> ContextLink:
    body = _validated(LinkCreate, payload)
    referenced = {
        "asset": body.asset_id,
        "process": body.process_id,
        "revenue_stream": body.revenue_stream_id,
        "data_type": body.data_type_id,
        "regulation": body.regulation_id,
    }
    models = {
        "asset": Asset,
        "process": BusinessProcess,
        "revenue_stream": RevenueStream,
        "data_type": DataType,
        "regulation": Regulation,
    }
    for name, entity_id in referenced.items():
        if entity_id is None:
            continue
        obj = db.get(models[name], entity_id)
        if obj is None or obj.tenant_id != actor.tenant_id:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, f"Unknown {name} referenced in link"
            )
    link = ContextLink(tenant_id=actor.tenant_id, **body.model_dump())
    db.add(link)
    db.flush()
    audit(
        db,
        action="context_link_created",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="context_link",
        entity_id=link.id,
    )
    db.commit()
    db.refresh(link)
    return link


@context_router.get("/links", response_model=list[LinkOut])
def list_links(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    asset_id: str | None = None,
) -> list[ContextLink]:
    query = select(ContextLink).where(ContextLink.tenant_id == actor.tenant_id)
    if asset_id is not None:
        query = query.where(ContextLink.asset_id == asset_id)
    return list(db.scalars(query).all())


@context_router.post("/import", response_model=ImportReport)
def import_context(
    file: UploadFile,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> Any:
    data = file.file.read()
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Empty file")
    text = data.decode("utf-8-sig")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        import json

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Invalid JSON: {exc}")
        report = import_json_payload(db, actor.tenant_id, payload)
    else:
        report = import_csv_text(db, actor.tenant_id, text)
    audit(
        db,
        action="context_imported",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="context",
        details={
            "created": report.created,
            "updated": report.updated,
            "links_created": report.links_created,
            "errors": len(report.errors),
        },
    )
    db.commit()
    return report


@context_router.get("/organization")
def get_organization(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    profile = db.scalar(
        select(OrgProfile).where(OrgProfile.tenant_id == actor.tenant_id)
    )
    return {"id": profile.id, "name": profile.name} if profile else {"name": ""}


@context_router.put("/organization")
def set_organization(
    payload: dict,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    name = str(payload.get("name", "")).strip()
    if not name:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "Organization name is required"
        )
    profile = db.scalar(
        select(OrgProfile).where(OrgProfile.tenant_id == actor.tenant_id)
    )
    if profile is None:
        profile = OrgProfile(tenant_id=actor.tenant_id, name=name)
        db.add(profile)
        entity_id = None
    else:
        profile.name = name
        entity_id = profile.id
    db.flush()
    audit(
        db,
        action="organization_updated",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="org_profile",
        entity_id=entity_id or profile.id,
        details={"name": name},
    )
    db.commit()
    db.refresh(profile)
    return {"id": profile.id, "name": profile.name}


@context_router.post(
    "/disclosure-committee",
    response_model=CommitteeMemberOut,
    status_code=status.HTTP_201_CREATED,
)
def add_committee_member(
    payload: dict,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> DisclosureCommitteeMember:
    body = _validated(CommitteeMemberCreate, payload)
    member = DisclosureCommitteeMember(tenant_id=actor.tenant_id, **body.model_dump())
    db.add(member)
    db.flush()
    audit(
        db,
        action="committee_member_added",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="disclosure_committee_member",
        entity_id=member.id,
        details={"name": member.name},
    )
    db.commit()
    db.refresh(member)
    return member


@context_router.get("/disclosure-committee", response_model=list[CommitteeMemberOut])
def list_committee_members(
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DisclosureCommitteeMember]:
    return list(
        db.scalars(
            select(DisclosureCommitteeMember).where(
                DisclosureCommitteeMember.tenant_id == actor.tenant_id
            )
        ).all()
    )


@context_router.delete(
    "/disclosure-committee/{member_id}", status_code=status.HTTP_204_NO_CONTENT
)
def remove_committee_member(
    member_id: str,
    actor: User = Depends(require_roles(*WRITE_ROLES)),
    db: Session = Depends(get_db),
) -> None:
    member = db.get(DisclosureCommitteeMember, member_id)
    if member is None or member.tenant_id != actor.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Committee member not found")
    audit(
        db,
        action="committee_member_removed",
        tenant_id=actor.tenant_id,
        actor_id=actor.id,
        entity="disclosure_committee_member",
        entity_id=member.id,
        details={"name": member.name},
    )
    db.delete(member)
    db.commit()



for routes in (
    ASSET_ROUTES, PROCESS_ROUTES, REVENUE_ROUTES, DATA_TYPE_ROUTES,
    REGULATION_ROUTES, APPETITE_ROUTES, MATERIALITY_ROUTES,
):
    context_router.include_router(routes)
