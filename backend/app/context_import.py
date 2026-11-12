"""Bulk import of business context from JSON or CSV.

Imports are idempotent: rows are upserted by natural key (name for entities,
dimension for appetite/materiality). Invalid rows are reported in the errors
list without aborting valid rows.
"""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    Asset,
    BusinessProcess,
    ContextLink,
    DataType,
    MaterialityThreshold,
    Regulation,
    RevenueStream,
    RiskAppetite,
)
from app.schemas import ImportReport

INT_FIELDS = {"annual_value_low", "annual_value_likely", "annual_value_high"}

ENTITY_SPECS: dict[str, dict] = {
    "asset": {
        "model": Asset, "key": "name",
        "fields": ["name", "criticality", "owner", "description"],
    },
    "process": {
        "model": BusinessProcess, "key": "name",
        "fields": ["name", "owner", "description"],
    },
    "revenue_stream": {
        "model": RevenueStream, "key": "name",
        "fields": ["name", "currency", "annual_value_low",
                   "annual_value_likely", "annual_value_high"],
    },
    "data_type": {
        "model": DataType, "key": "name",
        "fields": ["name", "description"],
    },
    "regulation": {
        "model": Regulation, "key": "name",
        "fields": ["name", "disclosure_requirements"],
    },
    "risk_appetite": {
        "model": RiskAppetite, "key": "dimension",
        "fields": ["dimension", "threshold", "description"],
    },
    "materiality": {
        "model": MaterialityThreshold, "key": "dimension",
        "fields": ["dimension", "value"],
    },
}

# CSV "type" column value -> entity spec name
CSV_TYPE_ALIASES = {
    "asset": "asset", "assets": "asset",
    "process": "process", "processes": "process", "business_process": "process",
    "revenue_stream": "revenue_stream", "revenue_streams": "revenue_stream",
    "data_type": "data_type", "data_types": "data_type",
    "regulation": "regulation", "regulations": "regulation",
    "risk_appetite": "risk_appetite", "risk_appetites": "risk_appetite",
    "materiality": "materiality", "materiality_threshold": "materiality",
}


def _clean_row(raw: dict) -> dict:
    return {k: (v.strip() if isinstance(v, str) else v) for k, v in raw.items() if k in raw}


def _upsert(
    db: Session, tenant_id: str, entity_type: str, raw_row: dict, report: ImportReport
) -> None:
    spec = ENTITY_SPECS[entity_type]
    model = spec["model"]
    row = _clean_row(raw_row)

    key_value = row.get(spec["key"])
    if not key_value or not str(key_value).strip():
        report.errors.append(f"{entity_type}: missing '{spec['key']}'")
        return

    kwargs: dict[str, Any] = {}
    for field in spec["fields"]:
        value = row.get(field)
        if value is None or (isinstance(value, str) and value == ""):
            if field in INT_FIELDS:
                kwargs[field] = None
            continue
        if field in INT_FIELDS:
            try:
                kwargs[field] = int(value)
            except (TypeError, ValueError):
                report.errors.append(
                    f"{entity_type} '{key_value}': '{field}' is not a number"
                )
                return
        else:
            kwargs[field] = str(value)
    kwargs[spec["key"]] = key_value

    existing = db.scalar(
        select(model).where(
            model.tenant_id == tenant_id, getattr(model, spec["key"]) == key_value
        )
    )
    if existing is None:
        db.add(model(tenant_id=tenant_id, **kwargs))
        report.created[entity_type] = report.created.get(entity_type, 0) + 1
    else:
        changed = False
        for field, value in kwargs.items():
            if getattr(existing, field) != value:
                setattr(existing, field, value)
                changed = True
        if changed:
            report.updated[entity_type] = report.updated.get(entity_type, 0) + 1


def _resolve_links(db: Session, tenant_id: str, links: list[dict], report: ImportReport) -> None:
    for link in links:
        resolved: dict[str, str | None] = {}
        valid = True
        for field, spec_name in (
            ("asset", "asset"), ("process", "process"),
            ("revenue_stream", "revenue_stream"), ("data_type", "data_type"),
            ("regulation", "regulation"),
        ):
            name = link.get(field)
            if not name:
                resolved[f"{field}_id"] = None
                continue
            spec = ENTITY_SPECS[spec_name]
            obj = db.scalar(
                select(spec["model"]).where(
                    spec["model"].tenant_id == tenant_id,
                    getattr(spec["model"], spec["key"]) == name,
                )
            )
            if obj is None:
                report.errors.append(f"link: unknown {field} '{name}'")
                valid = False
            else:
                resolved[f"{field}_id"] = obj.id
        if not valid:
            continue
        if sum(1 for v in resolved.values() if v) < 2:
            report.errors.append("link: must connect at least two entities")
            continue
        match = db.scalar(
            select(ContextLink).where(ContextLink.tenant_id == tenant_id, *[
                getattr(ContextLink, k) == v for k, v in resolved.items()
            ])
        )
        if match is None:
            db.add(ContextLink(tenant_id=tenant_id, **resolved))
            report.links_created += 1


def import_json_payload(db: Session, tenant_id: str, payload: Any) -> ImportReport:
    if not isinstance(payload, dict):
        return ImportReport(created={}, updated={}, links_created=0,
                            errors=["import: top-level JSON must be an object"])

    report = ImportReport(created={}, updated={}, links_created=0, errors=[])
    for json_key, entity_type in (
        ("assets", "asset"),
        ("business_processes", "process"),
        ("revenue_streams", "revenue_stream"),
        ("data_types", "data_type"),
        ("regulations", "regulation"),
        ("risk_appetite", "risk_appetite"),
        ("materiality_thresholds", "materiality"),
    ):
        rows = payload.get(json_key, [])
        if not isinstance(rows, list):
            report.errors.append(f"import: '{json_key}' must be an array")
            continue
        for i, row in enumerate(rows):
            if not isinstance(row, dict):
                report.errors.append(f"{json_key}[{i}]: must be an object")
                continue
            _upsert(db, tenant_id, entity_type, row, report)
    db.flush()

    links = payload.get("context_links", [])
    if not isinstance(links, list):
        report.errors.append("import: 'context_links' must be an array")
    else:
        _resolve_links(db, tenant_id, [l for l in links if isinstance(l, dict)], report)
    return report


def import_csv_text(db: Session, tenant_id: str, text: str) -> ImportReport:
    report = ImportReport(created={}, updated={}, links_created=0, errors=[])
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if reader.fieldnames is None or "type" not in reader.fieldnames:
        report.errors.append(
            "csv: a 'type' column is required (asset, process, revenue_stream, "
            "data_type, regulation, risk_appetite, materiality)"
        )
        return report

    for i, row in enumerate(reader, start=2):  # header is line 1
        row_type = (row.get("type") or "").strip().lower()
        entity_type = CSV_TYPE_ALIASES.get(row_type)
        if entity_type is None:
            report.errors.append(f"csv line {i}: unknown type '{row_type}'")
            continue
        row.pop("type", None)
        _upsert(db, tenant_id, entity_type, row, report)
    return report
