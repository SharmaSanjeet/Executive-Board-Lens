"""Context matching: resolve a finding's affected asset to business context.

This is the foundation for Phase 4's risk translation: before generating any
business statement, the translator asks this service what context exists, and
any missing category becomes a `missing_context` entry with lowered confidence.
"""
from __future__ import annotations

import difflib
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    Asset,
    BusinessProcess,
    ContextLink,
    DataType,
    Finding,
    Regulation,
    RevenueStream,
)


def normalize_name(name: str) -> str:
    lowered = name.lower().strip()
    # drop common host qualifiers: api., www., vpn., admin., and TLD suffixes
    parts = lowered.split(".")
    parts = [p for p in parts if p not in ("com", "net", "org", "io", "local", "internal", "co")]
    return re.sub(r"[^a-z0-9]+", " ", ".".join(parts)).strip()


def _score(finding_asset: str, asset_name: str) -> float:
    a = normalize_name(finding_asset)
    b = normalize_name(asset_name)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    if a in b or b in a:
        return 0.9
    # every asset token (crudely stemmed) appears in the finding's asset name:
    # "Payment API" matches "api.payments.meridianretail.com"
    a_tokens = {t.rstrip("s") for t in a.split()}
    b_tokens = {t.rstrip("s") for t in b.split()}
    if b_tokens and b_tokens <= a_tokens:
        return 0.8
    return difflib.SequenceMatcher(None, a, b).ratio()


def find_asset(db: Session, tenant_id: str, finding_asset: str) -> Asset | None:
    """Best-match context asset for a finding's affected_asset, or None."""
    assets = list(db.scalars(select(Asset).where(Asset.tenant_id == tenant_id)).all())
    if not assets:
        return None
    best_asset = None
    best_score = 0.0
    for asset in assets:
        score = _score(finding_asset, asset.name)
        if score > best_score:
            best_score = score
            best_asset = asset
    return best_asset if best_score >= 0.6 else None


def context_for_finding(db: Session, finding: Finding) -> dict:
    """Everything the translation stage needs: matched context + missing flags."""
    asset = find_asset(db, finding.tenant_id, finding.affected_asset)
    if asset is None:
        return {
            "matched": False,
            "asset": None,
            "asset_name_sought": finding.affected_asset,
            "processes": [],
            "revenue_streams": [],
            "data_types": [],
            "regulations": [],
            "missing": [
                "asset", "processes", "revenue_streams", "data_types", "regulations",
            ],
        }

    links = list(
        db.scalars(
            select(ContextLink).where(
                ContextLink.tenant_id == finding.tenant_id,
                ContextLink.asset_id == asset.id,
            )
        ).all()
    )

    def _by_id(model, ids):
        if not ids:
            return []
        return list(db.scalars(select(model).where(model.id.in_(ids))).all())

    processes = _by_id(
        BusinessProcess, [l.process_id for l in links if l.process_id]
    )
    revenue_streams = _by_id(
        RevenueStream, [l.revenue_stream_id for l in links if l.revenue_stream_id]
    )
    data_types = _by_id(
        DataType, [l.data_type_id for l in links if l.data_type_id]
    )
    regulations = _by_id(
        Regulation, [l.regulation_id for l in links if l.regulation_id]
    )

    missing = []
    if not processes:
        missing.append("processes")
    if not revenue_streams:
        missing.append("revenue_streams")
    if not data_types:
        missing.append("data_types")
    if not regulations:
        missing.append("regulations")

    return {
        "matched": True,
        "asset": asset,
        "processes": processes,
        "revenue_streams": revenue_streams,
        "data_types": data_types,
        "regulations": regulations,
        "missing": missing,
    }
