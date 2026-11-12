"""Evaluation harness: runs ingestion + extraction over /samples and scores
accuracy against expected_findings.json.

Usage (inside the api container, with samples mounted and a real API key):
    docker compose run --rm -v "$(pwd)/samples:/samples" api \
        python -m eval.run_eval --samples-dir /samples

Requires ABL_ANTHROPIC_API_KEY. Without a key the harness exits with an error.
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import sqlite3
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.ingest import ingest_document
from app.extract import run_extraction
from app.llm import get_llm_client
from app.models import Document, Project, Tenant

SUPPORTED = ("pentest_report.pdf", "pentest_report.docx", "scanner_findings.csv")


def normalize_title(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()


def match_finding(expected: dict, extracted: list[dict]) -> dict | None:
    """Finds the extracted finding matching an expected one (exact then fuzzy >= 0.75)."""
    target = normalize_title(expected["title"])
    candidates = {normalize_title(e["title"]): e for e in extracted}
    if target in candidates:
        return candidates[target]
    best = difflib.get_close_matches(target, candidates, n=1, cutoff=0.75)
    return candidates[best[0]] if best else None


def score_document(expected: list[dict], extracted: list[dict]) -> dict:
    matched = []
    matched_titles = set()
    for exp in expected:
        got = match_finding(exp, extracted)
        if got is not None and got["title"] not in matched_titles:
            matched.append((exp, got))
            matched_titles.add(got["title"])

    field_results = {
        "severity": 0,
        "affected_asset": 0,
        "cvss_score": 0,
        "location": 0,
    }
    for exp, got in matched:
        if exp["severity"].lower() == got["severity_stated"].lower():
            field_results["severity"] += 1
        if exp["affected_asset"] == got["affected_asset"]:
            field_results["affected_asset"] += 1
        exp_cvss = exp.get("cvss_score")
        got_cvss = got.get("cvss_score")
        if exp_cvss is None and got_cvss is None:
            field_results["cvss_score"] += 1
        elif exp_cvss is not None and got_cvss is not None and abs(exp_cvss - got_cvss) <= 0.1:
            field_results["cvss_score"] += 1
        if "page" in exp:
            if exp["page"] in got["source_ref"].get("pages", []):
                field_results["location"] += 1
        elif "section" in exp:
            if exp["section"] in got["source_ref"].get("sections", []):
                field_results["location"] += 1

    n = len(matched)
    return {
        "expected": len(expected),
        "extracted": len(extracted),
        "matched": n,
        "recall": round(n / len(expected), 3) if expected else None,
        "precision": round(n / len(extracted), 3) if extracted else None,
        "field_accuracy": {
            k: (round(v / n, 3) if n else None) for k, v in field_results.items()
        },
    }


def run(samples_dir: str, out_path: str | None) -> dict:
    client = get_llm_client()  # raises LlmNotConfiguredError without a key

    engine = create_engine("sqlite:///eval_tmp.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    db = Session()

    samples = Path(samples_dir)
    expected_all = json.loads((samples / "expected_findings.json").read_text(encoding="utf-8"))

    tenant = Tenant(name="Eval Tenant")
    db.add(tenant)
    db.flush()
    project = Project(tenant_id=tenant.id, name="Eval Project")
    db.add(project)
    db.commit()

    results = {}
    for filename in SUPPORTED:
        data = (samples / filename).read_bytes()
        document = Document(
            tenant_id=tenant.id,
            project_id=project.id,
            filename=filename,
            mime_type="application/octet-stream",
            sha256="0" * 64,
        )
        db.add(document)
        db.commit()

        ingest_document(db, document, data)
        db.commit()
        findings = run_extraction(db, document, client=client)
        extracted = [
            {
                "title": f.title,
                "severity_stated": f.severity_stated,
                "affected_asset": f.affected_asset,
                "cvss_score": f.cvss_score,
                "source_ref": f.source_ref,
            }
            for f in findings
        ]
        results[filename] = {
            "score": score_document(expected_all[filename], extracted),
            "injection_flags": len(document.injection_flags or []),
            "extracted": [
                {"title": e["title"], "severity": e["severity_stated"]} for e in extracted
            ],
        }

    db.close()
    engine.dispose()
    Path("eval_tmp.db").unlink(missing_ok=True)

    if out_path:
        Path(out_path).write_text(json.dumps(results, indent=2), encoding="utf-8")

    print(f"{'document':<26} {'expected':>8} {'extracted':>9} {'matched':>7} {'recall':>7} {'precision':>9}")
    for filename, r in results.items():
        s = r["score"]
        print(
            f"{filename:<26} {s['expected']:>8} {s['extracted']:>9} {s['matched']:>7} "
            f"{s['recall']:>7} {s['precision']:>9}"
        )
        for field, acc in s["field_accuracy"].items():
            print(f"    {field}: {acc}")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run extraction evaluation harness")
    parser.add_argument("--samples-dir", default="../samples")
    parser.add_argument("--out", default=None, help="Write full JSON report to this path")
    args = parser.parse_args()
    run(args.samples_dir, args.out)
