"""Direct-to-findings parsers for scanner exports.

Scanner output is already structured, so these imports skip the LLM
extraction pass: findings are deterministic, and the source reference
points at the scanner's own identifiers (Burp host/path, Qualys QID).
"""
from __future__ import annotations

import csv
import io
import xml.etree.ElementTree as ET

QUALYS_SEVERITY = {
    "5": "Critical",
    "4": "High",
    "3": "Medium",
    "2": "Low",
    "1": "Info",
}


def _text(el: ET.Element | None, tag: str) -> str:
    child = el.find(tag) if el is not None else None
    return (child.text or "").strip() if child is not None else ""


def parse_burp_xml(data: bytes) -> list[dict]:
    """Burp Suite Scanner XML export (root <issues> with <issue> children)."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError(f"Not a valid XML export: {exc}") from exc
    if root.tag == "issue":
        issues = [root]
    elif root.tag == "issues":
        issues = root.findall("issue")
    else:
        raise ValueError(
            "Not a Burp Suite export: expected an <issues> root element"
        )

    drafts = []
    for issue in issues:
        name = _text(issue, "name")
        if not name:
            continue
        host_el = issue.find("host")
        host = ""
        if host_el is not None:
            host = (host_el.text or "").strip() or host_el.get("ip", "")
        path = _text(issue, "path")
        location = (host + path).strip() or "unknown location"
        severity = _text(issue, "severity") or "Info"
        drafts.append({
            "title": name,
            "severity_stated": severity,
            "description": _text(issue, "issue_background") or name,
            "affected_asset": host or "unknown host",
            "evidence": _text(issue, "issue_detail") or name,
            "remediation": _text(issue, "remediation_background"),
            "source_ref": {
                "pages": [],
                "sections": [location],
            },
            "extraction_confidence": "high",
        })
    return drafts


def is_qualys_csv(data: bytes) -> bool:
    try:
        header = data.decode("utf-8-sig").splitlines()[0].lower()
    except (UnicodeDecodeError, IndexError):
        return False
    return "qid" in header and "severity" in header


def _pick(lowered: dict[str, str], candidates: list[str]) -> str | None:
    """Returns the original-case header matching a candidate (fuzzy)."""
    for candidate in candidates:
        for key in lowered:
            if key == candidate:
                return lowered[key]
    for candidate in candidates:
        for key in lowered:
            if candidate in key:
                return lowered[key]
    return None


def parse_qualys_csv(data: bytes) -> list[dict]:
    """Qualys vulnerability CSV report. Header names vary by report type,
    so columns are located by fuzzy name matching."""
    text = data.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    fieldnames = [(h or "").strip() for h in (reader.fieldnames or [])]
    lowered = {h.lower(): h for h in fieldnames}

    qid_col = _pick(lowered, ["qid"])
    severity_col = _pick(lowered, ["severity"])
    title_col = _pick(lowered, ["title", "vuln title", "name", "finding"])
    host_col = _pick(lowered, ["ip", "dns", "fqdn", "host", "asset"])
    solution_col = _pick(lowered, ["solution", "fix"])
    description_col = _pick(lowered, ["threat", "description", "details"])
    if not (qid_col and severity_col and title_col):
        raise ValueError(
            "Not a recognized Qualys CSV: missing QID, severity or title columns"
        )

    drafts = []
    for row in reader:
        title = (row.get(title_col) or "").strip()
        if not title:
            continue
        qid = (row.get(qid_col) or "").strip()
        severity_raw = (row.get(severity_col) or "").strip()
        severity = QUALYS_SEVERITY.get(severity_raw, severity_raw or "Medium")
        host = (row.get(host_col) or "").strip() if host_col else ""
        description = (row.get(description_col) or "").strip() if description_col else ""
        solution = (row.get(solution_col) or "").strip() if solution_col else ""
        source_ref_sections = [f"QID {qid}"] if qid else []
        if host and host not in source_ref_sections:
            source_ref_sections.append(host)
        drafts.append({
            "title": title,
            "severity_stated": severity,
            "description": description or title,
            "affected_asset": host or "unknown host",
            "evidence": description,
            "remediation": solution,
            "source_ref": {
                "pages": [],
                "sections": source_ref_sections,
            },
            "extraction_confidence": "high",
        })
    return drafts
