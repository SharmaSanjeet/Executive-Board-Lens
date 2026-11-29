"""Jira Cloud integration: pull issues via JQL and map them to findings.

Issues are already structured data, so imports skip the LLM extraction
pass entirely — findings are deterministic and carry the issue key (and
a link back to the issue) as their source reference.
"""
from __future__ import annotations

import httpx


class JiraError(Exception):
    """Jira failure with an actionable message for the user."""


SEVERITY_BY_PRIORITY = {
    "highest": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "lowest": "Low",
}


def normalize_site(site: str) -> str:
    site = (site or "").strip().rstrip("/")
    if not site:
        raise JiraError(
            "Jira site URL is required, e.g. https://yourcompany.atlassian.net"
        )
    if not site.startswith(("http://", "https://")):
        site = "https://" + site
    return site


def adf_to_text(node: object) -> str:
    """Atlassian Document Format (REST v3 descriptions) -> plain text."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if not isinstance(node, dict):
        return ""
    if node.get("type") == "text":
        return str(node.get("text") or "")
    parts = []
    for child in node.get("content") or []:
        text = adf_to_text(child)
        if text:
            parts.append(text)
    return "\n".join(parts)


def jira_search(
    site: str,
    email: str,
    token: str,
    jql: str,
    max_results: int = 100,
) -> list[dict]:
    """Runs the JQL query against Jira Cloud and returns raw issues."""
    jql = (jql or "").strip()
    if not jql:
        raise JiraError("A JQL query is required, e.g. project = SEC AND labels = vulnerability")
    base = normalize_site(site)
    url = base + "/rest/api/3/search"

    issues: list[dict] = []
    start_at = 0
    try:
        with httpx.Client(auth=(email, token), timeout=30) as http:
            while len(issues) < max_results:
                resp = http.get(url, params={
                    "jql": jql,
                    "startAt": start_at,
                    "maxResults": 100,
                    "fields": "summary,description,status,priority,labels",
                })
                if resp.status_code in (401, 403):
                    raise JiraError(
                        "Jira rejected the credentials — check the site URL, "
                        "email and API token (created at "
                        "id.atlassian.com/manage-profile/security/api-tokens)"
                    )
                if resp.status_code == 400:
                    raise JiraError(
                        "Jira could not run the JQL query: "
                        + _error_messages(resp)
                    )
                resp.raise_for_status()
                body = resp.json()
                batch = body.get("issues") or []
                issues.extend(batch)
                if body.get("isLast", True) or not batch:
                    break
                start_at += len(batch)
    except JiraError:
        raise
    except httpx.HTTPError as exc:
        raise JiraError(f"Could not reach Jira at {site}: {exc}") from exc
    return issues[:max_results]


def _error_messages(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        messages = [
            e.get("message", "") for e in body.get("errorMessages", [])
        ]
        messages += [
            entry.get("text", "")
            for entry in (body.get("errors") or {}).values()
            if isinstance(entry, dict)
        ]
        messages += [
            str(v) for v in (body.get("errors") or {}).values()
            if not isinstance(v, dict)
        ]
        return "; ".join(m for m in messages if m) or "invalid JQL"
    except Exception:  # noqa: BLE001 - defensive: body may not be JSON
        return "invalid JQL"


def map_issue(issue: dict, site: str) -> dict:
    """One Jira issue -> one finding draft (see app.scanners for the shape)."""
    key = issue.get("key") or ""
    fields = issue.get("fields") or {}
    priority = ((fields.get("priority") or {}).get("name") or "").strip()
    severity = SEVERITY_BY_PRIORITY.get(priority.lower(), "Medium")
    summary = (fields.get("summary") or key or "Jira issue").strip()
    description = adf_to_text(fields.get("description"))
    base = normalize_site(site)
    host = base.split("//", 1)[1]

    return {
        "title": f"{key}: {summary}" if key else summary,
        "severity_stated": severity,
        "description": description,
        "affected_asset": key or host,
        "evidence": description,
        "remediation": "",
        "source_ref": {
            "filename": f"Jira ({host})",
            "pages": [],
            "sections": [key] if key else [],
            "url": f"{base}/browse/{key}" if key else None,
        },
        "extraction_confidence": "high",
    }
