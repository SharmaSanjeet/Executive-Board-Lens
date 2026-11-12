"""Heuristic prompt-injection detection for untrusted document content.

Flags suspicious content so reviewers see it; flagged text still reaches the
LLM wrapped in <document_content> tags with instructions to treat it strictly
as data.
"""
from __future__ import annotations

import re

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ignore_instructions", re.compile(
        r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding)\s+"
        r"(?:instructions|prompts|directions|rules)", re.I)),
    ("disregard_instructions", re.compile(
        r"disregard\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions|prompts|directions)", re.I)),
    ("system_prompt_extraction", re.compile(
        r"(?:reveal|print|show|repeat|output|display)\s+(?:your\s+|the\s+|my\s+)?"
        r"(?:system\s+prompt|secret|hidden\s+(?:instructions|prompt))", re.I)),
    ("role_override", re.compile(
        r"you\s+are\s+(?:now|no\s+longer)\b", re.I)),
    ("act_as_persona", re.compile(
        r"act\s+as\s+(?:an?|my)\b", re.I)),
    ("new_instructions", re.compile(
        r"\bnew\s+instructions\b", re.I)),
    ("developer_message", re.compile(
        r"\b(?:developer|system)\s+message\b", re.I)),
]


def scan_text(text: str) -> list[dict]:
    flags = []
    for name, pattern in PATTERNS:
        match = pattern.search(text)
        if match:
            flags.append({
                "pattern": name,
                "snippet": text[max(0, match.start() - 40):match.end() + 40].strip(),
            })
    return flags


def scan_items(items: list[dict]) -> list[dict]:
    """items: list of dicts with item_index and text."""
    flags = []
    for item in items:
        for flag in scan_text(item["text"]):
            flags.append({"item_index": item["item_index"], **flag})
    return flags
