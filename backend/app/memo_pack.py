"""Determination-memo rendering: the committee's formal record as PDF or DOCX.

The memo snapshots the brief it is based on and the attendees, so the
document stands alone as the record of what the committee knew, decided,
and when. Versioned: re-determinations export as new versions; this file
never rewrites history.
"""
from __future__ import annotations

import io
from datetime import datetime

from app.board_pack import ACCENT, LIGHT, NAVY, _latin

DECISION_LABELS = {"material": "MATERIAL", "not_material": "NOT MATERIAL"}


def _brief_block(memo: dict) -> dict:
    return memo.get("brief") or {}


def _fmt_dt(iso: str | None) -> str:
    if not iso:
        return "—"
    return datetime.fromisoformat(iso).strftime("%d %b %Y, %H:%M %Z").strip()


def render_memo_pdf(memo: dict) -> bytes:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    class MemoPdf(FPDF):
        def footer(self) -> None:
            self.set_y(-14)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(120, 120, 120)
            org = memo.get("organization")
            label = f"Executive Board Lens - {org}" if org else "Executive Board Lens"
            self.cell(
                0, 4,
                _latin(f"{label} - Page {self.page_no()} of {{nb}}"),
                align="C",
            )
            self.set_text_color(0, 0, 0)

    fp = MemoPdf()
    fp.set_auto_page_break(auto=True, margin=18)
    fp.set_margins(15, 15, 15)
    fp.alias_nb_pages()
    fp.add_page()

    def mc(height: float, text: str) -> None:
        fp.multi_cell(0, height, _latin(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def heading(text: str) -> None:
        fp.ln(3)
        fp.set_text_color(*NAVY)
        fp.set_font("Helvetica", "B", 12)
        mc(7, text)
        fp.set_text_color(0, 0, 0)
        fp.set_font("Helvetica", "", 10)

    brief = _brief_block(memo)

    # Cover: navy panel with the record identity
    fp.set_fill_color(*NAVY)
    fp.rect(0, 0, 210, 100, style="F")
    fp.set_y(18)
    fp.set_text_color(*LIGHT)
    fp.set_font("Helvetica", "B", 9)
    mc(5, "CONFIDENTIAL - DISCLOSURE COMMITTEE RECORD")
    fp.set_text_color(255, 255, 255)
    fp.set_font("Helvetica", "B", 24)
    mc(11, "Materiality Determination Memo")
    fp.set_font("Helvetica", "", 13)
    if memo.get("organization"):
        mc(7, memo["organization"])
    mc(7, memo["incident_title"])
    fp.set_text_color(*LIGHT)
    fp.set_font("Helvetica", "", 11)
    mc(6, f"Version {memo['version']} - decided {_fmt_dt(memo['decided_at'])}")

    fp.set_text_color(0, 0, 0)
    fp.set_y(108)
    fp.set_font("Helvetica", "B", 14)
    mc(8, "Decision: " + DECISION_LABELS.get(memo["decision"], memo["decision"]))
    fp.set_font("Helvetica", "", 10)

    heading("Committee attendees")
    if memo["attendees"]:
        for a in memo["attendees"]:
            mc(5, f"- {a['name']}" + (f" ({a['role']})" if a.get("role") else ""))
    else:
        mc(5, "No attendees recorded.")

    heading("Basis for the decision (determination brief snapshot)")
    mc(5, (
        f"Brief recommendation: {brief.get('recommendation', 'n/a')} "
        f"(confidence: {brief.get('confidence', 'n/a')}) - "
        f"generated {_fmt_dt(brief.get('created_at'))}"
    ))
    if brief.get("summary"):
        mc(5, brief["summary"])
    for factor in brief.get("factors", []):
        fp.set_font("Helvetica", "B", 10)
        mc(5, f"[{factor['direction'].upper()}] {factor['dimension']}")
        fp.set_font("Helvetica", "", 10)
        mc(5, factor["statement"])
        if factor.get("evidence"):
            fp.set_font("Helvetica", "I", 9)
            mc(4, "Evidence: " + "; ".join(factor["evidence"]))
            fp.set_font("Helvetica", "", 10)
    if brief.get("gaps"):
        fp.set_text_color(146, 64, 14)
        mc(5, "Evidence gaps at decision time: " + " ".join(brief["gaps"]))
        fp.set_text_color(0, 0, 0)

    heading("Committee rationale")
    mc(5, memo.get("rationale") or "No rationale recorded.")

    heading("Disclosure clock")
    if memo.get("materiality_determined_at"):
        mc(5, (
            f"Materiality determined: {_fmt_dt(memo['materiality_determined_at'])}"
        ))
        mc(5, f"Disclosure deadline (4 business days): {_fmt_dt(memo['disclosure_deadline'])}")
    else:
        mc(5, "Materiality determination timestamp not set; the 4-business-day clock has not started.")

    heading("Versioning and scope")
    mc(5, (
        f"This is version {memo['version']} of the memo. Re-determinations are "
        "recorded as new versions; earlier versions remain part of the trail."
    ))
    mc(5, (
        "Decision support with a documented trail - this memo does not "
        "constitute legal advice or a legal conclusion of materiality."
    ))

    return bytes(fp.output())


def render_memo_docx(memo: dict) -> bytes:
    import docx
    from docx.shared import Pt, RGBColor

    document = docx.Document()
    brief = _brief_block(memo)

    def para(text: str, size: int = 11, bold: bool = False, italic: bool = False,
             color: tuple[int, int, int] | None = None) -> None:
        p = document.add_paragraph()
        run = p.add_run(text)
        run.font.size = Pt(size)
        run.bold = bold
        run.italic = italic
        if color:
            run.font.color.rgb = RGBColor(*color)

    def heading(text: str) -> None:
        document.add_heading(text, level=1)

    para("CONFIDENTIAL - DISCLOSURE COMMITTEE RECORD", 9, bold=True, color=LIGHT)
    para("Materiality Determination Memo", 26, bold=True, color=NAVY)
    if memo.get("organization"):
        para(memo["organization"], 14)
    para(memo["incident_title"], 14)
    para(f"Version {memo['version']} - decided {_fmt_dt(memo['decided_at'])}", 11, color=LIGHT)

    para("Decision: " + DECISION_LABELS.get(memo["decision"], memo["decision"]), 14, bold=True)

    heading("Committee attendees")
    if memo["attendees"]:
        for a in memo["attendees"]:
            document.add_paragraph(
                f"{a['name']}" + (f" ({a['role']})" if a.get("role") else ""),
                style="List Bullet",
            )
    else:
        para("No attendees recorded.")

    heading("Basis for the decision (determination brief snapshot)")
    para(
        f"Brief recommendation: {brief.get('recommendation', 'n/a')} "
        f"(confidence: {brief.get('confidence', 'n/a')}) - "
        f"generated {_fmt_dt(brief.get('created_at'))}"
    )
    if brief.get("summary"):
        para(brief["summary"])
    for factor in brief.get("factors", []):
        para(f"[{factor['direction'].upper()}] {factor['dimension']}", 11, bold=True)
        para(factor["statement"])
        if factor.get("evidence"):
            para("Evidence: " + "; ".join(factor["evidence"]), 9, italic=True)
    if brief.get("gaps"):
        para("Evidence gaps at decision time: " + " ".join(brief["gaps"]), 10, italic=True)

    heading("Committee rationale")
    para(memo.get("rationale") or "No rationale recorded.")

    heading("Disclosure clock")
    if memo.get("materiality_determined_at"):
        para(f"Materiality determined: {_fmt_dt(memo['materiality_determined_at'])}")
        para(f"Disclosure deadline (4 business days): {_fmt_dt(memo['disclosure_deadline'])}")
    else:
        para("Materiality determination timestamp not set; the 4-business-day clock has not started.")

    heading("Versioning and scope")
    para(
        f"This is version {memo['version']} of the memo. Re-determinations are "
        "recorded as new versions; earlier versions remain part of the trail."
    )
    para(
        "Decision support with a documented trail - this memo does not "
        "constitute legal advice or a legal conclusion of materiality.",
        10, italic=True,
    )

    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()
