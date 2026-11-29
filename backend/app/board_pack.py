"""Board-pack rendering: the one-page board summary as PDF or DOCX.

Every risk line carries its source references (filename + page/section) so
the paper pack stays traceable without the app.
"""
from __future__ import annotations

import io
from datetime import datetime


def _latin(text: str) -> str:
    """fpdf2 core fonts are latin-1; replace anything outside it."""
    return (text or "").encode("latin-1", "replace").decode("latin-1")


def _money(value: int) -> str:
    return f"${value:,.0f}"


def _risk_line_refs(risk: dict) -> str:
    parts = []
    for f in risk["source_findings"]:
        refs = []
        if f.get("pages"):
            refs.append("p. " + ", ".join(str(p) for p in f["pages"]))
        if f.get("sections"):
            refs.append("§ " + ", ".join(str(s) for s in f["sections"]))
        label = f.get("filename") or f.get("title") or f.get("finding_id")
        parts.append(f"{label}" + (f" ({'; '.join(refs)})" if refs else ""))
    return "; ".join(parts)


def _range_text(financial: dict | None) -> str:
    if not financial:
        return "Not quantified with the context available"
    return (
        f"{_money(financial['low'])} - {_money(financial['likely'])} - "
        f"{_money(financial['high'])} annualized "
        f"(confidence: {financial.get('confidence', 'unknown')})"
    )


def _decision_line(option: dict) -> str:
    return (
        f"{option.get('option', '').title()}: cost {option.get('cost', 'not quantified')} "
        f"(effort {option.get('effort', 'n/a')}, {option.get('timeline', 'timeline n/a')}); "
        f"residual risk: {option.get('residual_risk', 'n/a')}"
    )


NAVY = (15, 42, 67)
ACCENT = (37, 99, 235)
LIGHT = (96, 165, 250)


def render_pdf(summary: dict) -> bytes:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    class BrandedPdf(FPDF):
        def footer(self) -> None:
            self.set_y(-14)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(120, 120, 120)
            org = summary.get("organization")
            label = f"Executive Board Lens - {org}" if org else "Executive Board Lens"
            self.cell(0, 4, _latin(f"{label} - Page {self.page_no()} of {{nb}}"), align="C")
            self.set_text_color(0, 0, 0)

    fp = BrandedPdf()
    fp.set_auto_page_break(auto=True, margin=18)
    fp.set_margins(15, 15, 15)
    fp.alias_nb_pages()
    fp.add_page()

    def mc(height: float, text: str) -> None:
        fp.multi_cell(0, height, _latin(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    generated = datetime.fromisoformat(summary["generated_at"]).strftime("%d %b %Y")
    org = summary.get("organization")

    # Cover: navy panel with the report identity
    fp.set_fill_color(*NAVY)
    fp.rect(0, 0, 210, 95, style="F")
    fp.set_y(18)
    fp.set_text_color(*LIGHT)
    fp.set_font("Helvetica", "B", 9)
    mc(5, "CONFIDENTIAL - BOARD DISTRIBUTION")
    fp.set_text_color(255, 255, 255)
    fp.set_font("Helvetica", "B", 26)
    mc(12, "Board Risk Summary")
    fp.set_font("Helvetica", "", 14)
    if org:
        mc(8, org)
        mc(8, summary["project_name"])
    else:
        mc(8, summary["project_name"])
    fp.set_text_color(*LIGHT)
    fp.set_font("Helvetica", "", 11)
    mc(6, generated)

    fp.set_text_color(0, 0, 0)
    fp.set_y(104)
    fp.set_font("Helvetica", "", 12)
    mc(7, (
        f"This pack summarizes {summary['counts']['statements_approved']} approved "
        "business risk statements derived from technical security findings, "
        "each traceable to its source. Pending items under review are excluded."
    ))
    approved_by = sorted({r["approved_by"] for r in summary["risks"] if r["approved_by"]})
    fp.set_font("Helvetica", "", 10)
    mc(6, "Reviewed and approved by: " + (", ".join(approved_by) or "n/a"))
    fp.ln(6)

    if not summary["risks"]:
        fp.set_font("Helvetica", "", 11)
        mc(7, "No approved risk statements yet; nothing is board-ready.")
        return bytes(fp.output())

    for i, risk in enumerate(summary["risks"], start=1):
        fp.set_font("Helvetica", "B", 12)
        mc(7, f"{i}. {risk['title']}")
        fp.set_font("Helvetica", "", 10)
        mc(5, (
            f"Likelihood: {risk['likelihood_level']} | Confidence: "
            f"{risk['confidence']} | Verification: "
            f"{risk['verification']['supported']}/{risk['verification']['claims']} "
            "claims supported"
        ))
        mc(5, risk["what_could_happen"])
        mc(5, f"Impact: {risk['impact_qualitative']}")
        fp.set_font("Helvetica", "B", 10)
        mc(5, f"Financial exposure: {_range_text(risk['financial_range'])}")
        fp.set_font("Helvetica", "", 10)
        if risk.get("regulatory_exposure"):
            mc(5, f"Regulatory: {risk['regulatory_exposure']}")
        for option in risk["decision_options"]:
            mc(5, "  - " + _decision_line(option))
        fp.set_font("Helvetica", "I", 9)
        mc(5, "Sources: " + (_risk_line_refs(risk) or "no source findings"))
        if risk["missing_context"]:
            fp.set_text_color(120, 120, 120)
            mc(5, "Context gaps: " + "; ".join(risk["missing_context"][:3]))
            fp.set_text_color(0, 0, 0)
        fp.ln(2)

    fp.set_font("Helvetica", "I", 8)
    mc(4, "Figures are FAIR-style annualized ranges with stated confidence, not point estimates.")

    return bytes(fp.output())


def render_docx(summary: dict) -> bytes:
    import docx
    from docx.shared import Pt, RGBColor

    document = docx.Document()
    generated = datetime.fromisoformat(summary["generated_at"]).strftime("%d %b %Y")
    org = summary.get("organization")

    def para(text: str, size: int = 11, bold: bool = False, italic: bool = False,
             color: tuple[int, int, int] | None = None) -> None:
        p = document.add_paragraph()
        run = p.add_run(text)
        run.font.size = Pt(size)
        run.bold = bold
        run.italic = italic
        if color:
            run.font.color.rgb = RGBColor(*color)

    # Title page
    para("CONFIDENTIAL - BOARD DISTRIBUTION", 9, bold=True, color=LIGHT)
    para("Board Risk Summary", 28, bold=True, color=NAVY)
    if org:
        para(org, 15)
    para(summary["project_name"], 15)
    para(generated, 11, color=LIGHT)
    para(
        (
            f"This pack summarizes {summary['counts']['statements_approved']} approved "
            "business risk statements derived from technical security findings, "
            "each traceable to its source. Pending items under review are excluded."
        ),
        11,
    )
    approved_by = sorted({r["approved_by"] for r in summary["risks"] if r["approved_by"]})
    para("Reviewed and approved by: " + (", ".join(approved_by) or "n/a"), 10)
    document.add_page_break()

    if not summary["risks"]:
        document.add_paragraph(
            "No approved risk statements yet; nothing is board-ready."
        )
    for i, risk in enumerate(summary["risks"], start=1):
        document.add_heading(f"{i}. {risk['title']}", level=1)
        document.add_paragraph(
            f"Likelihood: {risk['likelihood_level']} | Confidence: "
            f"{risk['confidence']} | Verification: "
            f"{risk['verification']['supported']}/{risk['verification']['claims']} "
            "claims supported"
        )
        document.add_paragraph(risk["what_could_happen"])
        document.add_paragraph(f"Impact: {risk['impact_qualitative']}")
        document.add_paragraph(
            f"Financial exposure: {_range_text(risk['financial_range'])}"
        ).runs[0].bold = True
        if risk.get("regulatory_exposure"):
            document.add_paragraph(f"Regulatory: {risk['regulatory_exposure']}")
        for option in risk["decision_options"]:
            document.add_paragraph(_decision_line(option), style="List Bullet")
        document.add_paragraph(
            "Sources: " + (_risk_line_refs(risk) or "no source findings")
        )
        if risk["missing_context"]:
            document.add_paragraph(
                "Context gaps: " + "; ".join(risk["missing_context"][:3])
            )

    document.add_paragraph(
        "Figures are FAIR-style annualized ranges with stated confidence, "
        "not point estimates."
    )

    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()
