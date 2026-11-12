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


def render_pdf(summary: dict) -> bytes:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    fp = FPDF()
    fp.set_auto_page_break(auto=True, margin=18)
    fp.set_margins(15, 15, 15)
    fp.add_page()

    def mc(height: float, text: str) -> None:
        fp.multi_cell(0, height, _latin(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    generated = datetime.fromisoformat(summary["generated_at"]).strftime("%d %b %Y")
    fp.set_font("Helvetica", "B", 20)
    mc(10, "Board Risk Summary")
    fp.set_font("Helvetica", "", 12)
    mc(7, f"{summary['project_name']} - {generated}")
    fp.set_font("Helvetica", "I", 9)
    approved_by = sorted({r["approved_by"] for r in summary["risks"] if r["approved_by"]})
    mc(5, "Reviewed and approved by: " + (", ".join(approved_by) or "n/a"))
    counts = summary["counts"]
    mc(5, (
        f"{counts['findings']} source findings -> {counts['statements_approved']} "
        f"approved risk statements ({counts['statements_pending']} pending review)"
    ))
    fp.ln(3)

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

    document = docx.Document()
    generated = datetime.fromisoformat(summary["generated_at"]).strftime("%d %b %Y")

    document.add_heading("Board Risk Summary", 0)
    document.add_paragraph(f"{summary['project_name']} - {generated}")

    approved_by = sorted({r["approved_by"] for r in summary["risks"] if r["approved_by"]})
    document.add_paragraph(
        "Reviewed and approved by: " + (", ".join(approved_by) or "n/a")
    )
    counts = summary["counts"]
    document.add_paragraph(
        f"{counts['findings']} source findings -> {counts['statements_approved']} "
        f"approved risk statements ({counts['statements_pending']} pending review)"
    )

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
