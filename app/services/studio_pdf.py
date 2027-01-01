"""The result page of a Plugin Studio run as a PDF: every output, in its order."""
from __future__ import annotations

import io
import json
from xml.sax.saxutils import escape

from . import pdf_kit

#: More rows than this in one table and the PDF is no longer read by a person.
MAX_ROWS = 1000


def _text(v) -> str:
    if isinstance(v, bool):
        return "yes" if v else "no"
    return json.dumps(v, default=str) if isinstance(v, (dict, list)) else \
        "" if v is None else str(v)


def _rows(value):
    """The table of an output, or None when it is not one."""
    if isinstance(value, dict):
        return [{"": k, " ": v} for k, v in value.items() if not str(k).startswith("_")]
    if isinstance(value, list) and value and all(isinstance(r, dict) for r in value):
        return value
    return None


def run_pdf(a, run) -> bytes:
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    from .studio_apps import _visible_cols
    base = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=base["BodyText"], fontSize=7.5, leading=9.5,
                          wordWrap="CJK")      # long names break instead of leaving the cell
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9.5, leading=13)
    when = (run.finished_at or run.started_at).strftime("%Y-%m-%d %H:%M")
    story = [Paragraph(escape(a.name), base["Title"]),
             Paragraph("Run #%d, %s UTC, by %s" % (run.id, when, escape(run.user or "")), body)]
    for o in run.outputs:
        value, title = o.get("value"), str(o.get("title") or "")
        if title:
            story.append(Paragraph(escape(title), base["Heading2"]))
        rows = _rows(value)
        if rows:
            cols = _visible_cols(rows)
            if len(rows) > MAX_ROWS:
                story.append(Paragraph("The first %d of %d rows; the CSV has them all."
                                       % (MAX_ROWS, len(rows)), body))
            story.append(pdf_kit.table_flowable(
                {"columns": cols, "rows": [[_text(r.get(c)) for c in cols] for r in rows]},
                landscape(A4)[0] - 24 * mm, cell, max_rows=MAX_ROWS, max_cols=12, cell_cap=1500))
        else:
            lines = [_text(x) for x in value] if isinstance(value, list) else \
                _text(value).splitlines()
            for line in lines or ["Nothing."]:
                story.append(Paragraph(escape(line) or "&nbsp;", body))
        story.append(Spacer(1, 4 * mm))

    def foot(canvas, doc):
        canvas.setFont("Helvetica", 7)
        canvas.drawRightString(landscape(A4)[0] - 12 * mm, 7 * mm, "Page %d" % doc.page)
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                      topMargin=12 * mm, bottomMargin=14 * mm, title=a.name,
                      author="SATOM").build(story, onFirstPage=foot, onLaterPages=foot)
    return buf.getvalue()
