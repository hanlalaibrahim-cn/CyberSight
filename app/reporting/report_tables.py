"""CyberSight V3 — Enterprise ReportLab Table Builder Helpers."""
from __future__ import annotations

from typing import List, Optional, Sequence
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Table, TableStyle


HEADER_NAVY = colors.HexColor("#0F2744")
BORDER_SLATE = colors.HexColor("#CBD5E1")
STRIPE_BG = colors.HexColor("#F8FAFC")
TEXT_DARK = colors.HexColor("#1E293B")


def build_styled_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    col_widths: Sequence[float],
    *,
    cell_style: ParagraphStyle,
    header_style: ParagraphStyle,
    right_align_cols: Optional[Sequence[int]] = None,
) -> Table:
    """Build a ReportLab Table with wrapped Paragraph cells, repeating headers, and safe A4 widths."""
    right_set = set(right_align_cols or [])
    header_cells = [Paragraph(escape(str(h)), header_style) for h in headers]
    data: List[List[Any]] = [header_cells]

    for row in rows:
        styled_row = []
        for ci, val in enumerate(row):
            text = escape(str(val if val is not None else ""))
            styled_row.append(Paragraph(text, cell_style))
        data.append(styled_row)

    table = Table(data, colWidths=list(col_widths), repeatRows=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.45, BORDER_SLATE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, STRIPE_BG]),
    ]
    for ci in right_set:
        cmds.append(("ALIGN", (ci, 1), (ci, -1), "RIGHT"))
    table.setStyle(TableStyle(cmds))
    return table
