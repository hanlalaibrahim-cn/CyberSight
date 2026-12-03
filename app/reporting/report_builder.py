"""CyberSight V3 — Enterprise ReportLab PDF Layout & Document Builder.

Implements an A4 corporate security assessment PDF engine with:
- Dedicated Cover Page template (`cover`) and Interior Running Header/Footer template (`interior`)
- Two-pass `multiBuild()` Table of Contents (`TableOfContents`) with accurate page numbering
- True "Page X of Y" canvas numbering
- High-resolution embedded charts & attack-graph diagrams
- Auto-wrapping calibrated tables (`repeatRows=1`)
- All 18 sections profiled across 9 CyberSight report types
"""
from __future__ import annotations

import io
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image as RLImage,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from .report_charts import (
    render_compliance_posture_chart,
    render_findings_and_risk_chart,
    render_remediation_impact_chart,
    render_top_paths_risk_chart,
)
from .report_graphs import (
    render_attack_paths_topology_diagram,
    render_graph_category_overview_diagram,
)
from .report_tables import build_styled_table

NAVY = colors.HexColor("#0F2744")
BLUE = colors.HexColor("#1D4ED8")
CYAN = colors.HexColor("#0284C7")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748B")
LIGHT_BG = colors.HexColor("#F8FAFC")
CALLOUT_BG = colors.HexColor("#EFF6FF")
WARN_BG = colors.HexColor("#FEF3C7")
BORDER = colors.HexColor("#CBD5E1")
CRIMSON = colors.HexColor("#B91C1C")
EMERALD = colors.HexColor("#059669")

PAGE_W, PAGE_H = A4
LEFT_M = 18 * mm
RIGHT_M = 18 * mm
TOP_M = 22 * mm
BOT_M = 18 * mm
CONTENT_W = PAGE_W - LEFT_M - RIGHT_M  # ~493.2 pt


class _NumberedCanvas(canvas.Canvas):
    """Canvas subclass recording page states so interior pages render exact 'Page X of Y'."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._meta = kwargs.pop("report_meta", {})
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[dict] = []

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total_pages = len(self._saved_page_states)
        for idx, state in enumerate(self._saved_page_states):
            self.__dict__.update(state)
            if idx > 0:
                self._draw_running_chrome(idx + 1, total_pages)
            super().showPage()
        super().save()

    def _draw_running_chrome(self, page_num: int, total_pages: int) -> None:
        self.saveState()
        # Running Header
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.6)
        self.line(LEFT_M, PAGE_H - 14 * mm, PAGE_W - RIGHT_M, PAGE_H - 14 * mm)
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(NAVY)
        self.drawString(LEFT_M, PAGE_H - 12 * mm, "CYBERSIGHT V3  |  ACTIVE DIRECTORY SECURITY INTELLIGENCE")
        self.setFont("Helvetica", 8)
        self.setFillColor(CRIMSON)
        self.drawRightString(PAGE_W - RIGHT_M, PAGE_H - 12 * mm, str(self._meta.get("classification", "CONFIDENTIAL")))

        # Running Footer
        self.line(LEFT_M, 13 * mm, PAGE_W - RIGHT_M, 13 * mm)
        self.setFont("Helvetica", 8)
        self.setFillColor(MUTED)
        rid = str(self._meta.get("report_id", ""))
        dom = str(self._meta.get("domain", ""))
        self.drawString(LEFT_M, 9 * mm, f"Report ID: {rid}   |   Scope: {dom}")
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(NAVY)
        self.drawRightString(PAGE_W - RIGHT_M, 9 * mm, f"Page {page_num} of {total_pages}")
        self.restoreState()


class _CyberSightDocTemplate(BaseDocTemplate):
    """Custom ReportLab BaseDocTemplate indexing headings into TableOfContents."""

    def afterFlowable(self, flowable: Any) -> None:
        if isinstance(flowable, Paragraph):
            style_name = flowable.style.name
            text = escape(flowable.getPlainText())
            if style_name == "SectionHeading":
                self.notify("TOCEntry", (0, text, self.page))
            elif style_name == "SubHeading":
                self.notify("TOCEntry", (1, text, self.page))


def _make_styles() -> Dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "CoverBrand": ParagraphStyle("CoverBrand", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=CYAN),
        "CoverTitle": ParagraphStyle("CoverTitle", parent=base["Title"], fontName="Helvetica-Bold", fontSize=24, leading=29, textColor=NAVY, alignment=TA_LEFT, spaceAfter=8),
        "CoverSub": ParagraphStyle("CoverSub", parent=base["Normal"], fontName="Helvetica", fontSize=11.5, leading=16, textColor=SLATE, spaceAfter=14),
        "SectionHeading": ParagraphStyle("SectionHeading", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=14.5, leading=18, textColor=NAVY, spaceBefore=14, spaceAfter=6, keepWithNext=True),
        "SubHeading": ParagraphStyle("SubHeading", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=BLUE, spaceBefore=9, spaceAfter=4, keepWithNext=True),
        "Body": ParagraphStyle("Body", parent=base["Normal"], fontName="Helvetica", fontSize=9.3, leading=13.5, textColor=SLATE, spaceAfter=6),
        "Bullet": ParagraphStyle("Bullet", parent=base["Normal"], fontName="Helvetica", fontSize=9.0, leading=13.0, textColor=SLATE, leftIndent=12, spaceAfter=3),
        "Mono": ParagraphStyle("Mono", parent=base["Normal"], fontName="Courier", fontSize=7.8, leading=10.5, textColor=NAVY, backColor=LIGHT_BG, spaceAfter=6),
        "TableHeader": ParagraphStyle("TableHeader", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8.0, leading=10.0, textColor=colors.white),
        "TableCell": ParagraphStyle("TableCell", parent=base["Normal"], fontName="Helvetica", fontSize=7.8, leading=10.2, textColor=colors.HexColor("#1E293B")),
        "CalloutTitle": ParagraphStyle("CalloutTitle", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=9.5, leading=12.5, textColor=NAVY, spaceAfter=2),
        "CalloutBody": ParagraphStyle("CalloutBody", parent=base["Normal"], fontName="Helvetica", fontSize=8.8, leading=12.5, textColor=SLATE),
        "KpiNum": ParagraphStyle("KpiNum", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=16, leading=19, textColor=NAVY, alignment=TA_CENTER),
        "KpiLbl": ParagraphStyle("KpiLbl", parent=base["Normal"], fontName="Helvetica", fontSize=7.6, leading=10, textColor=MUTED, alignment=TA_CENTER),
        "TOCH1": ParagraphStyle("TOCH1", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=9.5, leading=13.5, textColor=NAVY, leftIndent=0),
        "TOCH2": ParagraphStyle("TOCH2", parent=base["Normal"], fontName="Helvetica", fontSize=8.5, leading=12, textColor=SLATE, leftIndent=14),
    }


def _callout_box(title: str, body: str, styles: Dict[str, ParagraphStyle], bg: colors.Color = CALLOUT_BG, accent: colors.Color = CYAN) -> Table:
    inner = [
        [Paragraph(escape(title), styles["CalloutTitle"])],
        [Paragraph(escape(body), styles["CalloutBody"])],
    ]
    tbl = Table(inner, colWidths=[CONTENT_W])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("LINEBEFORE", (0, 0), (0, -1), 3.5, accent),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return tbl


def _kpi_grid(cards: Sequence[Tuple[str, str]], styles: Dict[str, ParagraphStyle]) -> Table:
    n = max(1, len(cards))
    w = CONTENT_W / n
    cells = [
        [Paragraph(escape(val), styles["KpiNum"]), Paragraph(escape(lbl), styles["KpiLbl"])]
        for lbl, val in cards
    ]
    row = []
    for pair in cells:
        sub = Table([[pair[0]], [pair[1]]], colWidths=[w - 6])
        sub.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BG),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("LINEABOVE", (0, 0), (-1, 0), 2.5, BLUE),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        row.append(sub)
    outer = Table([row], colWidths=[w] * n)
    outer.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2)]))
    return outer


def _embed_png(png_bytes: bytes, aspect_h_over_w: float = 0.42, max_h: float = 285.0) -> RLImage:
    width = CONTENT_W
    height = min(max_h, width * aspect_h_over_w)
    img = RLImage(io.BytesIO(png_bytes), width=width, height=height, kind="proportional")
    return img


def _profile_sections(profile_id: str) -> set[int]:
    """Return enabled section numbers (3..18) for each of the 9 CyberSight report profiles."""
    if profile_id == "executive_summary":
        return {3, 4, 5, 7, 9, 10, 14, 15, 18}
    if profile_id == "attack_graph_paths":
        return {3, 4, 7, 9, 10, 11, 14, 18}
    if profile_id == "vulnerability_exposure":
        return {3, 4, 5, 6, 8, 12, 18}
    if profile_id == "compliance_posture":
        return {3, 4, 8, 12, 15, 18}
    if profile_id == "remediation_roadmap":
        return {3, 4, 8, 9, 14, 15, 18}
    if profile_id == "historical_drift":
        return {3, 4, 5, 17, 18}
    if profile_id == "detection_engineering":
        return {3, 4, 11, 13, 18}
    if profile_id == "audit_evidence":
        return {3, 4, 12, 16, 17, 18}
    return set(range(3, 19))


def build_pdf_report(
    output_path: Path,
    meta: Dict[str, Any],
    dataset: Dict[str, Any],
    *,
    custom_audit_sections: Optional[List[Dict[str, Any]]] = None,
) -> Path:
    """Render an enterprise A4 ReportLab PDF strictly to `output_path`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = _make_styles()
    profile_id = meta.get("profile_id", "comprehensive_technical")
    enabled = _profile_sections(profile_id)

    doc = _CyberSightDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=LEFT_M,
        rightMargin=RIGHT_M,
        topMargin=TOP_M,
        bottomMargin=BOT_M,
        title=meta.get("title", "CyberSight V3 Report"),
        author=meta.get("generated_by", "CyberSight V3"),
        subject=f"Active Directory Security Intelligence ({meta.get('domain', '')})",
    )

    cover_frame = Frame(LEFT_M, BOT_M, CONTENT_W, PAGE_H - TOP_M - BOT_M, id="cover_frame")
    body_frame = Frame(LEFT_M, BOT_M, CONTENT_W, PAGE_H - TOP_M - BOT_M, id="body_frame")
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame]),
        PageTemplate(id="interior", frames=[body_frame]),
    ])

    story: List[Any] = []

    # =========================================================================
    # SECTION 1: COVER PAGE
    # =========================================================================
    story.append(Spacer(1, 18 * mm))
    story.append(Paragraph("CYBERSIGHT V3  |  ACTIVE DIRECTORY SECURITY INTELLIGENCE PLATFORM", styles["CoverBrand"]))
    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph(escape(str(meta.get("title", "Security Assessment Report"))), styles["CoverTitle"]))
    story.append(Paragraph(escape(str(meta.get("subtitle", ""))), styles["CoverSub"]))
    story.append(Spacer(1, 8 * mm))

    # Cover Metadata Control Table
    cover_rows = [
        ["Document Identifier", meta.get("report_id", "")],
        ["Report Profile", meta.get("profile_id", "")],
        ["Target AD Domain", dataset.get("domain", meta.get("domain", "Unknown"))],
        ["Classification", meta.get("classification", "CONFIDENTIAL")],
        ["Intended Audience", meta.get("audience", "Security Leadership")],
        ["Generated Timestamp (UTC)", str(meta.get("generated_at", ""))[:19].replace("T", " ") + " UTC"],
        ["Generated By", meta.get("generated_by", "system")],
        ["Reporting Engine", meta.get("engine_version", "CyberSight V3 ReportLab Engine")],
    ]
    story.append(build_styled_table(
        ["Control Field", "Authoritative Value"],
        cover_rows,
        [150, CONTENT_W - 150],
        cell_style=styles["TableCell"],
        header_style=styles["TableHeader"],
    ))
    story.append(Spacer(1, 10 * mm))

    g_stats = dataset.get("graph_stats", {})
    f_sum = dataset.get("findings_summary", {})
    paths = dataset.get("paths", [])
    comp = dataset.get("compliance", {})
    vuln = dataset.get("vulnerability", {})

    story.append(_kpi_grid([
        ("Graph Entities", str(g_stats.get("nodes", 0))),
        ("Graph Edges", f"{g_stats.get('edges', 0):,}"),
        ("Security Findings", str(f_sum.get("total", len(dataset.get("findings", []))))),
        ("Attack Paths", str(len(paths))),
        ("Open TCP Ports", str(vuln.get("total_open_ports", 0))),
    ], styles))
    story.append(Spacer(1, 10 * mm))

    story.append(_callout_box(
        "Evidence & Analytical Integrity Policy",
        "All metrics, findings, graph paths, compliance determinations, and remediation projections in this "
        "document are derived exclusively from verified on-disk GOAD normalized telemetry and live isolated "
        "graph recomputations. Unavailable external telemetry (CVE/CVSS/KEV/SIEM logs) is explicitly marked "
        "Not Available or Not Assessed — never fabricated.",
        styles,
    ))

    story.append(NextPageTemplate("interior"))
    story.append(PageBreak())

    sec_counter = [0]

    def _sec(title_text: str) -> Paragraph:
        sec_counter[0] += 1
        return Paragraph(f"{sec_counter[0]}. {escape(title_text)}", styles["SectionHeading"])

    # =========================================================================
    # SECTION 2: TABLE OF CONTENTS
    # =========================================================================
    story.append(Paragraph("Table of Contents", styles["SectionHeading"]))
    story.append(Spacer(1, 2 * mm))
    toc = TableOfContents()
    toc.levelStyles = [styles["TOCH1"], styles["TOCH2"]]
    toc.dotsMinLevel = 0
    story.append(toc)
    story.append(PageBreak())

    # Special override mode when building Final Implementation Audit PDF with explicit V3 chapters
    if custom_audit_sections:
        for sec in custom_audit_sections:
            story.append(_sec(sec["heading"]))
            for p_txt in sec.get("paragraphs", []):
                story.append(Paragraph(escape(p_txt), styles["Body"]))
            for bullets in sec.get("bullets", []):
                story.append(Paragraph(f"• {escape(bullets)}", styles["Bullet"]))
            if sec.get("table"):
                tbl = sec["table"]
                story.append(Spacer(1, 2 * mm))
                story.append(build_styled_table(
                    tbl["headers"], tbl["rows"], tbl["widths"],
                    cell_style=styles["TableCell"], header_style=styles["TableHeader"],
                ))
            story.append(Spacer(1, 3 * mm))

    # =========================================================================
    # SECTION 3: EXECUTIVE ASSESSMENT SUMMARY
    # =========================================================================
    if 3 in enabled:
        story.append(_sec("Executive Assessment Summary"))
        sev = f_sum.get("by_severity", {})
        crit_high = sev.get("critical", 0) + sev.get("high", 0)
        ev_int = dataset.get("evidence_integrity", {})
        story.append(Paragraph(
            f"CyberSight V3 evaluated the Active Directory domain <b>{escape(str(dataset.get('domain')))}</b> using "
            f"authoritative BloodHound graph relationships ({g_stats.get('nodes', 0)} entities, {g_stats.get('edges', 0):,} edges), "
            f"PowerShell configuration normalization, and Nmap network telemetry ({vuln.get('total_scanned_hosts', 0)} unique host IPs, "
            f"{vuln.get('total_open_ports', 0)} open TCP ports). Across this baseline, <b>{len(dataset.get('findings', []))}</b> "
            f"evidence-derived security findings were identified ({crit_high} Critical/High) alongside <b>{len(paths)}</b> "
            f"candidate multi-hop attack paths reaching Tier-0 assets. Evidence cryptographic integrity check verified "
            f"{ev_int.get('verified_count', 0)} source artifacts on disk (SHA-256 mismatch count: {ev_int.get('modified_count', 0)}).",
            styles["Body"],
        ))
        story.append(Spacer(1, 2 * mm))
        chart_bytes = render_findings_and_risk_chart(sev, dataset.get("risk_distribution", {}))
        story.append(_embed_png(chart_bytes, aspect_h_over_w=0.40, max_h=215))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 4: SCOPE, METHODOLOGY & LIMITATIONS
    # =========================================================================
    if 4 in enabled:
        story.append(_sec("Target Scope, Methodology & Data Quality Limitations"))
        q_notes = dataset.get("data_quality_notes", []) or []
        story.append(Paragraph(
            "Authoritative source records remain strictly immutable under processed/normalized/ and "
            "unified_graph_validation2/. Candidate attack paths represent structurally traversable configuration "
            "chains derived from observed MemberOf, AdminTo, CanRDP, and dangerous ACL edges; exploitability is not "
            "assumed without explicit lab validation.",
            styles["Body"],
        ))
        lim_rows = [
            ["CVE / CVSS / EPSS / KEV", "Not Available", "No authenticated vulnerability scanner CVE output was ingested."],
            ["Continuous SIEM / Event Logs", "Not Assessed", "No live Security EVTX or Sysmon log telemetry was collected in the GOAD dataset."],
            ["Host Agent Enrollment", "Partial Coverage", f"{sum(1 for a in vuln.get('asset_correlation', []) if a.get('ad_matched'))}/{vuln.get('total_scanned_hosts', 0)} Nmap host IPs correlate to deep AD host config."],
            ["MinPasswordLength Redaction", "Redacted Field", "MinPasswordLength appears as [REDACTED] in normalized password policy export."],
        ]
        for q in q_notes[:3]:
            if isinstance(q, dict):
                q_msg = f"Record {q.get('source_record_id', 'N/A')}: {q.get('issue', q)}"
            else:
                q_msg = str(q)
            lim_rows.append(["Dataset Quality Note", "Observed", q_msg])
        story.append(build_styled_table(
            ["Telemetry Domain", "Availability", "Honest Operational Impact"],
            lim_rows,
            [125, 95, CONTENT_W - 220],
            cell_style=styles["TableCell"],
            header_style=styles["TableHeader"],
        ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 5: ACTIVE DIRECTORY INVENTORY & PRIVILEGED EXPOSURE
    # =========================================================================
    if 5 in enabled:
        story.append(_sec("Active Directory Inventory & Privileged Objects"))
        inv = dataset.get("inventory", {})
        inv_sum = inv.get("summary", {})
        users = inv.get("users", [])
        groups = inv.get("groups", [])
        comps = inv.get("computers", [])
        story.append(Paragraph(
            f"Normalized directory inventory comprises <b>{inv_sum.get('users_count', len(users))}</b> user principals, "
            f"<b>{inv_sum.get('computers_count', len(comps))}</b> computer records ({inv_sum.get('connected_computers_count', 0)} connected), "
            f"and <b>{inv_sum.get('groups_count', len(groups))}</b> security groups ({inv_sum.get('privileged_groups_count', 0)} privileged).",
            styles["Body"],
        ))
        priv_groups = [g for g in groups if g.get("is_privileged")][:10]
        if priv_groups:
            g_rows = [
                [g.get("group_name"), g.get("member_count", 0), "Privileged / Tier-0", (g.get("description") or "")[:90]]
                for g in priv_groups
            ]
            story.append(build_styled_table(
                ["Privileged Group", "Members", "Classification", "Context"],
                g_rows,
                [140, 55, 110, CONTENT_W - 305],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
                right_align_cols=[1],
            ))
            story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 6: HOST, PORT & NETWORK SURFACE CORRELATION
    # =========================================================================
    if 6 in enabled:
        story.append(_sec("Host, Port & Network Exposure Correlation"))
        assets = vuln.get("asset_correlation", [])
        if assets:
            a_rows = [
                [
                    a.get("hostname"),
                    a.get("ip"),
                    a.get("role"),
                    a.get("os") or "Unknown",
                    a.get("total_open_ports", 0),
                    ", ".join(str(p) for p in (a.get("sensitive_ports") or [])) or "None",
                ]
                for a in assets
            ]
            story.append(build_styled_table(
                ["Host / Label", "IP Address", "Assessed Role", "Operating System", "Open Ports", "Sensitive Ports"],
                a_rows,
                [95, 78, 92, 108, 45, CONTENT_W - 418],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
                right_align_cols=[4],
            ))
            story.append(Spacer(1, 3 * mm))

    # =========================================================================
    # SECTION 7: AUTHORITATIVE GRAPH ARCHITECTURE
    # =========================================================================
    if 7 in enabled:
        story.append(_sec("Authoritative Attack Graph Architecture"))
        story.append(Paragraph(
            f"The complete authoritative BloodHound validation graph preserves all <b>{g_stats.get('nodes', 0)}</b> entities "
            f"and <b>{g_stats.get('edges', 0):,}</b> directed relationships without destructive pruning across all analysis modes.",
            styles["Body"],
        ))
        g_img = render_graph_category_overview_diagram(g_stats)
        story.append(_embed_png(g_img, aspect_h_over_w=0.31, max_h=175))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 8: SECURITY WEAKNESS FINDINGS
    # =========================================================================
    if 8 in enabled:
        story.append(_sec("Security Weakness & Misconfiguration Findings"))
        f_rows = [
            [
                f.get("finding_id"),
                "INFO" if str(f.get("severity", "")).lower() == "informational" else str(f.get("severity", "")).upper(),
                str(f.get("confidence", "")).capitalize(),
                f.get("title"),
                f.get("affected_host"),
                str(f.get("remediation", ""))[:130],
            ]
            for f in dataset.get("findings", [])
        ]
        story.append(build_styled_table(
            ["Finding ID", "Severity", "Conf.", "Finding Title", "Affected Scope", "Remediation Summary"],
            f_rows,
            [78, 50, 72, 108, 86, CONTENT_W - 394],
            cell_style=styles["TableCell"],
            header_style=styles["TableHeader"],
        ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 9: TOP CANDIDATE ATTACK PATHS & TOPOLOGY DIAGRAM
    # =========================================================================
    if 9 in enabled:
        story.append(_sec("Candidate Attack Paths & Topology Visualization"))
        if paths:
            topo_png = render_attack_paths_topology_diagram(paths, max_paths=8)
            story.append(_embed_png(topo_png, aspect_h_over_w=0.52, max_h=275))
            story.append(Spacer(1, 3 * mm))

            ranked = dataset.get("prioritized_paths", []) or sorted(
                paths,
                key=lambda p: -float((p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0))),
            )
            p_rows = []
            for p in ranked[:12]:
                r = p.get("risk") or {}
                score = float(r.get("cybersight_risk_score", r.get("veytrix_risk_score", 0.0)))
                chain = " -> ".join(
                    [str((p.get("start_principal") or {}).get("label", ""))]
                    + [str((st.get("to") or {}).get("label", "")) for st in p.get("steps", [])]
                )
                p_rows.append([
                    p.get("stable_path_id"),
                    f"{score:.2f} ({r.get('risk_category', 'Info')})",
                    p.get("hops"),
                    p.get("feasibility"),
                    chain[:140],
                ])
            story.append(build_styled_table(
                ["Path ID", "CyberSight Risk", "Hops", "Feasibility", "Multi-Hop Path Chain"],
                p_rows,
                [76, 82, 36, 62, CONTENT_W - 256],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
                right_align_cols=[2],
            ))
            story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 10: RISK SCORING METHODOLOGY & TOP PATH SCORES
    # =========================================================================
    if 10 in enabled:
        story.append(_sec("CyberSight Risk Scoring Distribution"))
        story.append(Paragraph(
            "CYBERSIGHT_PATH_RISK combines weighted path severity, target privilege level, target criticality, "
            "path hop length, evidence confidence, and access requirements scaled by evidence completeness (0.0 - 10.0). "
            "CyberSight scores are explicitly separate from CVSS, EPSS, and KEV.",
            styles["Body"],
        ))
        if paths:
            r_png = render_top_paths_risk_chart(paths, limit=8)
            story.append(_embed_png(r_png, aspect_h_over_w=0.40, max_h=220))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 11: MITRE ATT&CK MAPPING
    # =========================================================================
    if 11 in enabled:
        story.append(_sec("MITRE ATT&CK Enterprise Technique Coverage"))
        matrix = dataset.get("attack_matrix", {})
        mappings = dataset.get("attack_mappings", [])
        mapped_rows = []
        for col in matrix.get("columns", []):
            for t in col.get("techniques", []):
                if t.get("is_mapped"):
                    mapped_rows.append([t.get("attack_id"), t.get("name"), col.get("name"), "Local STIX Matrix"])
                for sub in t.get("subtechniques", []):
                    if sub.get("is_mapped"):
                        mapped_rows.append([sub.get("attack_id"), sub.get("name"), col.get("name"), "Local STIX Matrix"])
        if not mapped_rows and mappings:
            for m in mappings:
                tid = m.get("sub_technique_id") or m.get("technique_id")
                tname = m.get("sub_technique_name") or m.get("technique_name")
                mapped_rows.append([
                    tid,
                    tname,
                    m.get("confidence", "MEDIUM"),
                    ", ".join(m.get("applicable_relationships") or []) or m.get("classification", "Conservative Mapping"),
                ])
            story.append(Paragraph(
                f"Active Directory attack-graph relationships and findings conservatively map to <b>{len(mapped_rows)}</b> "
                f"MITRE ATT&amp;CK Enterprise technique entries via the deterministic mapping engine "
                f"(status: conservative graph-derived potential mappings; no STIX matrix bundle required).",
                styles["Body"],
            ))
            story.append(build_styled_table(
                ["ATT&CK ID", "Technique / Sub-Technique Name", "Conf.", "Graph / Evidence Triggers"],
                mapped_rows[:18],
                [68, 178, 52, CONTENT_W - 298],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
            ))
        else:
            story.append(Paragraph(
                f"Local Enterprise ATT&amp;CK catalog coverage: <b>{matrix.get('mapped_count', len(mapped_rows))}</b> mapped techniques "
                f"out of {matrix.get('total_techniques', 0)} active parent techniques (100% offline local dataset).",
                styles["Body"],
            ))
            if mapped_rows:
                story.append(build_styled_table(
                    ["ATT&CK ID", "Technique / Sub-Technique Name", "Tactic", "Mapping Basis"],
                    mapped_rows[:18],
                    [72, 185, 110, CONTENT_W - 367],
                    cell_style=styles["TableCell"],
                    header_style=styles["TableHeader"],
                ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 12: VALIDATION & EVIDENCE PROVENANCE
    # =========================================================================
    if 12 in enabled:
        story.append(_sec("Lab Validation & SHA-256 Evidence Provenance"))
        ev_sum = dataset.get("evidence_summary", {})
        ev_int = dataset.get("evidence_integrity", {})
        val_sum = dataset.get("validation_summary", {})
        story.append(Paragraph(
            f"Evidence chain links <b>{ev_sum.get('total', 0)}</b> records across <b>{ev_sum.get('unique_source_files', 0)}</b> "
            f"authoritative source artifacts. Cryptographic verification confirms <b>{ev_sum.get('verified_on_disk', 0)}</b> "
            f"records verified on disk (Manifest SHA-256: <font face='Courier'>{escape(str(ev_int.get('manifest_sha256', ''))[:24])}...</font>). "
            f"Recorded controlled lab validations: {val_sum.get('total', len(dataset.get('validations', [])))}.",
            styles["Body"],
        ))
        ev_rows = [
            [
                e.get("evidence_id"),
                str(e.get("evidence_type", "")).replace("_", " "),
                e.get("source_file"),
                str(e.get("sha256") or "Missing")[:14],
                e.get("byte_size") if e.get("byte_size") is not None else "N/A",
                e.get("integrity_status"),
            ]
            for e in (dataset.get("evidence", [])[:12])
        ]
        if ev_rows:
            story.append(build_styled_table(
                ["Evidence ID", "Type", "Source Path", "SHA-256", "Bytes", "Integrity"],
                ev_rows,
                [80, 96, 140, 78, 42, CONTENT_W - 436],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
                right_align_cols=[4],
            ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 13: DETECTION ENGINEERING & FIXTURE TESTING
    # =========================================================================
    if 13 in enabled:
        story.append(_sec("Detection Engineering & Fixture Validation"))
        ds_sum = dataset.get("detection_summary", {})
        ds_suite = dataset.get("detection_suite", {})
        tot = ds_suite.get("totals", {})
        story.append(Paragraph(
            f"Validated <b>{ds_sum.get('total_rules', 0)}</b> Sigma YAML signatures (PyYAML schema-verified: "
            f"{ds_sum.get('sigma_valid_count', 0)}/{ds_sum.get('total_rules', 0)}) alongside Splunk SPL, Sentinel KQL, "
            f"and Elastic queries. Offline positive/negative fixture evaluation passed: <b>{ds_suite.get('all_passed', False)}</b> "
            f"({tot.get('true_positives', 0)} True Positives, {tot.get('false_positives', 0)} False Positives, "
            f"{tot.get('true_negatives', 0)} True Negatives, {tot.get('false_negatives', 0)} False Negatives). "
            f"Note: {escape(str(ds_sum.get('evaluation_disclaimer', '')))}",
            styles["Body"],
        ))
        det_rows = []
        for r in dataset.get("detection_rules", []):
            fx = r.get("fixture_evaluation") or {}
            det_rows.append([
                r.get("id"),
                f"v{r.get('version')}",
                r.get("technique_id"),
                r.get("severity"),
                "Valid" if r.get("sigma_valid") else "Invalid",
                f"TP:{fx.get('true_positives', 0)} FP:{fx.get('false_positives', 0)} TN:{fx.get('true_negatives', 0)}",
                r.get("name"),
            ])
        story.append(build_styled_table(
            ["Rule", "Ver.", "ATT&CK", "Severity", "YAML", "Fixture Test", "Rule Title"],
            det_rows,
            [45, 34, 54, 48, 38, 92, CONTENT_W - 311],
            cell_style=styles["TableCell"],
            header_style=styles["TableHeader"],
        ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 14: ISOLATED GRAPH REMEDIATION SIMULATION & ROADMAP
    # =========================================================================
    if 14 in enabled:
        story.append(_sec("Isolated Remediation Simulation & Hardening Roadmap"))
        comb = dataset.get("remediation_combined_sim", {})
        story.append(Paragraph(
            f"Isolated what-if simulations deep-clone the authoritative ag_data.Graph, apply targeted edge and attribute "
            f"hardening strictly to the clone, and recompute shortest paths via ag_paths.build_candidates(). "
            f"Applying structural controls <b>REM-001 + REM-006 + REM-007</b> removes <b>{comb.get('edges_removed_count', 0)}</b> "
            f"high-risk edges, reducing candidate paths from <b>{comb.get('paths_before', 0)}</b> to "
            f"<b>{comb.get('paths_after', 0)}</b> ({comb.get('risk_reduction_pct', 0.0)}% cumulative risk reduction).",
            styles["Body"],
        ))
        rem_png = render_remediation_impact_chart(dataset.get("remediations_ranked", []), comb)
        story.append(_embed_png(rem_png, aspect_h_over_w=0.38, max_h=205))
        story.append(Spacer(1, 3 * mm))

        rem_rows = [
            [
                r["action"]["id"],
                r["priority"],
                r["action"]["title"],
                r["paths_blocked"],
                r["edges_removed"],
                f"-{r['risk_reduction_pct']}%",
                r["roi_score"],
            ]
            for r in dataset.get("remediations_ranked", [])
        ]
        story.append(build_styled_table(
            ["Action", "Priority", "Hardening Intervention", "Paths Blocked", "Edges", "Risk Delta", "ROI"],
            rem_rows,
            [45, 72, 190, 48, 40, 54, CONTENT_W - 449],
            cell_style=styles["TableCell"],
            header_style=styles["TableHeader"],
            right_align_cols=[3, 4, 5, 6],
        ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 15: EVIDENCE-DRIVEN COMPLIANCE ASSESSMENT
    # =========================================================================
    if 15 in enabled:
        story.append(_sec("Evidence-Driven Compliance Benchmark Posture"))
        comp_sum = comp.get("summary", {})
        c_png = render_compliance_posture_chart(comp_sum)
        story.append(_embed_png(c_png, aspect_h_over_w=0.36, max_h=190))
        story.append(Spacer(1, 3 * mm))
        c_rows = []
        for fw_name, fw in comp_sum.items():
            c_rows.append([
                fw_name,
                fw.get("version", ""),
                f"{fw.get('compliance_percentage', 0.0)}%",
                fw.get("compliant", 0),
                fw.get("partially_compliant", 0),
                fw.get("non_compliant", 0),
                fw.get("not_assessed", 0),
                fw.get("not_applicable", 0),
            ])
        story.append(build_styled_table(
            ["Framework", "Edition", "Pass Rate", "Pass", "Partial", "Fail", "Not Ass.", "N/A"],
            c_rows,
            [86, 152, 52, 34, 42, 34, 52, CONTENT_W - 452],
            cell_style=styles["TableCell"],
            header_style=styles["TableHeader"],
            right_align_cols=[2, 3, 4, 5, 6, 7],
        ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 16: INVESTIGATION CENTER LIFECYCLE
    # =========================================================================
    if 16 in enabled:
        story.append(_sec("Investigation Case Lifecycle Summary"))
        cases = dataset.get("investigations", [])
        if cases:
            i_rows = [
                [c.get("id"), c.get("priority"), c.get("status"), c.get("assigned_analyst"), c.get("subject_id"), c.get("title")]
                for c in cases[:15]
            ]
            story.append(build_styled_table(
                ["Case ID", "Priority", "Status", "Analyst", "Subject", "Case Title"],
                i_rows,
                [85, 48, 58, 65, 85, CONTENT_W - 341],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
            ))
        else:
            story.append(Paragraph("No investigation cases are currently persisted in data/investigations/ (zero fabricated seed cases).", styles["Body"]))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 17: HISTORICAL SNAPSHOT & DRIFT POSTURE
    # =========================================================================
    if 17 in enabled:
        story.append(_sec("Historical Snapshot & Drift Posture"))
        snaps = dataset.get("snapshots", [])
        if len(snaps) >= 2:
            s_rows = [
                [s.get("id"), s.get("name"), str(s.get("timestamp", ""))[:19].replace("T", " "), s.get("created_by"), s.get("summary")]
                for s in snaps[:10]
            ]
            story.append(build_styled_table(
                ["Snapshot ID", "Label", "Timestamp (UTC)", "Captured By", "Metrics Summary"],
                s_rows,
                [88, 95, 90, 62, CONTENT_W - 335],
                cell_style=styles["TableCell"],
                header_style=styles["TableHeader"],
            ))
        else:
            story.append(Paragraph(
                f"Currently {len(snaps)} point-in-time snapshot(s) persisted on disk. A minimum of two saved snapshots "
                "is required for historical drift delta calculation — no synthetic baseline is fabricated.",
                styles["Body"],
            ))
        story.append(Spacer(1, 4 * mm))

    # =========================================================================
    # SECTION 18: CRYPTOGRAPHIC DOCUMENT VERIFICATION & APPENDIX
    # =========================================================================
    if 18 in enabled:
        story.append(_sec("Report Verification, Disclaimers & Methodology Appendix"))
        story.append(Paragraph(
            "Upon compilation, CyberSight V3 computes a SHA-256 digest of the final binary PDF and records it inside "
            "<font face='Courier'>reports/pdf_manifest.json</font> alongside page count and automated PyMuPDF QA validation status. "
            "Any modification to the rendered artifact can be verified via "
            "<font face='Courier'>/api/stage3/report/{report_id}/pdf/verify</font>.",
            styles["Body"],
        ))
        story.append(Paragraph(
            f"Document Reference: <b>{escape(str(meta.get('report_id', '')))}</b> | "
            f"Generated by <b>{escape(str(meta.get('generated_by', '')))}</b> | "
            f"Authoritative Dataset Root: <font face='Courier'>unified_graph_validation2/</font> &amp; <font face='Courier'>processed/</font>",
            styles["Body"],
        ))

    def _canvas_factory(*args: Any, **kwargs: Any) -> _NumberedCanvas:
        return _NumberedCanvas(*args, report_meta=meta, **kwargs)

    doc.multiBuild(story, canvasmaker=_canvas_factory)
    return output_path
