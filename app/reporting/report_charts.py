"""CyberSight V3 — High-Resolution Chart Renderer for Enterprise PDF Reports (Pillow)."""
from __future__ import annotations

import io
import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

from PIL import Image, ImageDraw, ImageFont

# Crisp light-mode corporate typography & color palette
BG_WHITE = (255, 255, 255)
CARD_BG = (248, 250, 252)
BORDER = (226, 232, 240)
NAVY = (15, 39, 68)
SLATE = (71, 85, 105)
MUTED = (100, 116, 139)

SEV_COLORS = {
    "Critical": (185, 28, 28),
    "High": (217, 119, 6),
    "Medium": (2, 132, 199),
    "Low": (5, 150, 105),
    "Informational": (100, 116, 139),
}


def _load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.ImageFont:
    candidates = []
    if mono:
        candidates = [
            "C:/Windows/Fonts/consolab.ttf" if bold else "C:/Windows/Fonts/consola.ttf",
            "C:/Windows/Fonts/courbd.ttf" if bold else "C:/Windows/Fonts/cour.ttf",
        ]
    else:
        candidates = [
            "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
            "C:/Windows/Fonts/calibrib.ttf" if bold else "C:/Windows/Fonts/calibri.ttf",
        ]
    for fp in candidates:
        if os.path.isfile(fp):
            try:
                return ImageFont.truetype(fp, size=size)
            except Exception:
                pass
    return ImageFont.load_default()


def _to_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", dpi=(240, 240))
    return buf.getvalue()


def render_findings_and_risk_chart(
    findings_by_sev: Dict[str, int],
    risk_by_cat: Dict[str, int],
) -> bytes:
    """Render side-by-side high-DPI bar chart: Findings Severity vs Candidate Path Risk Categories."""
    W, H = 1600, 640
    img = Image.new("RGB", (W, H), BG_WHITE)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(28, bold=True)
    f_sub = _load_font(21, bold=True)
    f_lbl = _load_font(19)
    f_val = _load_font(20, bold=True)

    draw.rounded_rectangle([(12, 12), (W - 12, H - 12)], radius=14, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((38, 30), "Security Findings Severity vs. Attack Path Risk Distribution", fill=NAVY, font=f_title)
    draw.line([(38, 72), (W - 38, 72)], fill=BORDER, width=2)

    panels = [
        ("Findings by Severity (Count)", [
            ("Critical", int(findings_by_sev.get("critical", 0))),
            ("High", int(findings_by_sev.get("high", 0))),
            ("Medium", int(findings_by_sev.get("medium", 0))),
            ("Low", int(findings_by_sev.get("low", 0))),
            ("Informational", int(findings_by_sev.get("informational", 0))),
        ], 44, 760),
        ("Candidate Paths by Risk Rating", [
            ("Critical", int(risk_by_cat.get("Critical", 0))),
            ("High", int(risk_by_cat.get("High", 0))),
            ("Medium", int(risk_by_cat.get("Medium", 0))),
            ("Low", int(risk_by_cat.get("Low", 0))),
            ("Informational", int(risk_by_cat.get("Informational", 0))),
        ], 830, 1556),
    ]

    for panel_title, items, x0, x1 in panels:
        draw.text((x0, 92), panel_title, fill=NAVY, font=f_sub)
        max_v = max([v for _, v in items] + [1])
        bar_x0 = x0 + 165
        bar_max_w = (x1 - bar_x0) - 85
        y = 152
        row_h = 84
        for lbl, val in items:
            draw.text((x0, y + 12), lbl, fill=SLATE, font=f_lbl)
            draw.rounded_rectangle([(bar_x0, y + 6), (bar_x0 + bar_max_w, y + 42)], radius=8, fill=(226, 232, 240))
            fill_w = max(8, int((val / max_v) * bar_max_w)) if val > 0 else 0
            if fill_w > 0:
                draw.rounded_rectangle([(bar_x0, y + 6), (bar_x0 + fill_w, y + 42)], radius=8, fill=SEV_COLORS.get(lbl, SLATE))
            draw.text((bar_x0 + bar_max_w + 18, y + 10), str(val), fill=NAVY, font=f_val)
            y += row_h

    draw.line([(795, 92), (795, H - 36)], fill=BORDER, width=2)
    return _to_png_bytes(img)


def render_top_paths_risk_chart(paths: List[Dict[str, Any]], limit: int = 8) -> bytes:
    """Render horizontal bar chart of Top Attack Paths ordered by CyberSight Risk Score."""
    sorted_p = sorted(
        paths,
        key=lambda p: -float((p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0))),
    )[:limit]

    W, H = 1600, max(440, 140 + len(sorted_p) * 64)
    img = Image.new("RGB", (W, H), BG_WHITE)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(28, bold=True)
    f_lbl = _load_font(18, mono=True)
    f_val = _load_font(19, bold=True)

    draw.rounded_rectangle([(12, 12), (W - 12, H - 12)], radius=14, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((38, 28), f"Top {len(sorted_p)} Candidate Attack Paths by CyberSight Risk Score (Scale 0.0 - 10.0)", fill=NAVY, font=f_title)
    draw.line([(38, 70), (W - 38, 70)], fill=BORDER, width=2)

    bar_x0 = 600
    bar_max_w = W - bar_x0 - 150
    y = 98
    for p in sorted_p:
        spid = str(p.get("stable_path_id") or "")
        start = str((p.get("start_principal") or {}).get("label") or "")
        tgt = str((p.get("target_asset") or {}).get("label") or "")
        r = p.get("risk") or {}
        score = float(r.get("cybersight_risk_score", r.get("veytrix_risk_score", 0.0)))
        cat = str(r.get("risk_category") or "Medium")

        label = f"{spid}  {start} -> {tgt}"
        if len(label) > 48:
            label = label[:45] + "..."
        draw.text((38, y + 10), label, fill=NAVY, font=f_lbl)
        draw.rounded_rectangle([(bar_x0, y + 6), (bar_x0 + bar_max_w, y + 38)], radius=7, fill=(226, 232, 240))
        fill_w = max(8, int((min(10.0, score) / 10.0) * bar_max_w)) if score > 0 else 0
        if fill_w > 0:
            draw.rounded_rectangle([(bar_x0, y + 6), (bar_x0 + fill_w, y + 38)], radius=7, fill=SEV_COLORS.get(cat, (2, 132, 199)))
        draw.text((bar_x0 + bar_max_w + 16, y + 8), f"{score:.1f} ({cat})", fill=NAVY, font=f_val)
        y += 62

    return _to_png_bytes(img)


def render_compliance_posture_chart(compliance_summary: Dict[str, Dict[str, Any]]) -> bytes:
    """Render stacked compliance control status bar chart across all 4 benchmarks."""
    W, H = 1600, 560
    img = Image.new("RGB", (W, H), BG_WHITE)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(28, bold=True)
    f_lbl = _load_font(20, bold=True)
    f_sm = _load_font(17)

    draw.rounded_rectangle([(12, 12), (W - 12, H - 12)], radius=14, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((38, 28), "Evidence-Driven Compliance Benchmark Posture", fill=NAVY, font=f_title)
    draw.line([(38, 70), (W - 38, 70)], fill=BORDER, width=2)

    # Legend
    legend_items = [
        ("Compliant", (5, 150, 105)),
        ("Partially Compliant", (217, 119, 6)),
        ("Non-Compliant", (185, 28, 28)),
        ("Not Assessed", (100, 116, 139)),
        ("Not Applicable", (148, 163, 184)),
    ]
    lx = 38
    for name, color in legend_items:
        draw.rounded_rectangle([(lx, 88), (lx + 22, 110)], radius=4, fill=color)
        draw.text((lx + 30, 88), name, fill=SLATE, font=f_sm)
        lx += 245

    bar_x0 = 330
    bar_w = W - bar_x0 - 220
    y = 148
    for fw_name, fw in compliance_summary.items():
        draw.text((38, y + 12), fw_name, fill=NAVY, font=f_lbl)
        total = max(1, int(fw.get("total_controls", 1)))
        segs = [
            (int(fw.get("compliant", 0)), (5, 150, 105)),
            (int(fw.get("partially_compliant", 0)), (217, 119, 6)),
            (int(fw.get("non_compliant", 0)), (185, 28, 28)),
            (int(fw.get("not_assessed", 0)), (100, 116, 139)),
            (int(fw.get("not_applicable", 0)), (148, 163, 184)),
        ]
        cx = bar_x0
        for idx, (cnt, col) in enumerate(segs):
            if cnt <= 0:
                continue
            seg_w = int((cnt / total) * bar_w)
            if idx == len(segs) - 1:
                seg_w = max(seg_w, 0)
            if seg_w > 0:
                draw.rectangle([(cx, y + 6), (cx + seg_w, y + 44)], fill=col)
                if seg_w >= 26:
                    draw.text((cx + seg_w // 2 - 6, y + 13), str(cnt), fill=BG_WHITE, font=f_sm)
                cx += seg_w
        pct = fw.get("compliance_percentage", 0.0)
        draw.text((bar_x0 + bar_w + 18, y + 10), f"{pct:.1f}% Pass Rate", fill=NAVY, font=f_lbl)
        y += 92

    return _to_png_bytes(img)


def render_remediation_impact_chart(ranked_remediations: List[Dict[str, Any]], combined_sim: Dict[str, Any]) -> bytes:
    """Render Remediation Impact chart showing Paths Neutralized per action + Combined Hardening Effect."""
    W, H = 1600, 580
    img = Image.new("RGB", (W, H), BG_WHITE)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(28, bold=True)
    f_sub = _load_font(21, bold=True)
    f_lbl = _load_font(18)
    f_val = _load_font(19, bold=True)

    draw.rounded_rectangle([(12, 12), (W - 12, H - 12)], radius=14, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((38, 28), "Isolated Graph Remediation Simulation — ROI & Attack Path Reduction", fill=NAVY, font=f_title)
    draw.line([(38, 70), (W - 38, 70)], fill=BORDER, width=2)

    draw.text((38, 88), "Risk Reduction (%) by Individual Remediation", fill=NAVY, font=f_sub)
    y = 140
    bar_x0 = 420
    bar_max = 520
    for item in ranked_remediations[:6]:
        act = item["action"]
        red = float(item.get("risk_reduction_pct", 0.0))
        blocked = int(item.get("paths_blocked", 0))
        lbl = f"{act['id']}: {act['title'][:32]}"
        draw.text((38, y + 10), lbl, fill=SLATE, font=f_lbl)
        draw.rounded_rectangle([(bar_x0, y + 6), (bar_x0 + bar_max, y + 36)], radius=6, fill=(226, 232, 240))
        fw = max(6, int((min(100.0, red) / 100.0) * bar_max)) if red > 0 else 0
        if fw > 0:
            draw.rounded_rectangle([(bar_x0, y + 6), (bar_x0 + fw, y + 36)], radius=6, fill=(2, 132, 199))
        draw.text((bar_x0 + bar_max + 14, y + 8), f"-{red:.1f}% ({blocked} paths)", fill=NAVY, font=f_val)
        y += 64

    # Right summary card: Combined structural simulation
    rx0, rx1 = 1150, 1555
    draw.rounded_rectangle([(rx0, 96), (rx1, H - 38)], radius=12, fill=BG_WHITE, outline=BORDER, width=2)
    draw.text((rx0 + 24, 118), "Combined Structural Impact", fill=NAVY, font=f_sub)
    draw.text((rx0 + 24, 152), "REM-001 + REM-006 + REM-007", fill=MUTED, font=f_lbl)
    draw.line([(rx0 + 24, 184), (rx1 - 24, 184)], fill=BORDER, width=2)

    metrics = [
        ("Paths Before:", str(combined_sim.get("paths_before", 0))),
        ("Paths After:", str(combined_sim.get("paths_after", 0))),
        ("Eliminated:", str(combined_sim.get("paths_eliminated", 0))),
        ("Edges Removed:", str(combined_sim.get("edges_removed_count", 0))),
        ("Risk Reduction:", f"-{combined_sim.get('risk_reduction_pct', 0.0)}%"),
    ]
    my = 208
    for k, v in metrics:
        draw.text((rx0 + 24, my), k, fill=SLATE, font=f_lbl)
        draw.text((rx0 + 245, my), v, fill=(5, 150, 105) if "Reduction" in k else NAVY, font=f_val)
        my += 56

    return _to_png_bytes(img)
