"""CyberSight V3 — Active Directory Attack Graph Diagram Renderer for PDF Reports.

Draws crisp layered topology diagrams directly from live candidate attack paths
(`stage3.path_engine`) and the authoritative `ag_data.Graph`, with clean curved arrows,
color-coded node types, non-overlapping tiered layout, and relationship legends.
"""
from __future__ import annotations

import io
import math
from typing import Any, Dict, List, Set, Tuple

from PIL import Image, ImageDraw

from .report_charts import _load_font

BG_WHITE = (255, 255, 255)
PANEL_BG = (248, 250, 252)
BORDER = (203, 213, 225)
NAVY = (15, 39, 68)
SLATE = (71, 85, 105)

NODE_STYLES = {
    "user": ((239, 246, 255), (37, 99, 235), (30, 64, 175)),       # Blue
    "group": ((254, 249, 195), (202, 138, 4), (133, 77, 14)),      # Amber
    "computer": ((240, 253, 244), (22, 163, 74), (21, 128, 61)),   # Emerald
    "domain": ((254, 242, 242), (220, 38, 38), (153, 27, 27)),     # Crimson
    "enterprise_ca": ((245, 243, 255), (124, 58, 237), (91, 33, 182)),
}

EDGE_COLORS = {
    "acl": (220, 38, 38),      # Red for dangerous ACLs
    "admin": (217, 119, 6),    # Amber for AdminTo
    "rdp": (2, 132, 199),      # Cyan for CanRDP
    "membership": (100, 116, 139),  # Slate for MemberOf
}


def _arrow_line(
    draw: ImageDraw.ImageDraw,
    p1: Tuple[int, int],
    p2: Tuple[int, int],
    color: Tuple[int, int, int],
    width: int = 3,
    label: str = "",
    font: Any = None,
    label_t: float = 0.5,
) -> None:
    draw.line([p1, p2], fill=color, width=width)
    dx, dy = p2[0] - p1[0], p2[1] - p1[1]
    dist = math.hypot(dx, dy)
    if dist < 1:
        return
    ux, uy = dx / dist, dy / dist
    arrow_len = 14
    arrow_w = 7
    tip = p2
    left = (tip[0] - ux * arrow_len - uy * arrow_w, tip[1] - uy * arrow_len + ux * arrow_w)
    right = (tip[0] - ux * arrow_len + uy * arrow_w, tip[1] - uy * arrow_len - ux * arrow_w)
    draw.polygon([tip, left, right], fill=color)

    if label and font is not None:
        mx = int((p1[0] * (1.0 - label_t) + p2[0] * label_t)) - 22
        my = int((p1[1] * (1.0 - label_t) + p2[1] * label_t)) - 12
        bbox = draw.textbbox((mx, my), label, font=font)
        pad = 4
        draw.rounded_rectangle(
            [(bbox[0] - pad, bbox[1] - 2), (bbox[2] + pad, bbox[3] + 2)],
            radius=4,
            fill=BG_WHITE,
            outline=color,
            width=1,
        )
        draw.text((mx, my), label, fill=color, font=font)


def render_attack_paths_topology_diagram(paths: List[Dict[str, Any]], max_paths: int = 8) -> bytes:
    """Render tiered Attack Path Topology Graph directly from highest-risk candidate paths."""
    top_paths = sorted(
        paths,
        key=lambda p: -float((p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0))),
    )[:max_paths]

    nodes_info: Dict[str, Dict[str, str]] = {}
    edges_seen: Dict[Tuple[str, str, str], str] = {}
    in_degree: Dict[str, int] = {}
    out_degree: Dict[str, int] = {}

    for p in top_paths:
        for st in p.get("steps", []):
            src = st.get("from") or {}
            tgt = st.get("to") or {}
            sid = str(src.get("id") or src.get("label") or "")
            tid = str(tgt.get("id") or tgt.get("label") or "")
            if not sid or not tid:
                continue
            nodes_info[sid] = {"label": str(src.get("label") or sid), "type": str(src.get("type") or "user")}
            nodes_info[tid] = {"label": str(tgt.get("label") or tid), "type": str(tgt.get("type") or "computer")}
            out_degree[sid] = out_degree.get(sid, 0) + 1
            in_degree[tid] = in_degree.get(tid, 0) + 1

            rels = st.get("relationships") or []
            etype_raw = str(rels[0].get("edge_type") or "ACL") if rels else "ACL"
            short_lbl = etype_raw.replace("ACL:", "").replace(":Allow", "")
            if "acl" in etype_raw.lower() or short_lbl in ("GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "ForceChangePassword", "AddSelf"):
                ecat = "acl"
            elif "admin" in etype_raw.lower():
                ecat = "admin"
            elif "rdp" in etype_raw.lower():
                ecat = "rdp"
            else:
                ecat = "membership"
            edges_seen[(sid, tid, short_lbl)] = ecat

    # Partition into clean hierarchical horizontal columns (Tiers 0..3)
    target_ids: Set[str] = {str((p.get("target_asset") or {}).get("id") or "") for p in top_paths}
    start_ids: Set[str] = {str((p.get("start_principal") or {}).get("id") or "") for p in top_paths}

    tier0: List[str] = sorted([nid for nid in nodes_info if nid in start_ids and in_degree.get(nid, 0) == 0])
    tier3: List[str] = sorted([nid for nid in nodes_info if nid in target_ids and out_degree.get(nid, 0) == 0])
    # Remaining intermediate principals/groups go to tier 1 or 2
    remaining = sorted([nid for nid in nodes_info if nid not in tier0 and nid not in tier3])
    tier1: List[str] = []
    tier2: List[str] = []
    for nid in remaining:
        if nid in target_ids:
            tier2.append(nid)
        elif nodes_info[nid]["type"] == "user":
            tier1.append(nid)
        else:
            tier2.append(nid)
    if not tier1 and len(tier2) > 1:
        mid = len(tier2) // 2
        tier1, tier2 = tier2[:mid], tier2[mid:]

    columns = [c for c in (tier0, tier1, tier2, tier3) if c]
    if not columns:
        columns = [sorted(nodes_info.keys())]

    max_rows = max((len(c) for c in columns), default=1)
    W = 1660
    H = max(700, 190 + max_rows * 112)
    img = Image.new("RGB", (W, H), BG_WHITE)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(28, bold=True)
    f_tier = _load_font(18, bold=True)
    f_node = _load_font(17, bold=True)
    f_sub = _load_font(14)
    f_edge = _load_font(14, bold=True)

    draw.rounded_rectangle([(12, 12), (W - 12, H - 12)], radius=14, fill=PANEL_BG, outline=BORDER, width=2)
    draw.text((38, 26), "Authoritative Active Directory Attack Graph — Priority Paths Topology", fill=NAVY, font=f_title)
    draw.line([(38, 68), (W - 38, 68)], fill=BORDER, width=2)

    # Legend
    lx = 38
    for lbl, col in [("Dangerous ACL", EDGE_COLORS["acl"]), ("AdminTo", EDGE_COLORS["admin"]), ("CanRDP", EDGE_COLORS["rdp"]), ("MemberOf", EDGE_COLORS["membership"])]:
        draw.line([(lx, 90), (lx + 36, 90)], fill=col, width=4)
        draw.text((lx + 44, 80), lbl, fill=NAVY, font=f_sub)
        lx += 205

    col_count = len(columns)
    margin_x = 160
    usable_w = W - 2 * margin_x
    col_xs = [margin_x + int((i / max(1, col_count - 1)) * usable_w) if col_count > 1 else W // 2 for i in range(col_count)]

    coords: Dict[str, Tuple[int, int]] = {}
    box_w, box_h = 240, 60
    tier_names = ["Entry Principals", "Pivot Identities", "Groups / Targets", "Crown Jewels"]

    for ci, col_nodes in enumerate(columns):
        cx = col_xs[ci]
        t_lbl = tier_names[min(ci, len(tier_names) - 1)]
        draw.text((cx - 75, 114), t_lbl, fill=SLATE, font=f_tier)
        n_rows = len(col_nodes)
        top_y = 175
        avail_h = H - top_y - 60
        for ri, nid in enumerate(col_nodes):
            cy = top_y + int(((ri + 0.5) / max(1, n_rows)) * avail_h)
            coords[nid] = (cx, cy)

    # Draw edges underneath node boxes (stagger label position t per edge index to prevent collisions)
    for e_idx, ((sid, tid, lbl), ecat) in enumerate(edges_seen.items()):
        if sid not in coords or tid not in coords:
            continue
        sx, sy = coords[sid]
        tx, ty = coords[tid]
        # Connect box boundaries neatly
        if tx > sx + 20:
            p1 = (sx + box_w // 2, sy)
            p2 = (tx - box_w // 2, ty)
        elif tx < sx - 20:
            p1 = (sx - box_w // 2, sy)
            p2 = (tx + box_w // 2, ty)
        else:
            offset_y = box_h // 2 if ty > sy else -(box_h // 2)
            p1 = (sx, sy + offset_y)
            p2 = (tx, ty - offset_y)
        stagger_t = [0.40, 0.58, 0.34, 0.66][e_idx % 4]
        _arrow_line(draw, p1, p2, EDGE_COLORS.get(ecat, SLATE), width=3, label=lbl, font=f_edge, label_t=stagger_t)

    # Draw node boxes
    for nid, (cx, cy) in coords.items():
        nmeta = nodes_info.get(nid, {"label": nid, "type": "user"})
        fill_c, border_c, txt_c = NODE_STYLES.get(nmeta["type"], NODE_STYLES["user"])
        x0, y0 = cx - box_w // 2, cy - box_h // 2
        x1, y1 = cx + box_w // 2, cy + box_h // 2
        draw.rounded_rectangle([(x0, y0), (x1, y1)], radius=10, fill=fill_c, outline=border_c, width=3)
        lbl = nmeta["label"]
        if nmeta["type"] == "domain" and str(lbl).startswith("S-1-5-21-"):
            lbl = f"Domain ({str(lbl)[-8:]})"
        if len(lbl) > 22:
            lbl = lbl[:19] + "..."
        draw.text((x0 + 14, y0 + 10), lbl, fill=NAVY, font=f_node)
        draw.text((x0 + 14, y0 + 34), f"[{nmeta['type'].upper()}]", fill=txt_c, font=f_sub)

    buf = io.BytesIO()
    img.save(buf, format="PNG", dpi=(240, 240))
    return buf.getvalue()


def render_graph_category_overview_diagram(graph_stats: Dict[str, Any]) -> bytes:
    """Render architectural breakdown of the complete 296-node / 5,347-edge authoritative AD graph."""
    W, H = 1600, 480
    img = Image.new("RGB", (W, H), BG_WHITE)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(26, bold=True)
    f_sub = _load_font(20, bold=True)
    f_lbl = _load_font(18)

    draw.rounded_rectangle([(12, 12), (W - 12, H - 12)], radius=14, fill=PANEL_BG, outline=BORDER, width=2)
    draw.text(
        (38, 26),
        f"Authoritative AD Graph Dimensions: {graph_stats.get('nodes', 0)} Entities / {graph_stats.get('edges', 0):,} Relationships",
        fill=NAVY,
        font=f_title,
    )
    draw.line([(38, 66), (W - 38, 66)], fill=BORDER, width=2)

    node_types = graph_stats.get("node_types", {})
    edge_cats = graph_stats.get("edge_categories", {})

    draw.text((38, 86), "Entity Distribution by Type", fill=NAVY, font=f_sub)
    y = 128
    max_n = max(list(node_types.values()) + [1])
    for k, v in sorted(node_types.items(), key=lambda item: -item[1])[:7]:
        draw.text((38, y + 6), str(k), fill=SLATE, font=f_lbl)
        draw.rounded_rectangle([(240, y + 4), (660, y + 32)], radius=6, fill=(226, 232, 240))
        w = max(8, int((v / max_n) * 420))
        draw.rounded_rectangle([(240, y + 4), (240 + w, y + 32)], radius=6, fill=(37, 99, 235))
        draw.text((675, y + 6), str(v), fill=NAVY, font=f_lbl)
        y += 46

    draw.line([(790, 86), (790, H - 30)], fill=BORDER, width=2)
    draw.text((825, 86), "Relationship Distribution by Category", fill=NAVY, font=f_sub)
    y = 128
    max_e = max(list(edge_cats.values()) + [1])
    for k, v in sorted(edge_cats.items(), key=lambda item: -item[1])[:7]:
        draw.text((825, y + 6), str(k), fill=SLATE, font=f_lbl)
        draw.rounded_rectangle([(1040, y + 4), (1460, y + 32)], radius=6, fill=(226, 232, 240))
        w = max(8, int((v / max_e) * 420))
        col = EDGE_COLORS.get(str(k).lower(), (2, 132, 199))
        draw.rounded_rectangle([(1040, y + 4), (1040 + w, y + 32)], radius=6, fill=col)
        draw.text((1475, y + 6), str(v), fill=NAVY, font=f_lbl)
        y += 46

    buf = io.BytesIO()
    img.save(buf, format="PNG", dpi=(240, 240))
    return buf.getvalue()
