"""View definitions (curated subsets), edge aggregation, deterministic Graphviz layout, static SVG."""
import subprocess, collections
from ag_data import short_name

COLORS = {"user": "#3b82f6", "computer": "#f59e0b", "group": "#22c55e", "cert_template": "#ef4444",
          "enterprise_ca": "#8b5cf6", "ou": "#ec4899", "gpo": "#eab308"}
GRAY = "#9ca3af"
DARK_TEXT = {"computer", "group", "gpo", "ou"}
CAT_COLOR = {"acl": "#334155", "membership": "#0f766e", "admin": "#92400e", "rdp": "#a16207", "contains": "#94a3b8",
             "adcs_template_perm": "#6d28d9", "adcs_publish": "#4c1d95", "adcs_ca_perm": "#6d28d9",
             "gpo_perm": "#475569", "local_group": "#0e7490", "gplink": "#a16207", "other": "#64748b"}

DANGEROUS = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "ForceChangePassword", "AddMember",
             "AddKeyCredentialLink", "AllExtendedRights", "Owns", "AddSelf"}
# Principals whose broad ACEs are standard AD defaults. Hidden from the focused ACL/ADCS views
# (counted and reported, never deleted; still visible in the Investigation view).
DEFAULT_SUFFIX = ("-512", "-519", "-518", "-516", "-498", "-526", "-527", "S-1-5-32-544", "S-1-5-32-548",
                  "S-1-5-18", "S-1-5-9")
ADCS_DEFAULT_SUFFIX = ("-512", "-519", "S-1-5-18")


def is_default_priv(nid, suffixes=DEFAULT_SUFFIX):
    return any(nid.upper().endswith(s) for s in suffixes)


def right_of(e):
    return e["attributes"].get("right")


def aggregate(G, edges, label_fn=None):
    """Group raw edges into one display edge per (source,target,category,derived). Raw edges kept in 'members'."""
    groups = collections.OrderedDict()
    for e in sorted(edges, key=lambda x: (x["source_id"], x["target_id"], x["edge_type"], x["edge_id"])):
        k = (e["source_id"], e["target_id"], e["category"], e["derived"])
        groups.setdefault(k, []).append(e)
    out = []
    for i, ((s, t, c, d), ms) in enumerate(groups.items()):
        types = sorted({m["edge_type"] for m in ms})
        label = label_fn(ms) if label_fn else "\n".join(types)
        out.append({"id": f"v{i}", "source": s, "target": t, "category": c, "derived": d, "types": types,
                    "label": label, "n": len(ms), "members": [m["edge_id"] for m in ms]})
    return out


def _view(vid, title, desc, G, node_ids, edges, label_fn=None, rankdir="TB", labels=None, notes=None,
          hide_isolated=True, layout_opts=None):
    nodes = [G.nodes[n] for n in sorted(node_ids)]
    dedges = aggregate(G, edges, label_fn)
    used = {x for e in dedges for x in (e["source"], e["target"])}
    if hide_isolated:
        nodes = [n for n in nodes if n["node_id"] in used]
    return {"id": vid, "title": title, "desc": desc, "nodes": nodes, "edges": dedges, "raw": edges,
            "rankdir": rankdir, "show_labels": (len(dedges) <= 45) if labels is None else labels,
            "notes": notes or [], "opts": layout_opts or {}}


# ---------------------------------------------------------------- Views A-E
def view_overview(G):
    nodes = {n["node_id"] for n in G.nodes.values()
             if n["node_type"] in ("user", "computer", "domain", "enterprise_ca")}
    key = ("-512", "-519", "-518", "-516", "S-1-5-32-544")
    nodes |= {n["node_id"] for n in G.nodes.values() if n["node_type"] == "group" and n["node_id"].upper().endswith(key)}
    edges = [e for e in G.edges if e["category"] in ("admin", "rdp")]
    nodes |= {e["source_id"] for e in edges}
    # membership edges among the selected nodes only
    edges += [e for e in G.edges if e["category"] == "membership" and e["source_id"] in nodes and e["target_id"] in nodes]
    # containment chain domain -> ... -> computer (shows where DCs live), nothing else
    parent = {e["target_id"]: e for e in G.edges if e["category"] == "contains"}
    for c in [n for n in nodes if G.nodes[n]["node_type"] == "computer"]:
        cur = c
        while cur in parent:
            e = parent[cur]
            edges.append(e)
            nodes |= {e["source_id"], e["target_id"]}
            cur = e["source_id"]
    return _view("ad_overview", "Active Directory Overview",
                 "Curated: domain, all users, computers, Enterprise CA, core privileged groups. "
                 "Membership is shown separately from administrative access (AdminTo/CanRDP).",
                 G, nodes, edges, hide_isolated=False, rankdir="LR",
                 notes=["Dashed = derived (transitive) membership. Solid = observed.",
                        "Membership is not a permission. AdminTo/CanRDP are observed collector relationships.",
                        "ACLs, ADCS and generic AD objects are intentionally excluded (see their views)."])


UNIVERSAL_SUFFIX = ("-513", "-514", "-515", "S-1-5-32-545", "S-1-5-32-554", "S-1-5-32-574")


def view_membership(G):
    ok = ("user", "group")
    allm = [e for e in G.edges if e["category"] == "membership"
            and G.nodes[e["source_id"]]["node_type"] in ok and G.nodes[e["target_id"]]["node_type"] in ok]
    edges = [e for e in allm if not e["target_id"].upper().endswith(UNIVERSAL_SUFFIX)]
    hidden = [G.nodes[t]["label"] for t in sorted({e["target_id"] for e in allm if e["target_id"].upper().endswith(UNIVERSAL_SUFFIX)})]
    v = _view("group_membership", "Group Membership",
              "Users and groups. Solid = observed direct membership; dashed = derived (shortest path over direct memberships). "
              "Derived edges start hidden: tick 'Derived relationships' to show them.",
              G, {x for e in edges for x in (e["source_id"], e["target_id"])}, edges, rankdir="LR",
              label_fn=lambda ms: "derived" if ms[0]["derived"] else "", labels=False,
              notes=["Membership edges only: no ACL or admin permissions are drawn here.",
                     "Derived edges are computed, not collector observations.",
                     f"Membership in universal groups is hidden to avoid a hairball ({len(allm) - len(edges)} edges into: " + ", ".join(hidden) +
                     "). They remain in the full graph and the Investigation view."])
    v["derived_default"] = False
    return v


def view_acls(G):
    allowed, hidden = [], collections.Counter()
    for e in G.edges:
        if e["category"] != "acl" or right_of(e) not in DANGEROUS:
            continue
        if is_default_priv(e["source_id"]):
            hidden[G.nodes[e["source_id"]]["label"]] += 1
            continue
        allowed.append(e)
    v = _view("dangerous_acls", "Dangerous ACLs",
              "Principal → permission → target. Allow ACEs for GenericAll, GenericWrite, WriteDacl, WriteOwner, "
              "ForceChangePassword, AddMember, AddKeyCredentialLink, AllExtendedRights, plus Owns / AddSelf.",
              G, {x for e in allowed for x in (e["source_id"], e["target_id"])}, allowed, rankdir="LR",
              label_fn=lambda ms: "\n".join(sorted({(m["attributes"].get("right") or m["edge_type"]) for m in ms})), labels=True,
              notes=["Edge label = ACE right (full type, e.g. ACL:GenericAll:Allow, is in the details panel and the type filter).",
                     "Arrow direction = principal holds the right over the target.",
                     "A permission is an observed configuration, not proof of exploitability.",
                     "ACEs held by default-privileged principals (Domain/Enterprise Admins, Administrators, Key Admins, "
                     "DC groups, SYSTEM, Account Operators) are counted but hidden here: " +
                     ", ".join(f"{k}: {n}" for k, n in hidden.most_common()) + ".",
                     "Inherited ACEs of non-default principals are included; see 'is_inherited' in evidence."],
              layout_opts={"ranksep": 1.3, "nodesep": 0.3})
    v["hidden_default_acl_counts"] = dict(hidden)
    return v


def view_adcs(G):
    ca = [n for n in G.nodes.values() if n["node_type"] == "enterprise_ca"]
    published = {e["target_id"] for e in G.edges if e["category"] == "adcs_publish"}
    edges = [e for e in G.edges if e["category"] == "adcs_publish"]
    hidden = collections.Counter()

    def baseline(e):
        sid, r = e["source_id"], e["attributes"].get("rights")
        if is_default_priv(sid, ADCS_DEFAULT_SUFFIX):
            return "Domain/Enterprise Admins, SYSTEM (default full control)"
        if sid.upper().endswith(("-516", "-498", "S-1-5-9")) or "enterprise domain controllers" in sid.lower():
            return "Domain-controller groups (standard DC template grants)"
        if r == "GenericRead":
            return "GenericRead-only (read baseline)"
        return None

    for e in G.edges:
        if e["category"] in ("adcs_template_perm", "adcs_ca_perm"):
            why = baseline(e)
            if why:
                hidden[why] += 1
            elif e["category"] == "adcs_ca_perm" or e["target_id"] in published:
                edges.append(e)
    odd = [e for e in edges if e["category"] in ("adcs_template_perm", "adcs_ca_perm")
           and G.nodes[e["source_id"]]["node_type"] in ("ou", "container", "gpo", "ad_object")]
    rights = lambda ms: "\n".join(sorted({(m["attributes"].get("rights") or m["edge_type"]) for m in ms}))
    v = _view("adcs_graph", "ADCS", "Enterprise CA → published certificate templates, plus principals holding non-baseline rights "
              "on the CA or on published templates. Template exploitability is NOT assessed.",
              G, {x for e in edges for x in (e["source_id"], e["target_id"])} | {c["node_id"] for c in ca},
              edges, rankdir="LR", label_fn=lambda ms: ("publishes" if ms[0]["category"] == "adcs_publish" else rights(ms)),
              labels=True,
              notes=["Edges show raw ACE rights as collected. 'ExtendedRight' GUIDs (Enroll / AutoEnroll) were not resolved in the "
                     "normalized data, so enrollment ability cannot be asserted here.",
                     "Exploitability needs template flags (EKU, enrollee-supplies-subject, manager approval, signatures) "
                     "AND enrollment rights AND CA state. None of this is assessed.",
                     f"Unpublished templates ({len([n for n in G.nodes.values() if n['node_type']=='cert_template']) - len(published)}) are "
                     "not drawn; find them in the Investigation view.",
                     *([f"IDENTITY WARNING: {len(odd)} permission edge(s) have a principal resolved BY NAME (source_resolution=core_name) to the "
                        f"{G.nodes[odd[0]['source_id']]['node_type'].upper()} '{G.nodes[odd[0]['source_id']]['label']}', which cannot hold template rights. "
                        "Most likely the group of the same name (name collision). Shown exactly as recorded; identity NOT corrected."] if odd else []),
                     "Hidden baseline permissions (counted, kept in full graph / Investigation view): " + "; ".join(f"{k}: {n}" for k, n in hidden.most_common())],
              layout_opts={"ranksep": 1.6, "nodesep": 0.3})
    v["hidden_default_adcs_counts"] = dict(hidden)
    v["identity_warnings"] = [{"edge_id": e["edge_id"], "principal_node": e["source_id"], "node_type": G.nodes[e["source_id"]]["node_type"],
                               "source_resolution": e["attributes"].get("source_resolution"), "target": G.nodes[e["target_id"]]["label"]} for e in odd]
    return v


def view_computers(G):
    cats = ("admin", "rdp", "local_group")
    edges = [e for e in G.edges if e["category"] in cats]
    return _view("computer_access", "Computers & Local Administration",
                 "Computers, local groups, AdminTo, CanRDP and local-group membership. Kept apart from ordinary group membership.",
                 G, {x for e in edges for x in (e["source_id"], e["target_id"])}, edges, rankdir="LR", labels=True,
                 notes=["Only 1 computer and 2 local groups exist in the normalized data; local-group dump for the computer "
                        "was partly unparsed (sessions/localgroups_unparsed_*), so this view is intentionally small.",
                        "Unconstrained delegation on the computer is shown as a node flag (no target in evidence; none invented)."])


VIEW_BUILDERS = [view_overview, view_membership, view_acls, view_adcs, view_computers]


# ---------------------------------------------------------------- layout (Graphviz, deterministic)
def _esc(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def node_size(n, charw=7.4):
    return max(70, len(n["label"]) * charw + 30), 32


def _ids(view):
    return {n["node_id"]: f"n{i}" for i, n in enumerate(view["nodes"])}


def to_dot(view, render=False):
    o = view["opts"]
    ids = _ids(view)
    L = [f'digraph G {{ rankdir={view["rankdir"]}; splines={"spline" if render else "true"}; '
         f'nodesep={o.get("nodesep", 0.45)}; ranksep={o.get("ranksep", 1.1)}; '
         f'node [shape=box, fixedsize=true, fontname="DejaVu Sans", fontsize=11, style="rounded,filled"]; '
         f'edge [fontname="DejaVu Sans", fontsize=9, arrowsize=0.7];']
    for n in view["nodes"]:
        w, hgt = node_size(n)
        t = n["node_type"]
        fill = COLORS.get(t, GRAY)
        fc = "#111827" if (t in DARK_TEXT or t not in COLORS) else "#ffffff"
        L.append(f'{ids[n["node_id"]]} [label="{_esc(n["label"])}", width={w/72:.3f}, height={hgt/72:.3f}, '
                 f'fillcolor="{fill}", fontcolor="{fc}", color="#1f2937"];')
    for e in view["edges"]:
        attrs = [f'color="{CAT_COLOR.get(e["category"], "#64748b")}"']
        if e["derived"]:
            attrs.append('style=dashed')
        if view["show_labels"] and e["label"]:
            attrs.append(f'label="{_esc(e["label"])}"')
        if e["derived"] and view["id"] == "group_membership":
            attrs.append("constraint=false")
        L.append(f'{ids[e["source"]]} -> {ids[e["target"]]} [{", ".join(attrs)}];')
    L.append("}")
    return "\n".join(L)


def _dot_positions(view):
    dot = to_dot(view)
    out = subprocess.run(["dot", "-Tplain"], input=dot, capture_output=True, text=True, check=True).stdout
    rev = {v: k for k, v in _ids(view).items()}
    pos = {}
    for line in out.splitlines():
        p = line.split()
        if p and p[0] == "node":
            pos[rev[p[1]]] = (float(p[2]) * 72, -float(p[3]) * 72)
    return pos


def layout(view, max_row_w=2300, gap=90):
    """Deterministic: lay out each weakly-connected component with Graphviz, then shelf-pack components into rows."""
    import networkx as nx
    g = nx.Graph()
    g.add_nodes_from(n["node_id"] for n in view["nodes"])
    g.add_edges_from((e["source"], e["target"]) for e in view["edges"])
    comps = sorted((sorted(c) for c in nx.connected_components(g)), key=lambda c: (-len(c), c[0]))
    nmap = {n["node_id"]: n for n in view["nodes"]}
    placed, x, y, row_h = {}, 0.0, 0.0, 0.0
    for c in comps:
        cs = set(c)
        sub = dict(view, nodes=[nmap[i] for i in c], edges=[e for e in view["edges"] if e["source"] in cs and e["target"] in cs])
        pos = _dot_positions(sub)
        hw = {i: node_size(nmap[i])[0] / 2 for i in c}
        x0, x1 = min(pos[i][0] - hw[i] for i in c), max(pos[i][0] + hw[i] for i in c)
        y0, y1 = min(pos[i][1] - 20 for i in c), max(pos[i][1] + 20 for i in c)
        w, h = x1 - x0, y1 - y0
        if x > 0 and x + w > max_row_w:
            x, y, row_h = 0.0, y + row_h + gap, 0.0
        for i in c:
            placed[i] = (round(pos[i][0] - x0 + x, 1), round(pos[i][1] - y0 + y, 1))
        x += w + gap
        row_h = max(row_h, h)
    return placed


def static_svg(view, path):
    svg = subprocess.run(["dot", "-Tsvg"], input=to_dot(view, render=True), capture_output=True, text=True, check=True).stdout
    path.write_text(svg, encoding="utf-8")
