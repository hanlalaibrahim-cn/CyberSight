"""CyberSight Stage 3 – Dashboard Blueprint.

Renders user interface views for Stage 3 modules:
- Stage 3 Overview
- Vulnerability and Weakness Assessment
- Attack Graph Analysis
- Attack Path Analysis
- Risk Prioritization
- MITRE ATT&CK Association
- Controlled Validation & Evidence
- Evidence Management
- Security Assessment Reports
"""
from __future__ import annotations

import logging
from functools import wraps
from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..dashboard import require_password_changed, admin_required
from ..graph_service import get_graph_stats, search_nodes
from ..attack_service import get_matrix_data, get_technique, dataset_available, get_metadata
from ..mapping_engine import get_all_mappings

from .findings_engine import generate_findings, get_findings_summary, get_finding
from .path_engine import build_stage3_paths, get_path
from .risk_engine import get_risk_distribution
from .priority_engine import prioritize, get_prioritization_summary
from .validation_store import get_validation_records, get_validation_summary
from .evidence_service import build_evidence_records, get_evidence_summary
from .report_service import generate_report, list_reports, get_report
from .data_service import get_dataset_summary, get_data_quality_notes

log = logging.getLogger("cybersight.stage3.dashboard")
stage3_dashboard_bp = Blueprint("stage3", __name__, url_prefix="/dashboard/stage3")


def _is_analyst_or_admin() -> bool:
    """Verify that current user is authenticated, not read-only, and holds analyst or admin rights."""
    if not current_user.is_authenticated:
        return False
    if getattr(current_user, "is_readonly", False) or getattr(current_user, "role", "") in ("readonly", "read_only", "auditor", "viewer"):
        return False
    return bool(
        getattr(current_user, "is_admin", False)
        or getattr(current_user, "is_analyst", False)
        or getattr(current_user, "role", "") in ("administrator", "analyst", "user")
    )


# --------------------------------------------------------------------------- Overview
@stage3_dashboard_bp.route("/")
@stage3_dashboard_bp.route("/overview")
@require_password_changed
def overview():
    stats = get_graph_stats()
    findings = generate_findings()
    findings_sum = get_findings_summary()
    paths_data = build_stage3_paths()
    paths = paths_data.get("paths", [])
    priority_sum = get_prioritization_summary(paths)
    val_sum = get_validation_summary()
    val_records = get_validation_records()
    ev_records = build_evidence_records(findings, paths, val_records)
    ev_sum = get_evidence_summary(ev_records)
    data_sum = get_dataset_summary()

    # Pre-calculate chart metrics for visualization
    severity_counts = findings_sum.get("by_severity", {})
    risk_counts = priority_sum.get("by_category", {})
    feasibility_counts = priority_sum.get("by_feasibility", {})
    validation_counts = val_sum.get("by_result", {})

    # Top 5 highest risk paths
    top_paths = sorted(
        paths,
        key=lambda p: -((p.get("risk") or {}).get("cybersight_risk_score", (p.get("risk") or {}).get("veytrix_risk_score", 0.0))),
    )[:5]

    from collections import Counter
    # Dynamic path length distribution computed from real generated paths
    length_counter = Counter()
    for p in paths:
        hops = p.get("hops")
        if hops is None:
            hops = len(p.get("steps", []))
        length_counter[hops] += 1

    path_length_distribution = [
        {"label": "1 Hop", "value": length_counter.get(1, 0), "color": "#8D2828"},
        {"label": "2 Hops", "value": length_counter.get(2, 0), "color": "#A84430"},
        {"label": "3 Hops", "value": length_counter.get(3, 0), "color": "#C46830"},
        {"label": "4 Hops", "value": length_counter.get(4, 0), "color": "#7A8270"},
        {"label": "5+ Hops", "value": sum(v for k, v in length_counter.items() if isinstance(k, int) and k >= 5), "color": "#4A6B82"},
    ]

    # Dynamic MITRE ATT&CK technique counts computed from actual path mappings
    mitre_counts = Counter()
    mitre_names = {}
    for p in paths:
        for t in p.get("attack_techniques", []):
            tid = t.get("technique_id")
            if not tid:
                continue
            tname = t.get("technique_name") or tid
            mitre_counts[tid] += 1
            mitre_names[tid] = tname

    palette_colors = ["#4A6B82", "#8D8278", "#7A8270", "#A84430", "#8D2828", "#5C5752"]
    mitre_chart_data = []
    for idx, (tid, count) in enumerate(mitre_counts.most_common(6)):
        name = mitre_names.get(tid, tid)
        full_label = f"{tid} {name}"
        short_label = full_label if len(full_label) <= 24 else f"{full_label[:21]}…"
        mitre_chart_data.append({
            "label": short_label,
            "full_label": full_label,
            "technique_id": tid,
            "technique_name": name,
            "value": count,
            "color": palette_colors[idx % len(palette_colors)],
        })

    # Key environment findings prioritized by severity
    sev_weight = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    sorted_findings = sorted(findings, key=lambda f: (sev_weight.get(f.get("severity", "low"), 5), f.get("title", "")))
    key_findings = sorted_findings[:4]

    return render_template(
        "dashboard/stage3_overview.html",
        stats=stats,
        findings_count=len(findings),
        findings_sum=findings_sum,
        key_findings=key_findings,
        paths_count=len(paths),
        priority_sum=priority_sum,
        val_sum=val_sum,
        ev_sum=ev_sum,
        data_sum=data_sum,
        severity_counts=severity_counts,
        risk_counts=risk_counts,
        feasibility_counts=feasibility_counts,
        validation_counts=validation_counts,
        top_paths=top_paths,
        path_length_distribution=path_length_distribution,
        mitre_chart_data=mitre_chart_data,
    )


# --------------------------------------------------------------------------- Vulnerabilities
@stage3_dashboard_bp.route("/vulnerabilities")
@require_password_changed
def vulnerabilities():
    all_findings = generate_findings()
    findings_sum = get_findings_summary()

    # Filtering
    sev_filter = request.args.get("severity", "").strip().lower()
    type_filter = request.args.get("type", "").strip()
    conf_filter = request.args.get("confidence", "").strip().lower()

    filtered = all_findings
    if sev_filter:
        filtered = [f for f in filtered if f.get("severity", "").lower() == sev_filter]
    if type_filter:
        filtered = [f for f in filtered if f.get("finding_type", "") == type_filter]
    if conf_filter:
        filtered = [f for f in filtered if f.get("confidence", "").lower() == conf_filter]

    types = sorted({f.get("finding_type", "") for f in all_findings if f.get("finding_type")})

    return render_template(
        "dashboard/vulnerability_assessment.html",
        findings=filtered,
        total_findings=len(all_findings),
        findings_sum=findings_sum,
        types=types,
        active_severity=sev_filter,
        active_type=type_filter,
        active_confidence=conf_filter,
    )


# --------------------------------------------------------------------------- Attack Graph
@stage3_dashboard_bp.route("/graph")
@require_password_changed
def attack_graph():
    stats = get_graph_stats()
    return render_template(
        "dashboard/stage3_graph.html",
        stats=stats,
    )


# --------------------------------------------------------------------------- Attack Paths
@stage3_dashboard_bp.route("/paths")
@require_password_changed
def attack_paths():
    paths_data = build_stage3_paths()
    all_paths = paths_data.get("paths", [])
    findings = generate_findings()
    findings_map = {f["finding_id"]: f for f in findings}

    # Filters
    feas_filter = request.args.get("feasibility", "").strip()
    risk_filter = request.args.get("risk_category", "").strip()
    target_filter = request.args.get("target", "").strip()
    start_filter = request.args.get("start", "").strip()

    filtered = all_paths
    if feas_filter:
        filtered = [p for p in filtered if p.get("feasibility") == feas_filter]
    if risk_filter:
        filtered = [p for p in filtered if (p.get("risk") or {}).get("risk_category") == risk_filter]
    if target_filter:
        filtered = [p for p in filtered if (p.get("target_asset") or {}).get("label") == target_filter]
    if start_filter:
        filtered = [p for p in filtered if (p.get("start_principal") or {}).get("label") == start_filter]

    # Target & Start options for dropdowns
    targets = sorted({(p.get("target_asset") or {}).get("label") for p in all_paths if (p.get("target_asset") or {}).get("label")})
    starts = sorted({(p.get("start_principal") or {}).get("label") for p in all_paths if (p.get("start_principal") or {}).get("label")})

    return render_template(
        "dashboard/attack_path_analysis.html",
        paths=filtered,
        total_paths=len(all_paths),
        targets=targets,
        starts=starts,
        findings_map=findings_map,
        active_feasibility=feas_filter,
        active_risk=risk_filter,
        active_target=target_filter,
        active_start=start_filter,
    )


# --------------------------------------------------------------------------- Risk Prioritization
@stage3_dashboard_bp.route("/prioritization")
@require_password_changed
def prioritization():
    paths_data = build_stage3_paths()
    all_paths = paths_data.get("paths", [])

    risk_cat = request.args.get("risk_category", "").strip()
    target = request.args.get("target", "").strip()
    feasibility = request.args.get("feasibility", "").strip()

    ranked_data = prioritize(
        all_paths,
        risk_category=risk_cat or None,
        target_id=target or None,
        feasibility=feasibility or None,
        limit=100,
    )
    summary = get_prioritization_summary(all_paths)
    targets = sorted({(p.get("target_asset") or {}).get("label") for p in all_paths if (p.get("target_asset") or {}).get("label")})

    return render_template(
        "dashboard/risk_prioritization.html",
        ranked_paths=ranked_data.get("ranked", []),
        total_ranked=ranked_data.get("total", 0),
        ranking_explanation=ranked_data.get("ranking_explanation", ""),
        summary=summary,
        targets=targets,
        active_risk=risk_cat,
        active_target=target,
        active_feasibility=feasibility,
    )


# --------------------------------------------------------------------------- Validation & Evidence
@stage3_dashboard_bp.route("/validation", methods=["GET", "POST"])
@require_password_changed
def validation():
    message = ""
    error = ""
    can_edit = _is_analyst_or_admin()

    if request.method == "POST":
        if not can_edit:
            abort(403)

        from .validation_store import create_validation_record, update_validation_record
        action = request.form.get("action", "")
        if action == "create":
            path_id = (request.form.get("path_id") or "").strip()
            target_host = (request.form.get("target_host") or "").strip()
            test_performed = (request.form.get("test_performed") or "").strip()
            notes = (request.form.get("notes") or "").strip()
            step_idx = request.form.get("step_index")
            step_index = int(step_idx) if step_idx and step_idx.isdigit() else None

            rec, err = create_validation_record(
                path_id=path_id,
                step_index=step_index,
                target_host=target_host,
                analyst=current_user.username,
                test_performed=test_performed,
                notes=notes,
            )
            if err:
                error = err
            else:
                message = f"Validation attempt successfully initiated (ID: {rec['validation_id']})."
        elif action == "update":
            vid = (request.form.get("validation_id") or "").strip()
            result = (request.form.get("result") or "").strip()
            ev_ref = (request.form.get("evidence_reference") or "").strip()
            obtained = (request.form.get("obtained_access") or "").strip()
            fail_reason = (request.form.get("failure_reason") or "").strip()
            notes = (request.form.get("notes") or "").strip()

            rec, err = update_validation_record(
                vid,
                result=result or None,
                evidence_reference=ev_ref or None,
                obtained_access=obtained or None,
                failure_reason=fail_reason or None,
                notes=notes or None,
                analyst=current_user.username,
            )
            if err:
                error = err
            else:
                message = f"Validation record {vid} updated."

    records = get_validation_records()
    summary = get_validation_summary()
    paths_data = build_stage3_paths()
    paths = paths_data.get("paths", [])

    return render_template(
        "dashboard/validation_evidence.html",
        records=records,
        summary=summary,
        paths=paths,
        message=message,
        error=error,
        can_edit=can_edit,
    )


# --------------------------------------------------------------------------- Evidence Management
@stage3_dashboard_bp.route("/evidence")
@require_password_changed
def evidence():
    from .evidence_service import verify_evidence_integrity
    findings = generate_findings()
    paths = build_stage3_paths().get("paths", [])
    val_records = get_validation_records()
    evidence_records = build_evidence_records(findings, paths, val_records)
    summary = get_evidence_summary(evidence_records)
    integrity_summary = verify_evidence_integrity(evidence_records)

    type_filter = request.args.get("type", "").strip()
    conf_filter = request.args.get("confidence", "").strip()

    filtered = evidence_records
    if type_filter:
        filtered = [e for e in filtered if e.get("evidence_type") == type_filter]
    if conf_filter:
        filtered = [e for e in filtered if e.get("confidence") == conf_filter]

    return render_template(
        "dashboard/evidence_management.html",
        evidence_records=filtered,
        total_records=len(evidence_records),
        summary=summary,
        integrity_summary=integrity_summary,
        active_type=type_filter,
        active_conf=conf_filter,
    )


# --------------------------------------------------------------------------- Reports
@stage3_dashboard_bp.route("/reports", methods=["GET", "POST"])
@require_password_changed
def reports():
    from ..file_security import validate_report_id
    from ..reporting import generate_pdf_report, list_pdf_reports, list_report_profiles
    message = ""
    error = ""
    if request.method == "POST":
        action = request.form.get("action", "")
        if action in ("generate", "generate_pdf"):
            if not current_user.is_admin:
                abort(403)
            try:
                if action == "generate_pdf":
                    profile_id = request.form.get("profile_id", "comprehensive_technical").strip() or "comprehensive_technical"
                    pdf_res = generate_pdf_report(
                        profile_id=profile_id,
                        analyst=current_user.username,
                    )
                    art = pdf_res["artifact"]
                    message = (
                        f"Enterprise PDF report generated: {art['report_id']} "
                        f"({art['page_count']} pages, SHA-256 {art['sha256'][:12]}, QA={'PASS' if art['qa_passed'] else 'WARN'})"
                    )
                else:
                    findings = generate_findings()
                    paths = build_stage3_paths().get("paths", [])
                    stats = get_graph_stats()
                    val_records = get_validation_records()
                    ev_records = build_evidence_records(findings, paths, val_records)
                    attack_mappings = get_all_mappings()

                    rpt = generate_report(
                        findings=findings,
                        paths=paths,
                        graph_stats=stats,
                        validation_records=val_records,
                        evidence_records=ev_records,
                        attack_mappings=attack_mappings,
                        analyst=current_user.username,
                    )
                    message = f"Report successfully generated and saved: {rpt['report_id']}"
            except Exception as exc:
                log.error("Report generation failed: %s", exc, exc_info=True)
                error = f"Report generation failed: {exc}"

    report_id = request.args.get("report_id", "").strip()
    view_report = None
    if report_id:
        if not validate_report_id(report_id):
            error = "Invalid report identifier requested."
        else:
            view_report = get_report(report_id)

    available_reports = list_reports()
    pdf_reports = list_pdf_reports()
    pdf_profiles = list_report_profiles()

    # Summary metrics for quick view
    findings_sum = get_findings_summary()
    paths_data = build_stage3_paths()
    paths = paths_data.get("paths", [])
    priority_sum = get_prioritization_summary(paths)
    val_sum = get_validation_summary()

    return render_template(
        "dashboard/reports.html",
        reports=available_reports,
        pdf_reports=pdf_reports,
        pdf_profiles=pdf_profiles,
        current_report=view_report,
        message=message,
        error=error,
        findings_sum=findings_sum,
        priority_sum=priority_sum,
        val_sum=val_sum,
    )


# --------------------------------------------------------------------------- Active Directory Inventory
@stage3_dashboard_bp.route("/inventory")
@require_password_changed
def inventory():
    from ..inventory_service import get_ad_inventory
    inv = get_ad_inventory()
    active_tab = request.args.get("tab", "all").lower()
    if active_tab not in ("all", "users", "computers", "groups"):
        active_tab = "all"
    return render_template(
        "dashboard/inventory.html",
        users=inv["users"],
        computers=inv["computers"],
        groups=inv["groups"],
        summary=inv["summary"],
        active_tab=active_tab,
    )


# --------------------------------------------------------------------------- Module 8: Vulnerability Management
@stage3_dashboard_bp.route("/vulnerability-mgmt")
@require_password_changed
def vulnerability_mgmt():
    from ..vulnerability_engine import get_vulnerability_overview
    vuln_data = get_vulnerability_overview()
    return render_template(
        "dashboard/vulnerability_management.html",
        vuln_data=vuln_data,
    )


# --------------------------------------------------------------------------- Module 9: Detection Engineering
@stage3_dashboard_bp.route("/detection")
@require_password_changed
def detection_engineering():
    from ..detection_engine import list_detections, get_detection_summary
    tech_filter = request.args.get("technique")
    sev_filter = request.args.get("severity")
    detections = list_detections(tech_filter, sev_filter)
    summary = get_detection_summary()
    return render_template(
        "dashboard/detection_engineering.html",
        detections=detections,
        summary=summary,
        selected_tech=tech_filter or "",
        selected_sev=sev_filter or "",
    )


# --------------------------------------------------------------------------- Module 10: Remediation Center
@stage3_dashboard_bp.route("/remediation", methods=["GET", "POST"])
@require_password_changed
def remediation_center():
    from ..remediation_engine import list_remediation_actions, simulate_remediations, get_ranked_remediations
    actions = list_remediation_actions()
    ranked = get_ranked_remediations()

    sim_result = None
    selected_ids = []

    if request.method == "POST":
        selected_ids = request.form.getlist("action_ids")
        if selected_ids:
            sim_result = simulate_remediations(selected_ids)

    return render_template(
        "dashboard/remediation_center.html",
        actions=actions,
        ranked=ranked,
        sim_result=sim_result,
        selected_ids=selected_ids,
    )


# --------------------------------------------------------------------------- Module 11: Historical Analysis
@stage3_dashboard_bp.route("/historical", methods=["GET", "POST"])
@require_password_changed
def historical_analysis():
    from ..historical_engine import list_snapshots, compare_snapshots, get_timeline, capture_snapshot
    message = ""
    error = ""
    comparison = None

    if request.method == "POST":
        action = request.form.get("action", "compare")
        if action == "capture":
            if not _is_analyst_or_admin():
                abort(403)
            snap_name = (request.form.get("snapshot_name") or "").strip() or "Point-in-Time AD Assessment Snapshot"
            snap = capture_snapshot(name=snap_name, created_by=current_user.username)
            message = f"Captured authoritative snapshot {snap['id']} ({snap['snapshot_hash'][:12]})."
        else:
            snap_a = (request.form.get("snap_a") or "").strip()
            snap_b = (request.form.get("snap_b") or "").strip()
            if not snap_a or not snap_b:
                error = "Select both a baseline snapshot and an evaluation snapshot."
            else:
                comparison = compare_snapshots(snap_a, snap_b)
                if comparison.get("status") != "compared":
                    error = comparison.get("error", "Unable to compare selected snapshots.")

    snapshots = list_snapshots()
    timeline = get_timeline()
    return render_template(
        "dashboard/historical_analysis.html",
        snapshots=snapshots,
        timeline=timeline,
        comparison=comparison,
        message=message,
        error=error,
    )


# --------------------------------------------------------------------------- Module 12: Investigation Center
@stage3_dashboard_bp.route("/investigation", methods=["GET", "POST"])
@require_password_changed
def investigation_center():
    from ..investigation_engine import (
        list_investigations,
        create_investigation,
        assign_investigation,
        update_investigation_status,
        reopen_investigation,
        add_note_to_investigation,
        attach_evidence_to_investigation,
        link_findings_and_paths,
    )
    message = ""
    error = ""

    if request.method == "POST":
        if not _is_analyst_or_admin():
            abort(403)
        action = request.form.get("action", "create")
        analyst_name = getattr(current_user, "username", "analyst")

        if action == "create":
            title = request.form.get("title", "").strip()
            subj_type = request.form.get("subject_type", "Identity").strip()
            subj_id = request.form.get("subject_id", "").strip()
            priority = request.form.get("priority", "High").strip()
            note = request.form.get("initial_note", "").strip()
            assignee = request.form.get("assigned_analyst", "").strip() or analyst_name
            if title and subj_id:
                new_case = create_investigation(
                    title=title,
                    subject_type=subj_type,
                    subject_id=subj_id,
                    priority=priority,
                    analyst=analyst_name,
                    initial_note=note,
                    assigned_analyst=assignee,
                )
                message = f"Investigation case {new_case['id']} initiated successfully."
            else:
                error = "Title and Subject identifier are required."
        elif action == "note":
            cid = request.form.get("case_id", "").strip()
            text = request.form.get("note_text", "").strip()
            if add_note_to_investigation(cid, text, analyst=analyst_name):
                message = f"Note appended to {cid}."
            else:
                error = "Unable to add note to investigation."
        elif action == "status":
            cid = request.form.get("case_id", "").strip()
            new_status = request.form.get("status", "").strip()
            reason = request.form.get("reason", "").strip()
            if update_investigation_status(cid, new_status, analyst=analyst_name, reason=reason):
                message = f"Case {cid} status updated to {new_status}."
            else:
                error = "Unable to update case status."
        elif action == "reopen":
            cid = request.form.get("case_id", "").strip()
            reason = request.form.get("reason", "").strip()
            if reopen_investigation(cid, reason=reason, analyst=analyst_name):
                message = f"Case {cid} reopened."
            else:
                error = "Unable to reopen investigation case."
        elif action == "assign":
            cid = request.form.get("case_id", "").strip()
            assignee = request.form.get("assignee", "").strip()
            if assign_investigation(cid, assignee, analyst=analyst_name):
                message = f"Case {cid} assigned to {assignee}."
            else:
                error = "Unable to assign case."
        elif action == "attach_evidence":
            cid = request.form.get("case_id", "").strip()
            ev_id = request.form.get("evidence_id", "").strip()
            src_file = request.form.get("source_file", "").strip()
            note = request.form.get("evidence_note", "").strip()
            try:
                att = attach_evidence_to_investigation(cid, ev_id, source_file=src_file, note=note, analyst=analyst_name)
                if att:
                    message = f"Verified evidence {att['evidence_id']} attached to {cid}."
                else:
                    error = "Case not found for evidence attachment."
            except ValueError as exc:
                error = str(exc)
        elif action == "link_artifacts":
            cid = request.form.get("case_id", "").strip()
            fids = [x.strip() for x in request.form.get("finding_ids", "").split(",") if x.strip()]
            pids = [x.strip() for x in request.form.get("path_ids", "").split(",") if x.strip()]
            if link_findings_and_paths(cid, finding_ids=fids, path_ids=pids, analyst=analyst_name):
                message = f"Artifacts linked to {cid}."
            else:
                error = "Unable to link artifacts to case."

    cases = list_investigations()
    return render_template(
        "dashboard/investigation_center.html",
        cases=cases,
        message=message,
        error=error,
    )


# --------------------------------------------------------------------------- Module 13: Compliance Dashboard
@stage3_dashboard_bp.route("/compliance")
@require_password_changed
def compliance_dashboard():
    from ..compliance_engine import get_compliance_overview
    compliance_data = get_compliance_overview()
    active_fw = request.args.get("framework", "CIS Windows Server")
    return render_template(
        "dashboard/compliance_dashboard.html",
        compliance=compliance_data,
        active_framework=active_fw,
    )


