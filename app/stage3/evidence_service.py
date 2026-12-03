"""CyberSight V3 — Stage 3 Module 7: Cryptographic Evidence Chain & Provenance Management.

Provides end-to-end traceability linking raw/normalized dataset artifacts -> findings
-> graph entities -> candidate attack paths -> validation outcomes, with real on-disk
file verification, live SHA-256 digests, byte sizes, normalization timestamps, and
tamper-evident manifest verification.

Strict Integrity Policy:
- A file path reference alone is NEVER treated as proof of integrity.
- Every referenced source file is verified safely on disk inside CyberSight_V3 via
  `file_security.resolve_project_evidence_file` and hashed via SHA-256.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..file_security import (
    compute_sha256,
    resolve_project_evidence_file,
    safe_resolve_contained_file,
)

log = logging.getLogger("cybersight.stage3.evidence_service")

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_EVIDENCE_DIR = _PROJECT_ROOT / "data" / "evidence"


def _get_evidence_dir() -> Path:
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg = current_app.config.get("EVIDENCE_DIR")
            if cfg:
                return Path(cfg).resolve()
    except Exception:
        pass
    env_dir = os.environ.get("CYBERSIGHT_EVIDENCE_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return _DEFAULT_EVIDENCE_DIR.resolve()


def _eid(*parts: Any) -> str:
    raw = "|".join(str(p) for p in parts)
    return "EV-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


def _inspect_source_artifact(source_file: Optional[str], cache: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Verify source artifact existence, real byte size, SHA-256 digest, and timestamp."""
    sf = str(source_file or "").strip()
    if not sf:
        return {
            "exists_on_disk": False,
            "sha256": None,
            "byte_size": None,
            "file_mtime": None,
            "integrity_status": "missing_reference",
        }
    if sf in cache:
        return cache[sf]

    resolved = resolve_project_evidence_file(sf)
    if resolved is None:
        # Handle directory reference cleanly (e.g. unified_graph_validation2/)
        norm_rel = sf.replace("\\", "/").strip("/")
        top = norm_rel.split("/")[0] if norm_rel else ""
        dir_candidate = (_PROJECT_ROOT / norm_rel).resolve() if top in {"processed", "unified_graph_validation2", "data", "output"} else None
        if dir_candidate and dir_candidate.is_dir():
            files = sorted([p for p in dir_candidate.iterdir() if p.is_file()])
            composite = hashlib.sha256()
            total_size = 0
            latest_mtime = 0.0
            for fp in files:
                total_size += fp.stat().st_size
                latest_mtime = max(latest_mtime, fp.stat().st_mtime)
                composite.update(f"{fp.name}:{compute_sha256(fp)}|".encode("utf-8"))
            info = {
                "exists_on_disk": bool(files),
                "sha256": composite.hexdigest() if files else None,
                "byte_size": total_size,
                "file_mtime": datetime.fromtimestamp(latest_mtime, tz=timezone.utc).isoformat() if latest_mtime else None,
                "integrity_status": "verified" if files else "missing",
            }
            cache[sf] = info
            return info

        info = {
            "exists_on_disk": False,
            "sha256": None,
            "byte_size": None,
            "file_mtime": None,
            "integrity_status": "missing" if top in {"processed", "unified_graph_validation2", "data", "output"} else "unverified_path",
        }
        cache[sf] = info
        return info

    stat = resolved.stat()
    info = {
        "exists_on_disk": True,
        "sha256": compute_sha256(resolved),
        "byte_size": stat.st_size,
        "file_mtime": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        "integrity_status": "verified",
    }
    cache[sf] = info
    return info


def _lookup_dataset_timestamps() -> Dict[str, str]:
    """Read authoritative collection/normalization timestamps from metadata files if present."""
    ts_map: Dict[str, str] = {}
    for candidate in (
        _PROJECT_ROOT / "unified_graph_validation2" / "graph_metadata.json",
        _PROJECT_ROOT / "processed" / "normalized" / "normalization_report.json",
    ):
        if candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                ts = data.get("generated_at") or data.get("normalization_timestamp") or data.get("timestamp") or data.get("created_at")
                if ts:
                    ts_map[str(candidate.parent.name)] = str(ts)
            except Exception:
                pass
    return ts_map


def build_evidence_records(
    findings: List[dict],
    paths: List[dict],
    validation_records: Optional[List[dict]] = None,
) -> List[dict]:
    """Assemble full evidence-chain records with live on-disk hashes and lineage links."""
    records: List[dict] = []
    seen_ids: set[str] = set()
    artifact_cache: Dict[str, Dict[str, Any]] = {}
    ts_meta = _lookup_dataset_timestamps()
    default_norm_ts = (
        ts_meta.get("normalized")
        or ts_meta.get("unified_graph_validation2")
        or ts_meta.get("normalized_supplemental")
    )

    # Index validation records by path_id and finding_id for reverse linkage
    validations_by_path: Dict[str, List[str]] = {}
    for val in (validation_records or []):
        vid = val.get("validation_id")
        pid = val.get("path_id") or val.get("related_path_id")
        if vid and pid:
            validations_by_path.setdefault(str(pid), []).append(str(vid))

    # 1. Findings evidence records
    for f in findings:
        fid = f.get("finding_id", "")
        linked_paths = [
            p["stable_path_id"] for p in paths
            if fid in (p.get("finding_ids") or [])
        ]
        linked_validations = sorted({
            vid for pid in linked_paths for vid in validations_by_path.get(pid, [])
        })
        for src in (f.get("evidence_source") or []):
            sf = src.get("source_file", "unknown")
            srid = src.get("source_record_id")
            eid = _eid("finding", fid, sf, srid)
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
            art = _inspect_source_artifact(sf, artifact_cache)
            ts = src.get("timestamp") or default_norm_ts or art.get("file_mtime") or "Unavailable"
            records.append({
                "evidence_id": eid,
                "evidence_type": "configuration_observation",
                "source_file": sf,
                "source_record_id": srid,
                "affected_entity": f.get("affected_host", "Unknown"),
                "relationship_state": src.get("relationship_state", "observed_configuration"),
                "confidence": f.get("confidence", "potential"),
                "description": f.get("title", ""),
                "timestamp": ts,
                "exists_on_disk": art["exists_on_disk"],
                "sha256": art["sha256"],
                "byte_size": art["byte_size"],
                "integrity_status": art["integrity_status"],
                "related_finding_ids": [fid] if fid else [],
                "related_attack_path_ids": linked_paths,
                "related_validation_ids": linked_validations,
            })

    # 2. Path step graph-relationship evidence records
    for p in paths:
        pid = p.get("stable_path_id", "")
        linked_vals = validations_by_path.get(pid, [])
        for step in p.get("steps", []):
            from_lbl = (step.get("from") or {}).get("label", "")
            to_lbl = (step.get("to") or {}).get("label", "")
            for rel in step.get("relationships", []):
                edge_id = rel.get("edge_id", "")
                etype = rel.get("edge_type", "")
                rstate = rel.get("relationship_state", "unknown")
                srid = rel.get("source_record_id")
                eid = _eid("edge", edge_id, etype)
                if eid in seen_ids:
                    # Append additional path linkage if already registered
                    for existing in records:
                        if existing["evidence_id"] == eid:
                            if pid and pid not in existing["related_attack_path_ids"]:
                                existing["related_attack_path_ids"].append(pid)
                            for vid in linked_vals:
                                if vid not in existing["related_validation_ids"]:
                                    existing["related_validation_ids"].append(vid)
                    continue
                seen_ids.add(eid)
                sf = "unified_graph_validation2/"
                art = _inspect_source_artifact(sf, artifact_cache)
                ts = ts_meta.get("unified_graph_validation2") or art.get("file_mtime") or "Unavailable"
                records.append({
                    "evidence_id": eid,
                    "evidence_type": "graph_relationship",
                    "source_file": sf,
                    "source_record_id": srid or edge_id,
                    "affected_entity": f"{from_lbl} -> {to_lbl}",
                    "relationship_state": rstate,
                    "confidence": "confirmed" if etype == "MemberOf" else "potential",
                    "description": f"{etype}: {from_lbl} -> {to_lbl}",
                    "timestamp": ts,
                    "exists_on_disk": art["exists_on_disk"],
                    "sha256": art["sha256"],
                    "byte_size": art["byte_size"],
                    "integrity_status": art["integrity_status"],
                    "related_finding_ids": p.get("finding_ids", []),
                    "related_attack_path_ids": [pid] if pid else [],
                    "related_validation_ids": list(linked_vals),
                })

    # 3. Validation result records
    for val in (validation_records or []):
        vid = val.get("validation_id", "")
        eid = _eid("validation", vid)
        if eid in seen_ids:
            continue
        seen_ids.add(eid)
        sf = "data/stage3/validation_records.json"
        art = _inspect_source_artifact(sf, artifact_cache)
        records.append({
            "evidence_id": eid,
            "evidence_type": "validation_result",
            "source_file": sf,
            "source_record_id": vid,
            "affected_entity": val.get("target_host", "Unknown"),
            "relationship_state": val.get("result_status", "not_validated"),
            "confidence": "confirmed" if val.get("validation_state") == "completed" else "unverified",
            "description": val.get("test_performed", ""),
            "timestamp": val.get("completed_at") or val.get("created_at") or art.get("file_mtime") or "Unavailable",
            "exists_on_disk": art["exists_on_disk"],
            "sha256": art["sha256"],
            "byte_size": art["byte_size"],
            "integrity_status": art["integrity_status"],
            "related_finding_ids": [],
            "related_attack_path_ids": [val["path_id"]] if val.get("path_id") else [],
            "related_validation_ids": [vid] if vid else [],
        })

    return records


def get_evidence_summary(records: List[dict]) -> dict:
    """Return summary breakdown of evidence records including integrity status."""
    by_type: dict[str, int] = {}
    by_conf: dict[str, int] = {}
    by_integrity: dict[str, int] = {"verified": 0, "missing": 0, "unverified_path": 0, "missing_reference": 0}
    unique_files: set[str] = set()

    for r in records:
        et = r.get("evidence_type", "unknown")
        cf = r.get("confidence", "unknown")
        ig = r.get("integrity_status", "missing")
        by_type[et] = by_type.get(et, 0) + 1
        by_conf[cf] = by_conf.get(cf, 0) + 1
        by_integrity[ig] = by_integrity.get(ig, 0) + 1
        if r.get("source_file"):
            unique_files.add(str(r["source_file"]))

    return {
        "total": len(records),
        "unique_source_files": len(unique_files),
        "verified_on_disk": by_integrity.get("verified", 0),
        "missing_or_unverified": len(records) - by_integrity.get("verified", 0),
        "by_type": by_type,
        "by_confidence": by_conf,
        "by_integrity": by_integrity,
    }


def build_evidence_manifest(records: List[dict], generated_by: str = "system") -> Dict[str, Any]:
    """Create a cryptographic manifest summarizing verified evidence source files."""
    files_index: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        sf = str(rec.get("source_file") or "")
        if not sf or sf in files_index:
            continue
        files_index[sf] = {
            "source_file": sf,
            "exists_on_disk": bool(rec.get("exists_on_disk")),
            "sha256": rec.get("sha256"),
            "byte_size": rec.get("byte_size"),
            "file_mtime": rec.get("timestamp"),
            "integrity_status": rec.get("integrity_status"),
        }

    ordered_files = [files_index[k] for k in sorted(files_index.keys())]
    chain_raw = json.dumps(ordered_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "manifest_version": "CyberSight-Evidence-Manifest-v3",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": generated_by,
        "total_records": len(records),
        "source_artifacts_count": len(ordered_files),
        "files": ordered_files,
        "manifest_sha256": hashlib.sha256(chain_raw).hexdigest(),
    }


def save_evidence_manifest(manifest: Dict[str, Any]) -> Path:
    """Persist tamper-evident evidence manifest safely inside configured evidence dir."""
    ev_dir = _get_evidence_dir()
    ev_dir.mkdir(parents=True, exist_ok=True)
    target = safe_resolve_contained_file(ev_dir, "evidence_manifest.json", allowed_extensions=frozenset({".json"}))
    tmp = target.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
    os.replace(tmp, target)
    return target


def verify_evidence_integrity(records: Optional[List[dict]] = None) -> Dict[str, Any]:
    """Verify current on-disk source artifacts against saved manifest (or live hashes)."""
    ev_dir = _get_evidence_dir()
    manifest_path = ev_dir / "evidence_manifest.json"
    saved_files: Dict[str, str] = {}
    if manifest_path.is_file():
        try:
            saved = json.loads(manifest_path.read_text(encoding="utf-8"))
            for f in saved.get("files", []):
                if f.get("source_file") and f.get("sha256"):
                    saved_files[f["source_file"]] = f["sha256"]
        except Exception as exc:
            log.warning("Unable to read saved evidence manifest: %s", exc)

    if records is None:
        from .findings_engine import generate_findings
        from .path_engine import build_stage3_paths
        from .validation_store import get_validation_records
        records = build_evidence_records(
            generate_findings(),
            build_stage3_paths().get("paths", []),
            get_validation_records(),
        )

    current_manifest = build_evidence_manifest(records)
    tampered: List[str] = []
    missing: List[str] = []
    verified: List[str] = []

    for fentry in current_manifest["files"]:
        sf = fentry["source_file"]
        if not fentry["exists_on_disk"]:
            missing.append(sf)
        elif sf in saved_files and saved_files[sf] != fentry["sha256"]:
            tampered.append(sf)
        else:
            verified.append(sf)

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "manifest_present": manifest_path.is_file(),
        "manifest_sha256": current_manifest["manifest_sha256"],
        "verified_count": len(verified),
        "missing_count": len(missing),
        "modified_count": len(tampered),
        "missing_files": missing,
        "modified_files": tampered,
        "integrity_passed": len(tampered) == 0 and len(missing) == 0,
    }


def export_evidence_package(records: List[dict], actor: str = "system") -> Dict[str, Any]:
    """Return exportable evidence lineage & cryptographic manifest bundle."""
    manifest = build_evidence_manifest(records, generated_by=actor)
    summary = get_evidence_summary(records)
    payload = {
        "platform": "CyberSight V3 — Evidence Provenance Export",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "exported_by": actor,
        "summary": summary,
        "manifest": manifest,
        "records": records,
    }
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    payload["bundle_sha256"] = hashlib.sha256(raw).hexdigest()
    return payload
