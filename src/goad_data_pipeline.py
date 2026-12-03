#!/usr/bin/env python3
"""
GOAD-Mini supplemental data importer and normalizer.

This script deliberately does NOT replace src/normalize_data.py.
It imports raw files that were stored in the ZIP's separate top-level raw\\... paths,
then normalizes those supplemental sources into processed/normalized_supplemental/.

Safety:
- Existing raw files are never overwritten or deleted.
- Existing project raw/ files are read-only.
- Imported files are copied to raw_supplemental/ only when absent from raw/.
- Conflicting same-path files are preserved under processed/source_import_conflicts/.
- Normalized outputs retain source_file/source_row and raw attributes.
- No exploitability, MITRE mapping, CVSS, or risk score is invented.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET

SECRET_KEYS = ("password", "passwd", "pwd", "hash", "secret", "ticket", "privatekey", "keytab")
BENIGN_SECRET_KEY_HINTS = ("lastset", "neverexpires", "expired", "policy", "lockout",
                           "complexity", "history", "passwordage", "pwdlastset", "minpwd", "maxpwd")
DOMAIN = "sevenkingdoms.local"

def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def safe_rel(name: str):
    # ZIPs created on Windows may use backslashes as path separators.
    name = name.replace("\\", "/").lstrip("./")
    if name.endswith("/") or not name:
        return None
    parts = PurePosixPath(name).parts
    if ".." in parts or PurePosixPath(name).is_absolute():
        return None
    if parts[:2] == ("GOAD_Data_Collection", "raw"):
        parts = parts[2:]
    elif parts[:1] == ("raw",):
        parts = parts[1:]
    else:
        return None
    if not parts:
        return None
    return Path(*parts)

def import_from_zip(zip_path: Path, project_root: Path):
    """Import only supplemental raw files; never overwrite project raw."""
    raw_root = project_root / "raw"
    supplemental = project_root / "raw_supplemental"
    conflicts = project_root / "processed" / "source_import_conflicts"
    report = {
        "archive": str(zip_path),
        "created_utc": utc_now(),
        "imported": [],
        "already_present_identical": [],
        "conflicts": [],
        "ignored": [],
    }
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            rel = safe_rel(info.filename)
            if rel is None or info.is_dir():
                continue
            # Skip path-only directory entries written with Windows separators.
            if info.filename.endswith(("\\", "/")):
                continue
            data = zf.read(info)
            dest_raw = raw_root / rel
            dest_sup = supplemental / rel
            if dest_raw.is_file():
                if sha256(dest_raw.read_bytes()) == sha256(data):
                    report["already_present_identical"].append(str(rel))
                    continue
                # Do not replace or silently choose between different same-path evidence.
                conflict_path = conflicts / rel
                conflict_path.parent.mkdir(parents=True, exist_ok=True)
                conflict_path = conflict_path.with_name(conflict_path.name + "." + sha256(data)[:10] + ".incoming")
                conflict_path.write_bytes(data)
                report["conflicts"].append({
                    "relative_path": str(rel),
                    "existing_sha256": sha256(dest_raw.read_bytes()),
                    "incoming_sha256": sha256(data),
                    "incoming_saved_as": str(conflict_path.relative_to(project_root)),
                })
                continue
            if dest_sup.is_file():
                if sha256(dest_sup.read_bytes()) == sha256(data):
                    report["already_present_identical"].append(str(rel))
                    continue
                report["conflicts"].append({
                    "relative_path": str(rel),
                    "existing_supplemental_sha256": sha256(dest_sup.read_bytes()),
                    "incoming_sha256": sha256(data),
                    "note": "supplemental destination already contains different content; not overwritten",
                })
                continue
            dest_sup.parent.mkdir(parents=True, exist_ok=True)
            dest_sup.write_bytes(data)
            report["imported"].append({
                "relative_path": str(rel),
                "size_bytes": len(data),
                "sha256": sha256(data),
            })
    out = project_root / "processed" / "source_import_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Imported: {len(report['imported'])}")
    print(f"Already present and identical: {len(report['already_present_identical'])}")
    print(f"Conflicts preserved separately: {len(report['conflicts'])}")
    print(f"Report: {out}")
    return report

def decode_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    # Some exported UTF-16 files have a BOM represented in a way that should still be
    # handled by utf-16; detect alternating NUL bytes when the BOM is absent.
    if len(raw) > 4 and raw.count(b"\x00") > len(raw) // 5:
        try:
            return raw.decode("utf-16-le", errors="replace")
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8-sig", errors="replace")

def load_json(path: Path):
    text = decode_text(path)
    if not text.strip():
        return None
    data = json.loads(text)
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        return data["data"]
    if isinstance(data, dict) and isinstance(data.get("value"), list):
        return data["value"]
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return [{"value": data}]

def load_csv(path: Path):
    text = decode_text(path)
    if not text.strip():
        return []
    return list(csv.DictReader(io.StringIO(text)))

def clean(v):
    if isinstance(v, dict):
        return {str(k): clean(x) for k, x in v.items()}
    if isinstance(v, list):
        return [clean(x) for x in v]
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return None
        if s.lower() in ("true", "false"):
            return s.lower() == "true"
        return s
    return v

def redact(v, key=""):
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            compact = re.sub(r"[^a-z]", "", str(k).lower())
            benign = any(h in compact for h in BENIGN_SECRET_KEY_HINTS)
            secret = any(h in compact for h in SECRET_KEYS) and not benign
            if secret and x not in (None, "", [], {}):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(x, str(k))
        return out
    if isinstance(v, list):
        return [redact(x, key) for x in v]
    if isinstance(v, str) and (re.search(r"\$krb5(tgs|asrep|tgt|pa)\$", v, re.I)
                               or re.fullmatch(r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", v.strip())):
        return "[REDACTED]"
    return clean(v)

def find_sid(v):
    if isinstance(v, str) and re.match(r"^S-\d-\d+(?:-\d+)+$", v.strip(), re.I):
        return v.strip().upper()
    if isinstance(v, dict):
        # Prefer the most deeply serialized Value field.
        for k, x in v.items():
            if str(k).lower() == "value":
                got = find_sid(x)
                if got:
                    return got
        for x in v.values():
            got = find_sid(x)
            if got:
                return got
    if isinstance(v, list):
        for x in v:
            got = find_sid(x)
            if got:
                return got
    return None

def find_guid(v):
    if isinstance(v, str) and re.fullmatch(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?", v.strip()):
        return v.strip().strip("{}").lower()
    if isinstance(v, dict):
        for k in ("value", "Guid", "guid"):
            if k in v:
                got = find_guid(v[k])
                if got:
                    return got
        for x in v.values():
            got = find_guid(x)
            if got:
                return got
    return None

def parse_key_value_text(text: str):
    sections = {}
    section = "_global"
    sections[section] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            sections.setdefault(section, {})
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            sections.setdefault(section, {})[k.strip()] = v.strip().strip('"')
    return {k: v for k, v in sections.items() if v}

def parse_registry_text(text: str):
    rows = []
    rx = re.compile(r"^\s{2}(.+?)\s+REG_([A-Z0-9_]+)\s*=\s*(.*)$")
    for line in text.splitlines():
        m = rx.match(line)
        if m:
            rows.append({"name": m.group(1).strip(), "registry_type": m.group(2), "value": m.group(3).strip()})
    return rows

def parse_xml(path: Path):
    root = ET.parse(path).getroot()
    def local(tag):
        return tag.split("}", 1)[-1].split(":")[-1]
    fields = {}
    for el in root.iter():
        txt = (el.text or "").strip()
        if txt:
            key = local(el.tag)
            fields.setdefault(key, []).append(txt)
    guid = next((v for k, vals in fields.items() if k.lower() in ("identifier", "gpoid") for v in vals), None)
    name = next((v for k, vals in fields.items() if k.lower() == "name" for v in vals), None)
    return {"root_tag": local(root.tag), "gpo_guid": find_guid(guid), "gpo_name": name,
            "element_values": fields, "xml_sha256": sha256(path.read_bytes())}

def stable_id(prefix, value):
    return prefix + ":" + str(value).strip().casefold()

def make_record(kind, source_file, row, raw_data, normalized_data=None, entity_id=None, quality=None):
    parts = Path(source_file).parts
    category = parts[1] if len(parts) > 1 and parts[0] == "raw_supplemental" else (parts[0] if parts else "unknown")
    return {
        "record_id": sha256(f"{source_file}|{row}|{kind}".encode())[:20],
        "record_type": kind,
        "entity_id": entity_id,
        "source_file": source_file,
        "source_row": row,
        "source_category": category,
        "normalization_timestamp": utc_now(),
        "data_quality_notes": quality or [],
        "normalized": redact(normalized_data if normalized_data is not None else raw_data),
        "attributes": redact(raw_data),
    }

def write_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

def normalize_supplemental(project_root: Path):
    src = project_root / "raw_supplemental"
    out = project_root / "processed" / "normalized_supplemental"
    if not src.exists():
        raise SystemExit(f"{src} does not exist. Run the import command first.")
    records = defaultdict(list)
    edges = []
    nodes = []
    inventory = []
    quality = []
    now = utc_now()

    # Reuse canonical IDs emitted by the core normalizer so supplemental edges
    # connect to the same user/group/computer/GPO/OU nodes.
    core_by_sid, core_by_dn, core_by_guid, core_by_name = {}, {}, {}, {}
    core_dir = project_root / "processed" / "normalized"
    for relfile in ("users/users.json", "groups/groups.json", "computers/computers.json",
                    "gpo/gpos.json", "ous/ous.json"):
        cp = core_dir / relfile
        if not cp.exists():
            continue
        try:
            core_rows = json.loads(cp.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        if not isinstance(core_rows, list):
            continue
        for cr in core_rows:
            oid = cr.get("object_id")
            if not oid:
                continue
            for field, index in (("sid", core_by_sid), ("distinguished_name", core_by_dn),
                                 ("guid", core_by_guid), ("object_guid", core_by_guid)):
                val = cr.get(field)
                if val:
                    index[str(val).strip().casefold()] = oid
            for field in ("sam_account_name", "name", "user_principal_name", "dns_hostname"):
                val = cr.get(field)
                if val:
                    core_by_name[str(val).strip().casefold()] = oid
                    core_by_name[str(val).strip().casefold().rstrip("$")] = oid

    well_known_names = {
        "everyone": "S-1-1-0",
        "authenticated users": "S-1-5-11",
        "nt authority\\authenticated users": "S-1-5-11",
        "interactive": "S-1-5-4",
        "nt authority\\interactive": "S-1-5-4",
        "enterprise domain controllers": "S-1-5-9",
        "self": "S-1-5-10",
        "nt authority\\system": "S-1-5-18",
        "system": "S-1-5-18",
    }

    def resolve_principal(name=None, sid=None, dn=None):
        if sid:
            sid = str(sid).strip().upper()
            return core_by_sid.get(sid.casefold(), sid), "core_sid" if sid.casefold() in core_by_sid else "sid_reference"
        if dn:
            found = core_by_dn.get(str(dn).strip().casefold())
            if found:
                return found, "core_dn"
        if name:
            raw_name = str(name).strip()
            low = raw_name.casefold()
            if low in well_known_names:
                sid_value = well_known_names[low]
                return core_by_sid.get(sid_value.casefold(), sid_value), "well_known_sid"
            short = raw_name.split("\\", 1)[-1].strip()
            low_short = short.casefold()
            found = core_by_name.get(low_short) or core_by_name.get(low_short.rstrip("$"))
            if found:
                return found, "core_name"
            return stable_id("principal", raw_name), "unresolved_name"
        return None, "missing_identity"

    def add_principal_node(pid, name, resolution):
        if pid and resolution in ("well_known_sid", "sid_reference", "unresolved_name"):
            nodes.append({"node_id": pid,
                          "node_type": "well_known_principal" if resolution == "well_known_sid" else "principal_reference",
                          "name": name, "resolved_to_core": False,
                          "relationship_state": "observed_configuration"})

    def add_file(relpath, kind, transform=None, entity_fn=None, quality=None):
        p = src / relpath
        if not p.exists():
            return []
        suffix = p.suffix.lower()
        try:
            if suffix == ".json":
                rows = load_json(p)
            elif suffix == ".csv":
                rows = load_csv(p)
            elif suffix == ".xml":
                rows = [parse_xml(p)]
            elif suffix in (".txt", ".inf"):
                txt = decode_text(p)
                parsed = parse_key_value_text(txt)
                rows = [{"text": txt, "parsed": parsed, "text_sha256": sha256(p.read_bytes())}]
            else:
                inventory.append({"source_file": str(relpath), "status": "evidence_only",
                                  "size_bytes": p.stat().st_size, "sha256": sha256(p.read_bytes())})
                return []
        except Exception as e:
            inventory.append({"source_file": str(relpath), "status": "failed", "error": str(e)})
            return []
        if not rows:
            inventory.append({"source_file": str(relpath), "status": "empty", "rows": 0})
            return []
        output = []
        for i, raw in enumerate(rows, 1):
            raw = clean(raw)
            transformed = transform(raw) if transform else raw
            entity_id = entity_fn(raw) if entity_fn else None
            rec = make_record(kind, f"raw_supplemental/{relpath}", i, raw,
                              normalized_data=transformed, entity_id=entity_id, quality=quality)
            output.append(rec)
        records[kind].extend(output)
        inventory.append({"source_file": str(relpath), "status": "processed", "rows": len(rows),
                          "record_type": kind, "sha256": sha256(p.read_bytes())})
        return output

    # AD CS: full JSON is primary; CSV template export loses multi-value EKU fields.
    templates = add_file(
        Path("adcs/complete_template_configuration.json"), "adcs_certificate_template",
        transform=lambda r: {
            "name": r.get("Name"), "distinguished_name": r.get("DistinguishedName"),
            "display_name": r.get("displayName"),
            "subject_name_flags": r.get("msPKI-Certificate-Name-Flag"),
            "enrollment_flags": r.get("msPKI-Enrollment-Flag"),
            "private_key_flags": r.get("msPKI-Private-Key-Flag"),
            "ra_signature_count": r.get("msPKI-RA-Signature"),
            "extended_key_usage_oids": r.get("pKIExtendedKeyUsage"),
            "application_policy_oids": r.get("msPKI-Certificate-Application-Policy"),
            "certificate_policy_oids": r.get("msPKI-Certificate-Policy"),
            "ra_application_policy_oids": r.get("msPKI-RA-Application-Policies"),
            "schema_version": r.get("msPKI-Template-Schema-Version"),
            "minor_revision": r.get("msPKI-Template-Minor-Revision"),
        },
        entity_fn=lambda r: stable_id("dn", r.get("DistinguishedName") or r.get("Name", "unknown")))
    template_by_name = {}
    for rec in templates:
        a = rec["normalized"]
        name = a.get("name")
        if name:
            template_by_name[str(name).casefold()] = rec["entity_id"]
        nodes.append({"node_id": rec["entity_id"], "node_type": "cert_template", "name": name,
                      "source_record_id": rec["record_id"], "relationship_state": "observed_configuration"})

    cas = add_file(
        Path("adcs/enterprise_cas.csv"), "adcs_enterprise_ca",
        transform=lambda r: {"name": r.get("Name"), "distinguished_name": r.get("DistinguishedName"),
                             "dns_hostname": r.get("dNSHostName"),
                             "published_templates_raw": r.get("certificateTemplates")},
        entity_fn=lambda r: stable_id("dn", r.get("DistinguishedName") or r.get("Name", "unknown")))
    ca_id = cas[0]["entity_id"] if len(cas) == 1 else None
    for rec in cas:
        nodes.append({"node_id": rec["entity_id"], "node_type": "enterprise_ca",
                      "name": rec["normalized"].get("name"), "source_record_id": rec["record_id"],
                      "relationship_state": "observed_configuration"})

    published = add_file(Path("adcs/published_templates.csv"), "adcs_published_template")
    for rec in published:
        template_name = rec["normalized"].get("Template")
        tid = template_by_name.get(str(template_name).casefold()) if template_name else None
        if ca_id and tid:
            edges.append({"edge_id": sha256(f"{ca_id}|{tid}|publishes".encode())[:20],
                          "source_id": ca_id, "target_id": tid, "edge_type": "PublishesCertificateTemplate",
                          "relationship_state": "observed_configuration", "exploitability_assessed": False,
                          "source_record_id": rec["record_id"]})
        elif template_name:
            quality.append({"source_file": rec["source_file"], "template": template_name,
                            "issue": "published template name did not match a collected template"})

    def template_ace(r):
        return {"template_name": r.get("Template"), "target_dn": r.get("DistinguishedName"),
                "principal_name": r.get("Identity"), "rights": r.get("Rights"),
                "access_type": r.get("AccessType"), "object_type_guid": r.get("ObjectType"),
                "inherited_object_type_guid": r.get("InheritedObjectType"),
                "is_inherited": r.get("IsInherited"), "inheritance_type": r.get("InheritanceType")}
    tperms = add_file(Path("adcs/template_permissions.json"), "adcs_template_permission",
                      transform=template_ace)
    for rec in tperms:
        a = rec["normalized"]
        tid = stable_id("dn", a.get("target_dn")) if a.get("target_dn") else template_by_name.get(str(a.get("template_name","")).casefold())
        principal, resolution = resolve_principal(name=a.get("principal_name"))
        add_principal_node(principal, a.get("principal_name"), resolution)
        if tid and principal:
            edges.append({"edge_id": sha256(f"{principal}|{tid}|template_permission|{rec['record_id']}".encode())[:20],
                          "source_id": principal, "target_id": tid, "source_resolution": resolution,
                          "edge_type": "HasCertificateTemplatePermission",
                          "rights": a.get("rights"), "access_type": a.get("access_type"),
                          "is_inherited": a.get("is_inherited"),
                          "relationship_state": "observed_configuration",
                          "exploitability_assessed": False, "source_record_id": rec["record_id"]})

    def ca_ace(r):
        return {"ca_name": r.get("CA"), "principal_name": r.get("IdentityReference"),
                "rights": r.get("ActiveDirectoryRights"), "access_type": r.get("AccessControlType"),
                "object_type_guid": r.get("ObjectType"), "inherited_object_type_guid": r.get("InheritedObjectType"),
                "is_inherited": r.get("IsInherited"), "inheritance_type": r.get("InheritanceType")}
    cperms = add_file(Path("adcs/ca_security_permissions.csv"), "adcs_ca_permission", transform=ca_ace)
    for rec in cperms:
        a = rec["normalized"]
        principal, resolution = resolve_principal(name=a.get("principal_name"))
        add_principal_node(principal, a.get("principal_name"), resolution)
        if ca_id and principal:
            edges.append({"edge_id": sha256(f"{principal}|{ca_id}|ca_permission|{rec['record_id']}".encode())[:20],
                          "source_id": principal, "target_id": ca_id, "source_resolution": resolution,
                          "edge_type": "HasCertificateAuthorityPermission",
                          "rights": a.get("rights"), "access_type": a.get("access_type"),
                          "relationship_state": "observed_configuration", "exploitability_assessed": False,
                          "source_record_id": rec["record_id"]})

    add_file(Path("adcs/ca_service_status.csv"), "adcs_ca_service")
    add_file(Path("adcs/ca_configuration.txt"), "adcs_ca_configuration")
    add_file(Path("adcs/ca_registry_configuration.txt"), "adcs_ca_registry_configuration",
             transform=lambda r: {"parsed_registry_values": parse_registry_text(r.get("text", "")),
                                  "text_sha256": r.get("text_sha256")})

    # GPO links and permissions. JSON preserves nested Trustee SID; CSV replaces it with a .NET type name.
    def gpo_perm(r):
        trustee = r.get("Trustee") or {}
        return {"gpo_name": r.get("GPOName"), "gpo_guid": find_guid(r.get("GPOGuid")),
                "trustee_name": trustee.get("Name") if isinstance(trustee, dict) else trustee,
                "trustee_domain": trustee.get("Domain") if isinstance(trustee, dict) else None,
                "trustee_dn": trustee.get("DSPath") if isinstance(trustee, dict) else None,
                "trustee_sid": find_sid(trustee), "trustee_type": r.get("TrusteeType"),
                "permission_raw": r.get("Permission"), "inherited": r.get("Inherited")}
    gpo_perms = add_file(Path("gpo/gpo_permissions.json"), "gpo_permission", transform=gpo_perm)
    for rec in gpo_perms:
        a = rec["normalized"]
        gid = core_by_guid.get(str(a.get("gpo_guid", "")).casefold()) or (
            stable_id("guid", a.get("gpo_guid")) if a.get("gpo_guid") else None)
        pid, resolution = resolve_principal(name=a.get("trustee_name"), sid=a.get("trustee_sid"),
                                             dn=a.get("trustee_dn"))
        add_principal_node(pid, a.get("trustee_name"), resolution)
        if gid and pid:
            edges.append({"edge_id": sha256(f"{pid}|{gid}|gpo_permission|{rec['record_id']}".encode())[:20],
                          "source_id": pid, "target_id": gid, "source_resolution": resolution,
                          "edge_type": "HasGpoPermission",
                          "permission_raw": a.get("permission_raw"), "inherited": a.get("inherited"),
                          "relationship_state": "observed_configuration", "exploitability_assessed": False,
                          "source_record_id": rec["record_id"]})

    def gpo_link(r):
        return {"ou_name": r.get("OU"), "ou_dn": r.get("OUDistinguishedName"),
                "gpo_name": r.get("GPOName"), "gpo_guid": find_guid(r.get("GPOId")),
                "enabled": r.get("Enabled"), "enforced": r.get("Enforced"),
                "inheritance_blocked": r.get("InheritanceBlocked")}
    links = add_file(Path("gpo/gpo_links_inheritance.csv"), "gpo_link", transform=gpo_link)
    for rec in links:
        a = rec["normalized"]
        gid = core_by_guid.get(str(a.get("gpo_guid", "")).casefold()) or (
            stable_id("guid", a.get("gpo_guid")) if a.get("gpo_guid") else None)
        ouid = core_by_dn.get(str(a.get("ou_dn", "")).casefold()) or (
            stable_id("dn", a.get("ou_dn")) if a.get("ou_dn") else None)
        if gid and ouid:
            edges.append({"edge_id": sha256(f"{gid}|{ouid}|gpo_link".encode())[:20],
                          "source_id": gid, "target_id": ouid, "edge_type": "LinkedToOU",
                          "enabled": a.get("enabled"), "enforced": a.get("enforced"),
                          "inheritance_blocked": a.get("inheritance_blocked"),
                          "relationship_state": "observed_configuration", "exploitability_assessed": False,
                          "source_record_id": rec["record_id"]})
    add_file(Path("gpo/sysvol_files.csv"), "gpo_sysvol_file")
    for xml in sorted((src / "gpo" / "reports").glob("*.xml")):
        rel = xml.relative_to(src)
        add_file(rel, "gpo_report")

    # AD identity enrichments and host-local relationships.
    def user_enrichment(r):
        return {"sam_account_name": r.get("SamAccountName"), "sid": find_sid(r.get("SID")),
                "distinguished_name": r.get("DistinguishedName"), "logon_hours": r.get("LogonHours"),
                "logon_workstations": r.get("LogonWorkstations"),
                "account_expiration": r.get("AccountExpirationDate"),
                "cannot_change_password": r.get("CannotChangePassword"),
                "smartcard_logon_required": r.get("SmartcardLogonRequired"),
                "user_account_control": r.get("UserAccountControl")}
    add_file(Path("users/user_logon_restrictions.json"), "user_logon_restriction",
             transform=user_enrichment,
             entity_fn=lambda r: find_sid(r.get("SID")) or stable_id("name", r.get("SamAccountName", "unknown")))
    def service_account(r):
        return {"sam_account_name": r.get("SamAccountName"), "sid": find_sid(r.get("SID")),
                "distinguished_name": r.get("DistinguishedName"), "enabled": r.get("Enabled"),
                "service_principal_names": r.get("servicePrincipalName"),
                "password_last_set_raw": r.get("PasswordLastSet"),
                "password_never_expires": r.get("PasswordNeverExpires"), "member_of": r.get("MemberOf")}
    add_file(Path("users/service_account_details.json"), "service_account_detail", transform=service_account,
             entity_fn=lambda r: find_sid(r.get("SID")) or stable_id("name", r.get("SamAccountName", "unknown")))
    krb_candidates = add_file(Path("users/kerberoast_candidates.csv"), "kerberoast_candidate")
    for rec in krb_candidates:
        spn = rec["normalized"].get("servicePrincipalName")
        if isinstance(spn, str) and "Microsoft.ActiveDirectory.Management" in spn:
            quality.append({"source_record_id": rec["record_id"],
                            "issue": "SPN field is a .NET collection type name; actual SPN list was lost in CSV"})
    # Empty AS-REP candidate file is recorded as empty evidence, not a zero-risk conclusion.
    add_file(Path("users/asrep_candidates.csv"), "asrep_candidate")

    # Delegation details are an additional view; preserve flags as observed configuration.
    def delegation(r):
        return {"computer": r.get("Computer"), "distinguished_name": r.get("DistinguishedName"),
                "rbcd_configured": r.get("RBCDConfigured"), "rbcd_trustees": r.get("RBCDTrustees"),
                "allowed_to_delegate_to": r.get("AllowedToDelegateTo"),
                "trusted_for_delegation": r.get("TrustedForDelegation"),
                "trusted_to_auth_for_delegation": r.get("TrustedToAuthForDelegation")}
    add_file(Path("delegation/delegation_details.json"), "delegation_detail", transform=delegation,
             entity_fn=lambda r: core_by_dn.get(str(r.get("DistinguishedName", "")).casefold()) or
             stable_id("dn", r.get("DistinguishedName") or r.get("Computer", "unknown")))

    # DNS and host/network context.
    add_file(Path("dns/dns_server_details.json"), "dns_server")
    add_file(Path("dns/dns_zones.csv"), "dns_zone")
    dns = add_file(Path("dns/domain_dns_records.csv"), "dns_record")
    for rec in dns:
        val = rec["normalized"].get("RecordData")
        if isinstance(val, str) and ("Microsoft.ActiveDirectory.Management" in val or "DnsServerResourceRecord" in val):
            quality.append({"source_record_id": rec["record_id"],
                            "issue": "RecordData is a serialized .NET type name; record target/value was lost at export"})
    add_file(Path("computers/KINGSLANDING-domain_services.csv"), "host_service")
    add_file(Path("network/KINGSLANDING-smb_client_config.json"), "smb_client_configuration")
    add_file(Path("network/KINGSLANDING-smb_server_config.json"), "smb_server_configuration")
    add_file(Path("security/KINGSLANDING-defender_status.json"), "defender_status")
    add_file(Path("security/KINGSLANDING-hotfixes.csv"), "installed_hotfix")
    add_file(Path("security/KINGSLANDING-os_details.json"), "host_os_details")
    add_file(Path("security/KINGSLANDING-security_services.csv"), "security_service")
    add_file(Path("security/KINGSLANDING-security-policy.inf"), "host_security_policy")
    add_file(Path("domain/password_policy.json"), "domain_password_policy")
    add_file(Path("domain/domain_security_policy.inf"), "domain_security_policy")
    add_file(Path("domain/kerberos_domain_policy.json"), "kerberos_policy_json")
    add_file(Path("domain/kerberos_policy_details.txt"), "kerberos_policy_text")

    # Local group membership is a graph relationship; preserve host-local scope.
    local_members = add_file(Path("sessions/KINGSLANDING-all_local_group_members.csv"), "local_group_member")
    for rec in local_members:
        a = rec["normalized"]
        sid = a.get("SID")
        host = a.get("Host") or "unknown-host"
        group = a.get("Group") or "unknown-group"
        principal_id, resolution = resolve_principal(name=a.get("Member"), sid=sid)
        add_principal_node(principal_id, a.get("Member"), resolution)
        group_id = stable_id("localgroup", f"{host}/{group}")
        edges.append({"edge_id": sha256(f"{principal_id}|{group_id}|local_member|{rec['record_id']}".encode())[:20],
                      "source_id": principal_id, "target_id": group_id,
                      "edge_type": "MemberOfLocalGroup", "host": host, "group_name": group,
                      "source_resolution": resolution,
                      "relationship_state": "observed_configuration", "exploitability_assessed": False,
                      "source_record_id": rec["record_id"]})
        nodes.append({"node_id": group_id, "node_type": "local_group", "name": group, "host": host,
                      "relationship_state": "observed_configuration"})
    add_file(Path("sessions/KINGSLANDING-sessions.txt"), "interactive_session")

    # These alternate exports are not used as primary records because the JSON source
    # preserves richer nested values or because the source report identifies them as
    # an alternate view. They remain in raw_supplemental/ and are listed explicitly.
    cross_checks = [
        ("adcs/certificate_templates.csv", "adcs/complete_template_configuration.json",
         "CSV export loses multi-value pKIExtendedKeyUsage; full JSON is primary"),
        ("adcs/template_permissions.csv", "adcs/template_permissions.json",
         "alternate CSV view; JSON is primary"),
        ("gpo/gpo_permissions.csv", "gpo/gpo_permissions.json",
         "CSV serializes Trustee as a .NET type name; JSON preserves nested trustee and SID"),
        ("delegation/delegation_details.csv", "delegation/delegation_details.json",
         "alternate CSV view; JSON is primary"),
    ]
    for relpath, primary, note in cross_checks:
        p = src / relpath
        if p.exists():
            inventory.append({"source_file": str(relpath), "status": "cross_check_only",
                              "primary_source": primary, "note": note,
                              "size_bytes": p.stat().st_size, "sha256": sha256(p.read_bytes())})

    # GPO report, INF, text and policy files remain configuration evidence.
    # A record with parsed values is not an inferred vulnerability.
    # Remove duplicate node declarations while preserving first-seen evidence.
    unique_nodes = {}
    for node in nodes:
        unique_nodes.setdefault(node["node_id"], node)
    nodes = list(unique_nodes.values())

    for kind, items in records.items():
        write_json(out / f"{kind}.json", items)
    write_json(out / "graph_edges.json", edges)
    write_json(out / "graph_nodes.json", nodes)
    write_json(out / "source_inventory.json", inventory)
    write_json(out / "data_quality_notes.json", quality)
    summary = {
        "created_utc": now,
        "source_root": str(src),
        "files_seen": len(inventory),
        "files_processed": sum(1 for x in inventory if x["status"] == "processed"),
        "files_empty": sum(1 for x in inventory if x["status"] == "empty"),
        "files_failed": sum(1 for x in inventory if x["status"] == "failed"),
        "records_by_type": {k: len(v) for k, v in sorted(records.items())},
        "graph_nodes": len(nodes),
        "graph_edges": len(edges),
        "quality_notes": len(quality),
        "important_rule": "Observed configuration is not proof of exploitability; no CVSS, MITRE technique, or risk score was generated.",
    }
    write_json(out / "supplemental_normalization_report.json", summary)
    print(json.dumps(summary, indent=2))
    print(f"Output: {out}")
    return summary

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    imp = sub.add_parser("import", help="Import extra raw files from the ZIP without overwriting raw/")
    imp.add_argument("--zip", required=True, type=Path)
    imp.add_argument("--root", required=True, type=Path)
    norm = sub.add_parser("normalize", help="Normalize raw_supplemental/ into processed/normalized_supplemental/")
    norm.add_argument("--root", required=True, type=Path)
    both = sub.add_parser("all", help="Import then normalize")
    both.add_argument("--zip", required=True, type=Path)
    both.add_argument("--root", required=True, type=Path)
    args = ap.parse_args()
    if args.command == "import":
        import_from_zip(args.zip, args.root)
    elif args.command == "normalize":
        normalize_supplemental(args.root)
    else:
        import_from_zip(args.zip, args.root)
        normalize_supplemental(args.root)

if __name__ == "__main__":
    main()
