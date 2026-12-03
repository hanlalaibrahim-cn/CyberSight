#!/usr/bin/env python3
"""
Build a unified, provenance-preserving graph from existing GOAD normalized data.

This script is read-only with respect to raw/ and processed/normalized* inputs.
It writes only to unified_graph/ (or --output).

Identity policy:
- Prefer SID, then GUID, then distinguished name for canonical AD identity.
- Normalize BloodHound domain-prefixed SID values to the embedded SID only when
  the suffix is syntactically a SID.
- Merge only on exact normalized identifiers. Names are lookup hints, never
  identity-merge keys.
- Ambiguous aliases are not resolved; they are reported.
- Observed, derived, and supplemental evidence states are retained.
- No edge is labelled exploitable merely because a configuration was observed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SID_RE = re.compile(r"^S-\d-\d+(?:-\d+)+$", re.I)
BH_SID_RE = re.compile(r"^[A-Z0-9_.-]+-S-\d-\d+(?:-\d+)+$", re.I)

CORE = Path("processed/normalized")
SUPP = Path("processed/normalized_supplemental")


def read_json(root: Path, relative: str) -> Any:
    path = root / relative
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise RuntimeError(f"Cannot parse {path}: {exc}") from exc


def rows(data: Any) -> list[dict]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


def norm(value: Any) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value.casefold() if value else None


def sid_value(value: Any) -> str | None:
    if value is None:
        return None
    raw = str(value).strip()
    if SID_RE.fullmatch(raw):
        return raw.upper()
    # BloodHound sometimes prefixes the SID with the domain name.
    match = re.search(r"(S-\d-\d+(?:-\d+)+)$", raw, re.I)
    if match:
        return match.group(1).upper()
    return None


def guid_value(value: Any) -> str | None:
    if not value:
        return None
    raw = str(value).strip().strip("{}")
    if re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", raw):
        return raw.casefold()
    return None


def dn_value(value: Any) -> str | None:
    if not value:
        return None
    raw = str(value).strip()
    return raw.casefold() if "=" in raw and "," in raw else None


def stable_id(prefix: str, *parts: Any) -> str:
    payload = "|".join(str(x) for x in parts)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


class GraphBuilder:
    def __init__(self, root: Path, output: Path):
        self.root = root
        self.output = output
        self.nodes: dict[str, dict] = {}
        self.alias_candidates: dict[str, set[str]] = defaultdict(set)
        self.edges: dict[str, dict] = {}
        self.unresolved: list[dict] = []
        self.ambiguous: list[dict] = []
        self.stats = defaultdict(int)

    def aliases_for(self, record: dict, bh: bool = False) -> set[str]:
        aliases = set()

        for key in ("object_id", "sid", "object_guid", "guid",
                    "distinguished_name", "dn", "objectSid",
                    "objectGUID", "ObjectIdentifier"):
            val = record.get(key)
            if not val:
                continue

            sid = sid_value(val)
            guid = guid_value(val)
            dn = dn_value(val)

            if sid:
                aliases.add("sid:" + sid)
            if guid:
                aliases.add("guid:" + guid)
            if dn:
                aliases.add("dn:" + dn)
            if not (sid or guid or dn):
                aliases.add("raw:" + str(val).strip().casefold())

        # Names are lookup aliases, never canonical identity keys.
        domain = str(record.get("domain") or "").strip()
        dn = record.get("distinguished_name") or record.get("dn")

        if not domain and dn:
            dc_parts = re.findall(r"(?:^|,)\s*DC=([^,]+)", str(dn), re.I)
            if dc_parts:
                domain = ".".join(dc_parts)

        netbios = domain.split(".")[0].strip().casefold() if domain else None

        sam = record.get("sam_account_name")
        if sam:
            sam = str(sam).strip()
            aliases.add("name:bare:" + sam.casefold())
            if netbios:
                aliases.add("name:qualified:" + netbios + "\\" + sam.casefold())

        upn = record.get("user_principal_name")
        if upn and "@" in str(upn):
            aliases.add("name:upn:" + str(upn).strip().casefold())

        name = record.get("name")
        if name:
            name = str(name).strip()

            if "@" in name:
                aliases.add("name:upn:" + name.casefold())
                aliases.add("name:bare:" + name.split("@", 1)[0].casefold())
            elif "\\" in name:
                aliases.add("name:qualified:" + name.casefold())
                aliases.add("name:bare:" + name.rsplit("\\", 1)[1].casefold())
            else:
                # Generic object names are bare-name aliases only.
                # Qualified domain aliases are generated from sam_account_name
                # or an explicitly qualified name, not from OU/container names.
                aliases.add("name:bare:" + name.casefold())

        return aliases

    def canonical_for(self, record: dict, kind: str) -> str:
        sid = None
        for key in ("sid", "object_id", "objectSid", "ObjectIdentifier"):
            sid = sid_value(record.get(key))
            if sid:
                break
        guid = None
        for key in ("object_guid", "guid", "objectGUID"):
            guid = guid_value(record.get(key))
            if guid:
                break
        dn = None
        for key in ("distinguished_name", "dn"):
            dn = dn_value(record.get(key))
            if dn:
                break
        if sid:
            return "sid:" + sid
        if guid:
            return "guid:" + guid
        if dn:
            return "dn:" + dn
        fallback = record.get("object_id") or record.get("name") or record.get("sam_account_name")
        return stable_id("entity", kind, fallback or json.dumps(record, sort_keys=True))

    def add_node(self, record: dict, kind: str, source: str, bh: bool = False) -> str:
        canonical = self.canonical_for(record, kind)
        name = (record.get("name") or record.get("sam_account_name") or
                record.get("dns_hostname") or record.get("group_name") or
                record.get("target_name") or record.get("object_id"))
        node = self.nodes.setdefault(canonical, {
            "node_id": canonical,
            "node_type": kind,
            "name": name,
            "identifiers": {},
            "properties": {},
            "evidence": []
        })
        # Do not overwrite a known type with a generic/less precise type.
        if node["node_type"] in ("unknown", "ad_object") and kind not in ("unknown", "ad_object"):
            node["node_type"] = kind
        if not node.get("name") and name:
            node["name"] = name

        id_fields = {
            "sid": sid_value(record.get("sid") or record.get("object_id")),
            "guid": guid_value(record.get("object_guid") or record.get("guid")),
            "dn": dn_value(record.get("distinguished_name") or record.get("dn"))
        }
        for k, v in id_fields.items():
            if v:
                node["identifiers"][k] = v
        for k in ("sam_account_name", "user_principal_name", "dns_hostname", "domain",
                  "enabled", "admin_count", "operating_system", "description"):
            if record.get(k) is not None:
                node["properties"].setdefault(k, record[k])
        node["evidence"].append({"source": source, "relationship_state": "entity_observed"})
        for alias in self.aliases_for(record, bh=bh):
            self.alias_candidates[alias].add(canonical)
        self.alias_candidates[canonical.casefold()].add(canonical)
        self.stats["nodes_seen"] += 1
        return canonical

    def resolve(self, value: Any, expected_type: str | None = None) -> str | None:
        if value is None:
            return None

        def check_aliases(aliases):
            found = set()
            for alias in aliases:
                found.update(self.alias_candidates.get(alias, set()))

            if len(found) > 1:
                self.ambiguous.append({
                    "reference": str(value),
                    "candidates": sorted(found)
                })
                return "AMBIGUOUS"

            if not found:
                return None

            result = next(iter(found))

            if expected_type:
                actual = self.nodes[result]["node_type"].casefold()
                expected = expected_type.casefold()
                if expected not in actual and actual not in ("unknown", "ad_object"):
                    return None

            return result

        sid = sid_value(value)
        guid = guid_value(value)
        dn = dn_value(value)

        # Strong identifiers take precedence over names.
        for alias in (
            ["sid:" + sid] if sid else [],
            ["guid:" + guid] if guid else [],
            ["dn:" + dn] if dn else [],
        ):
            result = check_aliases(alias)
            if result == "AMBIGUOUS":
                return None
            if result is not None:
                return result

        raw = str(value).strip().casefold()
        if raw.startswith("unresolved:"):
            raw = raw[len("unresolved:"):].strip()

        # Exact raw identifiers are checked before name aliases.
        result = check_aliases(["raw:" + raw, raw])
        if result == "AMBIGUOUS":
            return None
        if result is not None:
            return result

        # Qualified names must match exactly; never strip the domain.
        if "\\" in raw:
            aliases = ["name:qualified:" + raw]
        elif "@" in raw:
            aliases = ["name:upn:" + raw]
        else:
            aliases = ["name:bare:" + raw]

        result = check_aliases(aliases)
        if result == "AMBIGUOUS":
            return None
        return result

    def add_edge(self, source: str | None, target: str | None, edge_type: str,
                 state: str, source_file: str, source_record: Any = None,
                 attributes: dict | None = None, exploitability_assessed: bool = False):
        if not source or not target:
            self.unresolved.append({
                "edge_type": edge_type, "source": source, "target": target,
                "source_file": source_file, "source_record": source_record
            })
            return
        edge_key = stable_id("edge", source, target, edge_type)
        edge = self.edges.setdefault(edge_key, {
            "edge_id": edge_key, "source_id": source, "target_id": target,
            "edge_type": edge_type, "relationship_state": state,
            "exploitability_assessed": bool(exploitability_assessed),
            "evidence": [], "attributes": {}
        })
        evidence = {"source_file": source_file, "source_record": source_record,
                    "relationship_state": state}
        if evidence not in edge["evidence"]:
            edge["evidence"].append(evidence)
        if attributes:
            # Preserve source-specific values without treating them as verified facts.
            edge["attributes"].setdefault(source_file, attributes)
        self.stats["edge_evidence"] += 1

    def load_nodes(self):
        specs = [
            ("users/users.json", "user"),
            ("groups/groups.json", "group"),
            ("computers/computers.json", "computer"),
            ("ous/ous.json", "ou"),
            ("gpo/gpos.json", "gpo"),
            ("domain/domain_info.json", "domain"),
            ("domain/domain_controllers.json", "computer"),
            ("acl/ad_objects.json", "ad_object"),
            ("bloodhound/users.json", "user"),
            ("bloodhound/groups.json", "group"),
            ("bloodhound/computers.json", "computer"),
            ("bloodhound/ous.json", "ou"),
            ("bloodhound/gpos.json", "gpo"),
            ("bloodhound/domains.json", "domain"),
            ("bloodhound/containers.json", "container"),
        ]
        for rel, kind in specs:
            for rec in rows(read_json(self.root, str(CORE / rel))):
                self.add_node(rec, kind, str(CORE / rel), bh=rel.startswith("bloodhound/"))

        # Supplemental graph nodes: DN identifiers are retained as aliases.
        for rec in rows(read_json(self.root, str(SUPP / "graph_nodes.json"))):
            node_id = rec.get("node_id")
            kind = rec.get("node_type", "supplemental")
            # Supplemental node IDs commonly use the explicit "dn:" prefix.
            # Parse that prefix so the node joins the same canonical DN entity
            # used by ADCS permissions and other normalized records.
            node_id_text = str(node_id or "").strip()
            if node_id_text.casefold().startswith("dn:"):
                dn = dn_value(node_id_text[3:])
                canonical = "dn:" + dn if dn else stable_id("entity", kind, node_id_text)
            else:
                canonical = self.canonical_for({"object_id": node_id, "name": rec.get("name")}, kind)
            node = self.nodes.setdefault(canonical, {
                "node_id": canonical, "node_type": kind, "name": rec.get("name"),
                "identifiers": {}, "properties": {}, "evidence": []
            })
            if node_id:
                dn = dn_value(node_id_text[3:] if node_id_text.casefold().startswith("dn:") else node_id_text)
                if dn:
                    node["identifiers"]["dn"] = dn
                    self.alias_candidates["dn:" + dn].add(canonical)
                self.alias_candidates[node_id_text.casefold()].add(canonical)
            node["evidence"].append({"source": str(SUPP / "graph_nodes.json"),
                                     "source_record_id": rec.get("source_record_id"),
                                     "relationship_state": rec.get("relationship_state", "observed_configuration")})
            self.stats["supplemental_nodes"] += 1

        self.register_well_known_principals()

    def register_well_known_principals(self):
        principals = {
            "S-1-5-10": {
                "name": "Principal Self",
                "aliases": ["Principal Self"],
            },
            "S-1-3-0": {
                "name": "Creator Owner",
                "aliases": ["Creator Owner"],
            },
            "S-1-5-11": {
                "name": "Authenticated Users",
                "aliases": ["Authenticated Users"],
                "qualified": ["NT AUTHORITY\\Authenticated Users"],
            },
            "S-1-5-9": {
                "name": "Enterprise Domain Controllers",
                "aliases": ["Enterprise Domain Controllers"],
                "qualified": [
                    "NT AUTHORITY\\Enterprise Domain Controllers",
                    "NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS",
                ],
            },
            "S-1-5-4": {
                "name": "Interactive",
                "aliases": ["Interactive"],
                "qualified": ["NT AUTHORITY\\Interactive"],
            },
            "S-1-5-18": {
                "name": "SYSTEM",
                "aliases": ["SYSTEM"],
                "qualified": ["NT AUTHORITY\\SYSTEM"],
            },
            "S-1-5-32-545": {
                "name": "Users",
                "node_type": "group",
                "aliases": ["Users"],
                "qualified": ["BUILTIN\\Users"],
            },
            "S-1-5-32-554": {
                "name": "Pre-Windows 2000 Compatible Access",
                "node_type": "group",
                "aliases": ["Pre-Windows 2000 Compatible Access"],
                "qualified": [
                    "BUILTIN\\Pre-Windows 2000 Compatible Access"
                ],
            },
            "S-1-5-32-574": {
                "name": "Certificate Service DCOM Access",
                "node_type": "group",
                "aliases": ["Certificate Service DCOM Access"],
                "qualified": [
                    "BUILTIN\\Certificate Service DCOM Access"
                ],
            },
            "S-1-5-32-560": {
                "name": "Windows Authorization Access Group",
                "node_type": "group",
                "aliases": ["Windows Authorization Access Group"],
                "qualified": [
                    "BUILTIN\\Windows Authorization Access Group"
                ],
            },
        }

        for sid, details in principals.items():
            canonical = "sid:" + sid
            node_type = details.get("node_type", "security_principal")

            self.nodes.setdefault(canonical, {
                "node_id": canonical,
                "node_type": node_type,
                "name": details["name"],
                "identifiers": {"sid": sid},
                "properties": {"well_known": True},
                "evidence": [{
                    "source": "well_known_principal_registry",
                    "relationship_state": "identity_reference",
                }],
            })

            self.alias_candidates["sid:" + sid].add(canonical)
            self.alias_candidates[canonical.casefold()].add(canonical)

            for alias in details.get("aliases", []):
                self.alias_candidates[
                    "name:bare:" + alias.casefold()
                ].add(canonical)

            for alias in details.get("qualified", []):
                self.alias_candidates[
                    "name:qualified:" + alias.casefold()
                ].add(canonical)

    def build_memberships(self):
        rel = str(CORE / "groups/memberships_direct.json")
        for r in rows(read_json(self.root, rel)):
            member_value = r.get("member_id")
            if isinstance(member_value, str) and member_value.casefold().startswith("unresolved:"):
                member_value = r.get("member_ref") or member_value
            a = self.resolve(member_value)
            b = self.resolve(r.get("group_id"), "group")
            self.add_edge(a, b, "MemberOf", r.get("relationship_state", "observed_configuration"),
                          rel, r.get("evidence"), {"membership_type": r.get("membership_type"),
                          "member_ref": r.get("member_ref"), "group_ref": r.get("group_ref")})
        rel = str(CORE / "groups/memberships_indirect_derived.json")
        for r in rows(read_json(self.root, rel)):
            a = self.resolve(r.get("member_id"))
            b = self.resolve(r.get("group_id"), "group")
            self.add_edge(a, b, "MemberOfIndirectDerived", "derived", rel,
                          attributes={"derivation": r.get("derivation"), "path": r.get("path"),
                                      "hops": r.get("hops")})
        for rel in (str(CORE / "bloodhound/memberships.json"),
                    str(CORE / "bloodhound/relationships.json")):
            for r in rows(read_json(self.root, rel)):
                a = self.resolve(r.get("source_id"))
                b = self.resolve(r.get("target_id"))
                self.add_edge(a, b, r.get("edge_type", "BloodHoundRelationship"),
                              r.get("relationship_state", "observed_by_collector"),
                              rel, r.get("edge_id"), {"source_type": r.get("source_type"),
                              "target_type": r.get("target_type"), "bh_field": r.get("bh_field"),
                              "collections": r.get("collections"), "source_files": r.get("source_files")})

    def build_acl_edges(self):
        rel = str(CORE / "bloodhound/aces.json")
        for r in rows(read_json(self.root, rel)):
            a = self.resolve(r.get("principal_id"))
            b = self.resolve(r.get("target_id"))
            self.add_edge(a, b, "ACL:" + str(r.get("right_name", "Unknown")),
                          r.get("relationship_state", "observed_by_collector"),
                          rel, r.get("ace_id"), {"is_inherited": r.get("is_inherited"),
                          "principal_type": r.get("principal_type"), "target_type": r.get("target_type"),
                          "attributes": r.get("attributes")})
        rel = str(CORE / "acl/acl_aces.json")
        for r in rows(read_json(self.root, rel)):
            a = self.resolve(r.get("trustee_sid") or r.get("trustee_name"))
            b = self.resolve(r.get("target_object_id") or r.get("target_sid") or r.get("target_dn"))
            self.add_edge(a, b, "ACL:" + str(r.get("rights", "Unknown")) + ":" +
                          str(r.get("access_type", "Unknown")),
                          r.get("relationship_state", "observed_configuration"),
                          rel, r.get("ace_id"), {"rights": r.get("rights"),
                          "access_type": r.get("access_type"), "is_inherited": r.get("is_inherited"),
                          "inheritance_type": r.get("inheritance_type"),
                          "object_type_guid": r.get("object_type_guid")})

    def build_supplemental_edges(self):
        rel = str(SUPP / "graph_edges.json")
        for r in rows(read_json(self.root, rel)):
            a = self.resolve(r.get("source_id"))
            b = self.resolve(r.get("target_id"))
            self.add_edge(a, b, r.get("edge_type", "SupplementalRelationship"),
                          r.get("relationship_state", "observed_configuration"),
                          rel, r.get("source_record_id"),
                          {"supplemental_edge_id": r.get("edge_id")},
                          bool(r.get("exploitability_assessed", False)))

        # Delegation configuration: subject -> configured target(s), only when targets exist.
        rel = str(CORE / "delegation/delegation_records.json")
        for r in rows(read_json(self.root, rel)):
            subject = self.resolve(r.get("subject_id"))
            targets = r.get("targets") or []
            if not targets:
                self.unresolved.append({"edge_type": "Delegation:" + str(r.get("delegation_type")),
                                        "source": subject, "target": None, "source_file": rel,
                                        "note": "No target supplied by source record; no target edge fabricated.",
                                        "source_record": r.get("source_row")})
            for target in targets:
                target_value = target if isinstance(target, str) else (
                    target.get("target_id") or target.get("name") if isinstance(target, dict) else None)
                self.add_edge(subject, self.resolve(target_value),
                              "Delegation:" + str(r.get("delegation_type")),
                              r.get("relationship_state", "observed_configuration"),
                              rel, r.get("source_row"), {"evidence_field": r.get("evidence_field")},
                              bool(r.get("exploitability_assessed", False)))

        # AD CS template permissions: principal -> template, preserving permission semantics.
        rel = str(SUPP / "adcs_template_permission.json")
        for r in rows(read_json(self.root, rel)):
            n = r.get("normalized") or {}
            principal = self.resolve(n.get("principal_sid") or n.get("principal_name"))
            template = self.resolve(n.get("target_dn") or n.get("template_name"))
            self.add_edge(principal, template,
                          "ADCS_Permission:" + str(n.get("rights", "Unknown")) + ":" +
                          str(n.get("access_type", "Unknown")),
                          "observed_configuration", rel, r.get("record_id"),
                          {"template_name": n.get("template_name"), "rights": n.get("rights"),
                           "access_type": n.get("access_type"), "is_inherited": n.get("is_inherited")})

        # Local group membership: member -> local group. Host/group labels are retained.
        rel = str(SUPP / "local_group_member.json")
        for r in rows(read_json(self.root, rel)):
            n = r.get("normalized") or {}
            member = self.resolve(n.get("SID") or n.get("Member"))
            group_label = f'{n.get("Host", "unknown")}::{n.get("Group", "unknown")}'
            group_id = "localgroup:" + hashlib.sha256(group_label.casefold().encode()).hexdigest()[:16]
            if group_id not in self.nodes:
                self.nodes[group_id] = {"node_id": group_id, "node_type": "local_group",
                                        "name": group_label, "identifiers": {},
                                        "properties": {"host": n.get("Host"), "group": n.get("Group")},
                                        "evidence": [{"source": rel, "relationship_state": "observed_configuration"}]}
            self.add_edge(member, group_id, "LocalGroupMember", "observed_configuration",
                          rel, r.get("record_id"), {"principal_source": n.get("PrincipalSource"),
                          "object_class": n.get("ObjectClass")})

    def write(self):
        self.output.mkdir(parents=True, exist_ok=True)
        nodes = sorted(self.nodes.values(), key=lambda x: x["node_id"])
        edges = sorted(self.edges.values(), key=lambda x: x["edge_id"])
        crosswalk = []
        for alias, ids in sorted(self.alias_candidates.items()):
            crosswalk.append({"alias": alias, "canonical_ids": sorted(ids),
                              "status": "resolved" if len(ids) == 1 else "ambiguous"})
        report = {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "input_root": str(self.root),
            "output_root": str(self.output),
            "nodes": len(nodes), "edges": len(edges),
            "edge_evidence_records": self.stats["edge_evidence"],
            "unresolved_relationships": len(self.unresolved),
            "ambiguous_identity_references": len(self.ambiguous),
            "supplemental_nodes_seen": self.stats["supplemental_nodes"],
            "important_limits": [
                "This is an evidence graph, not proof of exploitability.",
                "Indirect membership edges are marked derived.",
                "Unresolved or ambiguous references are not silently joined.",
                "No DNS-derived attack relationships are generated.",
                "No attack paths or risk scores are generated by this stage."
            ]
        }
        payloads = {
            "nodes.json": nodes,
            "edges.json": edges,
            "entity_crosswalk.json": crosswalk,
            "unresolved_relationships.json": self.unresolved,
            "ambiguous_identity_references.json": self.ambiguous,
            "graph_validation_report.json": report
        }
        for filename, data in payloads.items():
            (self.output / filename).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                                                encoding="utf-8")
        (self.output / "graph_metadata.json").write_text(
            json.dumps({"schema_version": "1.0", "generated_utc": report["generated_utc"],
                        "identity_policy": "SID > GUID > DN; names are unique lookup aliases only",
                        "evidence_policy": "preserve source and relationship state",
                        "inputs": [str(CORE), str(SUPP)]}, indent=2) + "\n", encoding="utf-8")
        return report

    def run(self):
        self.load_nodes()
        self.build_memberships()
        self.build_acl_edges()
        self.build_supplemental_edges()
        return self.write()


def main():
    parser = argparse.ArgumentParser(description="Build a unified GOAD evidence graph.")
    parser.add_argument("--root", type=Path, default=Path.cwd(),
                        help="Project root containing processed/normalized directories")
    parser.add_argument("--output", type=Path, default=None,
                        help="Output directory (default: ROOT/unified_graph)")
    args = parser.parse_args()
    root = args.root.resolve()
    output = (args.output or (root / "unified_graph")).resolve()
    for required in (root / CORE, root / SUPP):
        if not required.is_dir():
            raise SystemExit(f"Required input directory missing: {required}")
    builder = GraphBuilder(root, output)
    report = builder.run()
    print(json.dumps(report, indent=2))
    print(f"\nUnified graph written to: {output}")


if __name__ == "__main__":
    main()
