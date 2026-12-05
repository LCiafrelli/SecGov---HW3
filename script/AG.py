#!/usr/bin/env python3
"""
Step 4: Multi-Step Attack Graph Generator & CTMC Quantitative Risk Engine (script/AG.py)

Builds a topological Privilege-State MultiDiGraph over the ACME Retail enterprise network
(`network.json`), derives exploit preconditions and postconditions from CVSS v3.1 metrics
(and pinned NVD/CWE metadata), models non-CVE misconfigurations (MC1, MC2) and all 9
lateral-movement trust relations (T1-T9) honoring exact `requires` and `grants` constraints,
enumerates all elementary (host-simple) attack paths from `attacker_scenarios` (S1, S2) to
`goals` (G1: root@H20 Customer PII, G2: root@H13 Domain Takeover, G3: user@H21 Payroll/Ledger),
computes Continuous-Time Markov Chain (CTMC) path metrics (MTAO, Likelihood, Impact, Risk),
and exports:
  - output/attack_graph.json
  - output/attack_paths.csv
  - output/goal_risk_summary.csv
  - output/attack_graph.png
"""

from __future__ import annotations

import argparse
import csv
import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import networkx as nx


# ---------------------------------------------------------------------------
# Complete CVSS v3.1 Metadata for All 22 ACME Retail CVEs in network.json
# ---------------------------------------------------------------------------
FALLBACK_CVE_DB: Dict[str, Dict[str, Any]] = {
    # DMZ CVEs
    "CVE-2021-41773": {"cvss": 7.5, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "N", "a": "N", "post_priv": "user", "name": "Apache HTTP Server 2.4.49 Path Traversal / RCE"},
    "CVE-2021-26855": {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "Microsoft Exchange Server SSRF (ProxyLogon)"},
    "CVE-2019-11510": {"cvss": 10.0, "av": "N", "pr": "N", "s": "C", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Pulse Connect Secure Arbitrary File Read / VPN Credential Leak"},
    "CVE-2011-2523":  {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "vsftpd 2.3.4 Smiley Face Backdoor RCE"},
    # corp-lan CVEs
    "CVE-2017-0144":  {"cvss": 8.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Windows SMBv1 Remote Code Execution (EternalBlue)"},
    "CVE-2019-0708":  {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Windows Remote Desktop Services RCE (BlueKeep)"},
    "CVE-2021-4034":  {"cvss": 7.8, "av": "L", "pr": "L", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Polkit pkexec Local Privilege Escalation (PwnKit)"},
    "CVE-2021-34527": {"cvss": 8.8, "av": "N", "pr": "L", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Windows Print Spooler RCE / LPE (PrintNightmare)"},
    "CVE-2021-3156":  {"cvss": 7.8, "av": "L", "pr": "L", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Sudo Heap-Based Buffer Overflow LPE (Baron Samedit)"},
    # server-lan CVEs
    "CVE-2020-1472":  {"cvss": 10.0, "av": "N", "pr": "N", "s": "C", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Microsoft Netlogon Elevation of Privilege (Zerologon)"},
    "CVE-2017-7494":  {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Samba Shared Library Remote Code Execution (SambaCry)"},
    "CVE-2022-26134": {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "Atlassian Confluence OGNL Injection RCE"},
    "CVE-2021-22205": {"cvss": 10.0, "av": "N", "pr": "N", "s": "C", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "GitLab CE/EE ExifTool Unauthenticated RCE"},
    "CVE-2017-5638":  {"cvss": 10.0, "av": "N", "pr": "N", "s": "C", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "Apache Struts2 Jakarta Multipart Parser RCE"},
    "CVE-2022-0847":  {"cvss": 7.8, "av": "L", "pr": "L", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Linux Kernel Dirty Pipe Arbitrary File Overwrite LPE"},
    "CVE-2021-44228": {"cvss": 10.0, "av": "N", "pr": "N", "s": "C", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Apache Log4j2 JNDI Injection RCE (Log4Shell)"},
    # db-zone CVEs
    "CVE-2012-2122":  {"cvss": 7.5, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "MySQL / MariaDB Authentication Bypass"},
    "CVE-2016-5195":  {"cvss": 7.0, "av": "L", "pr": "L", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "root", "name": "Linux Kernel Copy-on-Write Race Condition LPE (Dirty COW)"},
    # dev-lan CVEs
    "CVE-2022-22965": {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "Spring Framework RCE via Data Binding (Spring4Shell)"},
    "CVE-2018-7600":  {"cvss": 9.8, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "H", "a": "H", "post_priv": "user", "name": "Drupal Core Unauthenticated RCE (Drupalgeddon 2)"},
    # mgmt CVEs (Note: CVE-2018-15473 is C:L/I:N/A:N username enumeration only; shell requires MC2)
    "CVE-2018-15473": {"cvss": 5.3, "av": "N", "pr": "N", "s": "U", "c": "L", "i": "N", "a": "N", "post_priv": "none", "name": "OpenSSH Username Enumeration (Info Disclosure Only)"},
    "CVE-2021-43798": {"cvss": 7.5, "av": "N", "pr": "N", "s": "U", "c": "H", "i": "N", "a": "N", "post_priv": "user", "name": "Grafana Plugins Directory Traversal / Arbitrary File Read"},
}


# ---------------------------------------------------------------------------
# Schema-Resilient Helpers
# ---------------------------------------------------------------------------
def _first_present(d: Dict[str, Any], keys: Iterable[str], default: Any = None) -> Any:
    """Return the first non-None value matching any candidate key in dict d."""
    if not isinstance(d, dict):
        return default
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return default


def unwrap_network(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize top-level network.json structure whether wrapped in 'network' or flat."""
    if not isinstance(raw, dict):
        raise ValueError("network.json must parse to a JSON object.")
    inner = raw.get("network") if isinstance(raw.get("network"), dict) else raw
    merged = dict(raw)
    merged.update(inner)
    return merged


def normalize_privilege(priv: Any, default: str = "user") -> str:
    if not priv:
        return default
    p = str(priv).strip().lower()
    if any(tok in p for tok in ("root", "admin", "administrator", "system", "domain-admin", "domain_admin", "high")):
        return "root"
    if any(tok in p for tok in ("user", "low", "www-data", "service", "developer", "staff", "authenticated")):
        return "user"
    if p in ("none", "n", "guest", "unauthenticated", "anonymous"):
        return "none"
    return default


def parse_cvss_vector(vec: str) -> Dict[str, str]:
    """Parse CVSS v3.x vector string such as 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'."""
    parsed: Dict[str, str] = {}
    if not vec or not isinstance(vec, str):
        return parsed
    for part in vec.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            parsed[k.strip().upper()] = v.strip().upper()
    return parsed


def cvss_pre_post_conditions(
    cve_id: str,
    meta: Dict[str, Any],
    service_name: str = "",
) -> Tuple[str, str, str, float]:
    """
    Derive (reachability, pre_priv, post_priv, cvss_score) using CVSS v3.1 rules:
      - preCondition(AV, PR):
          AV == N -> REMOTE, AV == A -> ADJACENT, AV == L -> LOCAL
          PR == N -> none, PR == L -> user, PR == H -> root
      - postCondition(S, C, I, A):
          max(C, I, A) == N -> none
          max(C, I, A) == L -> none if info-only enumeration (C:L, I:N, A:N) else user
          max(C, I, A) == H and S == U -> user (or root if OS/SMB/Netlogon/backdoor RCE)
          max(C, I, A) == H and S == C -> root (or user for web-tier container RCE)
    """
    fb = FALLBACK_CVE_DB.get(cve_id, {})
    vec_str = str(_first_present(meta, ["cvss_vector", "vector", "vectorString", "cvss_v3_vector"], ""))
    vec = parse_cvss_vector(vec_str)

    av = str(_first_present(meta, ["av", "attack_vector"], vec.get("AV", fb.get("av", "N")))).upper()[:1]
    pr = str(_first_present(meta, ["pr", "privileges_required"], vec.get("PR", fb.get("pr", "N")))).upper()[:1]
    scope = str(_first_present(meta, ["s", "scope"], vec.get("S", fb.get("s", "U")))).upper()[:1]
    c_imp = str(_first_present(meta, ["c", "confidentiality"], vec.get("C", fb.get("c", "H")))).upper()[:1]
    i_imp = str(_first_present(meta, ["i", "integrity"], vec.get("I", fb.get("i", "H")))).upper()[:1]
    a_imp = str(_first_present(meta, ["a", "availability"], vec.get("A", fb.get("a", "H")))).upper()[:1]

    # Prefer pinned CVSS v3.1 base score when available in FALLBACK_CVE_DB
    if "cvss" in fb:
        cvss_score = float(fb["cvss"])
    else:
        raw_score = _first_present(meta, ["cvss", "cvss_score", "base_score", "score", "cvss_v3"], 7.5)
        try:
            cvss_score = float(raw_score)
        except (TypeError, ValueError):
            cvss_score = 7.5

    svc_l = (service_name or "").lower()
    if av == "L" or svc_l in ("local", "os", "kernel", "sudo", "polkit", "host"):
        reachability = "LOCAL"
    elif av == "A":
        reachability = "ADJACENT"
    else:
        reachability = "REMOTE"

    if pr == "H":
        pre_priv = "root"
    elif pr == "L" or reachability == "LOCAL":
        pre_priv = "user"
    else:
        pre_priv = "none"

    if "post_priv" in fb:
        post_priv = fb["post_priv"]
    else:
        imp_rank = {"N": 0, "L": 1, "H": 2}
        max_cia = max(imp_rank.get(c_imp, 2), imp_rank.get(i_imp, 2), imp_rank.get(a_imp, 2))
        if max_cia == 0:
            post_priv = "none"
        elif max_cia == 1:
            post_priv = "none" if (i_imp == "N" and a_imp == "N") else "user"
        else:
            post_priv = "root" if scope == "C" else "user"

    if reachability == "LOCAL" and pre_priv == "user" and post_priv != "none":
        post_priv = "root"

    return reachability, pre_priv, post_priv, cvss_score


# ---------------------------------------------------------------------------
# Host & Topology Indexing
# ---------------------------------------------------------------------------
def index_hosts(net: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str], Dict[str, List[str]]]:
    """
    Build canonical host records, alias->host_id lookup, and zone->host_ids mapping.
    Handles hosts identified by 'id' (e.g., H01) and/or 'name' (e.g., web-shop).
    """
    raw_hosts = net.get("hosts", [])
    hosts_by_id: Dict[str, Dict[str, Any]] = {}
    alias_to_id: Dict[str, str] = {}
    zone_to_hosts: Dict[str, List[str]] = defaultdict(list)

    if isinstance(raw_hosts, dict):
        iterable_hosts = []
        for k, v in raw_hosts.items():
            item = dict(v) if isinstance(v, dict) else {"name": str(v)}
            item.setdefault("id", k)
            iterable_hosts.append(item)
    else:
        iterable_hosts = list(raw_hosts)

    for idx, h in enumerate(iterable_hosts, start=1):
        if not isinstance(h, dict):
            continue
        cid = str(_first_present(h, ["id", "host_id", "hostname", "name"], f"H{idx:02d}")).strip()
        name = str(_first_present(h, ["name", "hostname", "id"], cid)).strip()
        zone = str(_first_present(h, ["zone", "segment", "subnet", "network_zone"], "unknown")).strip()

        rec = dict(h)
        rec["canonical_id"] = cid
        rec["display_name"] = name
        rec["zone"] = zone
        hosts_by_id[cid] = rec
        zone_to_hosts[zone].append(cid)

        for alias in {cid, cid.lower(), name, name.lower()}:
            if alias:
                alias_to_id[alias] = cid

    return hosts_by_id, alias_to_id, zone_to_hosts


def resolve_targets(
    spec: Any,
    hosts_by_id: Dict[str, Dict[str, Any]],
    alias_to_id: Dict[str, str],
    zone_to_hosts: Dict[str, List[str]],
) -> Set[str]:
    """
    Resolve a rule/link endpoint specification (single host ID, host name, zone name,
    'any'/'*', or list of specs) into a set of canonical host IDs (plus 'EXTERNAL' if applicable).
    """
    if spec is None:
        return set()
    if isinstance(spec, (list, tuple, set)):
        out: Set[str] = set()
        for item in spec:
            out |= resolve_targets(item, hosts_by_id, alias_to_id, zone_to_hosts)
        return out

    s = str(spec).strip()
    sl = s.lower()
    if sl in ("*", "any", "all"):
        return set(hosts_by_id.keys()) | {"EXTERNAL"}
    if sl in ("external", "internet", "wan", "untrusted", "public", "attacker"):
        return {"EXTERNAL"}
    if s in hosts_by_id:
        return {s}
    if s in alias_to_id:
        return {alias_to_id[s]}
    if sl in alias_to_id:
        return {alias_to_id[sl]}
    if s in zone_to_hosts:
        return set(zone_to_hosts[s])
    for z, h_list in zone_to_hosts.items():
        if z.lower() == sl:
            return set(h_list)
    return set()


# ---------------------------------------------------------------------------
# Port & Service Reachability Builder (Schema-Resilient)
# ---------------------------------------------------------------------------
def build_port_reachability(
    net: Dict[str, Any],
    hosts_by_id: Dict[str, Dict[str, Any]],
    alias_to_id: Dict[str, str],
    zone_to_hosts: Dict[str, List[str]],
    system_model_path: Optional[Path] = None,
) -> Dict[Tuple[str, str], Set[str]]:
    """
    Compute directed reachability mapping: (src_host_or_EXTERNAL, dst_host) -> set of allowed
    service names / port strings (e.g. {'http', '80', 'https', '443', '*'}).
    """
    reach: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
    denied_pairs: Set[Tuple[str, str]] = set()

    # 1. Intra-zone connectivity (same subnet/LAN flat switching per Task 1 Assumption 1)
    for zone, h_ids in zone_to_hosts.items():
        if zone.lower() in ("external", "internet", "unknown"):
            continue
        for h1 in h_ids:
            for h2 in h_ids:
                if h1 != h2:
                    reach[(h1, h2)].add("*")

    # 2. Explicit links / topology edges (if present)
    raw_links = _first_present(net, ["links", "connections", "edges", "topology_links"], [])
    if isinstance(raw_links, list):
        for link in raw_links:
            if not isinstance(link, dict):
                continue
            endpoints = link.get("endpoints") or link.get("hosts")
            if isinstance(endpoints, list) and len(endpoints) >= 2:
                src_spec, dst_spec = endpoints[0], endpoints[1]
                bidir = bool(link.get("bidirectional", True))
            else:
                src_spec = _first_present(link, ["src", "from", "source", "src_host", "src_zone", "a"])
                dst_spec = _first_present(link, ["dst", "dest", "to", "destination", "target", "dst_host", "dst_zone", "b"])
                bidir = bool(link.get("bidirectional", True))

            srcs = resolve_targets(src_spec, hosts_by_id, alias_to_id, zone_to_hosts)
            dsts = resolve_targets(dst_spec, hosts_by_id, alias_to_id, zone_to_hosts)
            tokens = _extract_service_tokens(link)
            for u in srcs:
                for v in dsts:
                    if u != v and v != "EXTERNAL":
                        reach[(u, v)].update(tokens)
                    if bidir and u != v and u != "EXTERNAL":
                        reach[(v, u)].update(tokens)

    # 3. Firewall rules / ACLs (strictly honoring src_zone/src_host -> dst_zone/dst_host)
    fw_container = _first_present(net, ["firewall_rules", "fw_rules", "firewall", "acls", "acl", "rules"], [])
    if isinstance(fw_container, dict):
        fw_rules = _first_present(fw_container, ["rules", "entries", "acl"], [])
    elif isinstance(fw_container, list):
        fw_rules = fw_container
    else:
        fw_rules = []

    for rule in fw_rules:
        if not isinstance(rule, dict):
            continue
        # Prefer specific host if not '*', otherwise resolve zone
        src_host_val = _first_present(rule, ["src_host", "source_host", "from_host"])
        src_zone_val = _first_present(rule, ["src_zone", "source_zone", "from_zone", "src", "from", "source"])
        src_spec = src_host_val if (src_host_val and str(src_host_val).strip() != "*") else src_zone_val

        dst_host_val = _first_present(rule, ["dst_host", "dest_host", "to_host"])
        dst_zone_val = _first_present(rule, ["dst_zone", "dest_zone", "to_zone", "dst", "dest", "to", "destination", "target"])
        dst_spec = dst_host_val if (dst_host_val and str(dst_host_val).strip() != "*") else dst_zone_val

        action = str(_first_present(rule, ["action", "policy", "effect", "verdict"], "allow")).strip().lower()
        bidir = bool(rule.get("bidirectional", False))

        srcs = resolve_targets(src_spec, hosts_by_id, alias_to_id, zone_to_hosts)
        dsts = resolve_targets(dst_spec, hosts_by_id, alias_to_id, zone_to_hosts)
        tokens = _extract_service_tokens(rule)

        if action in ("deny", "drop", "block", "reject"):
            for u in srcs:
                for v in dsts:
                    if tokens == {"*"}:
                        denied_pairs.add((u, v))
                        reach.pop((u, v), None)
                    elif (u, v) in reach:
                        reach[(u, v)] -= tokens
            continue

        for u in srcs:
            for v in dsts:
                if u != v and v != "EXTERNAL" and (u, v) not in denied_pairs:
                    reach[(u, v)].update(tokens)
                if bidir and u != v and u != "EXTERNAL" and (v, u) not in denied_pairs:
                    reach[(v, u)].update(tokens)

    # 4. Augment with Step 1 output/system_model.json reachability_matrix if available
    if system_model_path and system_model_path.exists():
        try:
            sm = json.loads(system_model_path.read_text(encoding="utf-8"))
            rmat = sm.get("reachability_matrix")
            if isinstance(rmat, dict):
                for src_k, dst_map in rmat.items():
                    srcs = resolve_targets(src_k, hosts_by_id, alias_to_id, zone_to_hosts)
                    if isinstance(dst_map, dict):
                        for dst_k, val in dst_map.items():
                            if not val:
                                continue
                            dsts = resolve_targets(dst_k, hosts_by_id, alias_to_id, zone_to_hosts)
                            toks = _extract_tokens_from_value(val)
                            for u in srcs:
                                for v in dsts:
                                    if u != v and v != "EXTERNAL" and (u, v) not in denied_pairs:
                                        reach[(u, v)].update(toks)
        except Exception:
            pass

    return reach


def _extract_service_tokens(obj: Dict[str, Any]) -> Set[str]:
    tokens: Set[str] = set()
    for key in ("port", "ports", "dst_port", "dest_port", "service", "services", "protocol", "proto"):
        if key in obj and obj[key] is not None:
            val = obj[key]
            if isinstance(val, (list, tuple, set)):
                for item in val:
                    tokens.add(str(item).strip().lower())
            else:
                for part in str(val).split(","):
                    p = part.strip().lower()
                    if p:
                        tokens.add(p)
    if not tokens or "any" in tokens or "all" in tokens or "*" in tokens:
        return {"*"}
    return tokens


def _extract_tokens_from_value(val: Any) -> Set[str]:
    if isinstance(val, bool):
        return {"*"} if val else set()
    if isinstance(val, (int, float)):
        return {"*"} if val > 0 else set()
    if isinstance(val, str):
        v = val.strip().lower()
        if v in ("0", "false", "no", "none", "deny", "blocked", ""):
            return set()
        if v in ("1", "true", "yes", "allow", "*", "any"):
            return {"*"}
        return {tok.strip() for tok in v.replace(";", ",").split(",") if tok.strip()}
    if isinstance(val, list):
        out: Set[str] = set()
        for item in val:
            out.update(str(item).strip().lower().split("/"))
        return out or {"*"}
    if isinstance(val, dict):
        if val.get("reachable") is False or val.get("allowed") is False:
            return set()
        return _extract_service_tokens(val)
    return {"*"}


def service_is_reachable(
    allowed_tokens: Set[str],
    svc_name: str,
    svc_port: Optional[int],
    svc_proto: str = "",
) -> bool:
    """Check whether a service/port on a target host is permitted by allowed_tokens."""
    if not allowed_tokens:
        return False
    if "*" in allowed_tokens or "any" in allowed_tokens or "all" in allowed_tokens:
        return True
    candidates = set()
    if svc_name:
        candidates.add(str(svc_name).strip().lower())
    if svc_port is not None:
        candidates.add(str(svc_port).strip().lower())
    if svc_proto:
        candidates.add(str(svc_proto).strip().lower())
    return bool(allowed_tokens & candidates)


# ---------------------------------------------------------------------------
# Mapping Report Loader (Step 3 Output)
# ---------------------------------------------------------------------------
def load_cve_mapping(mapping_path: Path) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, List[str]]]:
    """
    Read output/cve_mapping_report.json regardless of whether it is a dict or list,
    returning (cve_metadata_map, cve_to_attack_techniques).
    """
    cve_meta: Dict[str, Dict[str, Any]] = {}
    cve_techs: Dict[str, List[str]] = defaultdict(list)

    if not mapping_path.exists():
        return cve_meta, cve_techs

    raw = json.loads(mapping_path.read_text(encoding="utf-8"))
    entries: List[Dict[str, Any]] = []

    if isinstance(raw, list):
        entries = [e for e in raw if isinstance(e, dict)]
    elif isinstance(raw, dict):
        for list_key in ("mappings", "cve_mappings", "results", "items"):
            if isinstance(raw.get(list_key), list):
                entries = [e for e in raw[list_key] if isinstance(e, dict)]
                break
        if not entries and isinstance(raw.get("vulnerabilities"), dict):
            for k, v in raw["vulnerabilities"].items():
                if isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("cve", k)
                    entries.append(item)
        if not entries:
            for k, v in raw.items():
                if str(k).upper().startswith("CVE-") and isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("cve", k)
                    entries.append(item)

    for item in entries:
        cve_id = str(_first_present(item, ["cve", "cve_id", "vuln_id", "id"], "")).strip().upper()
        if not cve_id:
            continue
        cve_meta[cve_id] = item
        chains = item.get("chains", [])
        if isinstance(chains, list) and chains:
            for ch in chains:
                if isinstance(ch, dict) and ch.get("technique_id"):
                    tid = str(ch["technique_id"])
                    if tid not in cve_techs[cve_id]:
                        cve_techs[cve_id].append(tid)
        techs = _first_present(item, ["attack_techniques", "techniques", "attck", "mitre_attack"], [])
        if isinstance(techs, list):
            for t in techs:
                tid = _first_present(t, ["id", "technique_id", "name"], "") if isinstance(t, dict) else str(t)
                if tid and tid not in cve_techs[cve_id]:
                    cve_techs[cve_id].append(str(tid))

    return cve_meta, cve_techs


# ---------------------------------------------------------------------------
# Attack Graph Builder (Topological Privilege-State MultiDiGraph)
# ---------------------------------------------------------------------------
def build_attack_graph(
    net: Dict[str, Any],
    cve_meta_map: Dict[str, Dict[str, Any]],
    attack_tech_map: Dict[str, List[str]],
    system_model_path: Optional[Path] = None,
) -> Tuple[nx.MultiDiGraph, Dict[str, Dict[str, Any]]]:
    """
    Construct the Privilege-State MultiDiGraph:
      - Nodes: '<privilege>@<host_id>' (e.g., 'attacker@EXTERNAL', 'user@H01', 'root@H13')
      - Edges:
          1) Remote & Local CVE exploits (CVSS v3.1 precondition -> postcondition)
          2) Non-CVE misconfigurations (MC1 default printer password, MC2 jump-host SSH password)
          3) Lateral-movement trust relations (T1-T9 honoring `requires` and `grants` + firewall reachability)
    """
    hosts_by_id, alias_to_id, zone_to_hosts = index_hosts(net)
    port_reach = build_port_reachability(
        net, hosts_by_id, alias_to_id, zone_to_hosts, system_model_path=system_model_path
    )

    G = nx.MultiDiGraph()

    # Add External Attacker foothold node
    G.add_node(
        "attacker@EXTERNAL",
        host="EXTERNAL",
        host_name="Internet / External Attacker",
        zone="internet",
        privilege="attacker",
        criticality=0,
        data_assets=[],
    )

    # Add privilege state nodes for every host
    for hid, h in hosts_by_id.items():
        for priv in ("user", "root"):
            nid = f"{priv}@{hid}"
            G.add_node(
                nid,
                host=hid,
                host_name=h["display_name"],
                zone=h["zone"],
                privilege=priv,
                criticality=int(_first_present(h, ["criticality", "importance"], 3)),
                data_assets=list(h.get("data_assets", [])),
            )

    edge_counter = 0

    def add_attack_edge(
        u: str,
        v: str,
        *,
        edge_type: str,
        vuln_id: str,
        service: str,
        port: Any,
        cvss: float,
        rate: float,
        techniques: List[str],
        description: str,
    ) -> None:
        nonlocal edge_counter
        if u == v:
            return
        edge_counter += 1
        G.add_edge(
            u,
            v,
            edge_id=f"E{edge_counter:04d}",
            edge_type=edge_type,
            vuln_id=vuln_id,
            service=service,
            port=port if port is not None else "",
            cvss=round(cvss, 2),
            rate=round(rate, 4),
            mtao_step=round(1.0 / max(rate, 1e-4), 4),
            techniques=techniques,
            description=description,
        )

    # -----------------------------------------------------------------------
    # 1. Vulnerability Exploits (CVEs on each host)
    # -----------------------------------------------------------------------
    for hid, h in hosts_by_id.items():
        services = h.get("services", []) or []
        svc_lookup: Dict[str, Dict[str, Any]] = {}
        for s in services:
            if isinstance(s, dict):
                sname = str(_first_present(s, ["name", "service", "product"], "")).strip().lower()
                sprod = str(s.get("product", "")).strip().lower()
                sport = s.get("port")
                if sname:
                    svc_lookup[sname] = s
                if sprod:
                    svc_lookup[sprod] = s
                if sport is not None:
                    svc_lookup[str(sport)] = s

        vulns = h.get("vulnerabilities", []) or []
        for v_entry in vulns:
            if isinstance(v_entry, str):
                cve_id = v_entry.strip().upper()
                svc_ref = ""
                v_meta: Dict[str, Any] = {}
            elif isinstance(v_entry, dict):
                cve_id = str(_first_present(v_entry, ["cve", "cve_id", "id"], "")).strip().upper()
                svc_ref = str(_first_present(v_entry, ["service", "service_name", "port", "component"], "")).strip()
                v_meta = dict(v_entry)
            else:
                continue

            if not cve_id:
                continue

            combined_meta = dict(cve_meta_map.get(cve_id, {}))
            combined_meta.update(v_meta)

            svc_obj = svc_lookup.get(svc_ref.lower(), {})
            svc_name = str(_first_present(svc_obj, ["name", "service"], svc_ref or "local")).strip()
            svc_port = _first_present(svc_obj, ["port"], _first_present(v_meta, ["port"], None))
            svc_proto = str(_first_present(svc_obj, ["protocol", "proto"], "tcp")).strip()

            reachability, pre_priv, post_priv, cvss_score = cvss_pre_post_conditions(
                cve_id, combined_meta, service_name=svc_name
            )
            if post_priv == "none":
                continue

            rate = max(0.15, min(1.0, cvss_score / 10.0))
            techs = attack_tech_map.get(cve_id, ["T1190" if reachability == "REMOTE" else "T1068"])
            desc = str(
                _first_present(
                    combined_meta,
                    ["description", "name", "summary"],
                    FALLBACK_CVE_DB.get(cve_id, {}).get("name", f"Exploit {cve_id} on {hid}"),
                )
            )

            target_node = f"{post_priv}@{hid}"

            if reachability == "LOCAL":
                src_node = f"{pre_priv if pre_priv != 'none' else 'user'}@{hid}"
                add_attack_edge(
                    src_node,
                    target_node,
                    edge_type="local_exploit",
                    vuln_id=cve_id,
                    service=svc_name or "local",
                    port=svc_port,
                    cvss=cvss_score,
                    rate=rate,
                    techniques=techs,
                    description=desc,
                )
            else:
                for (src_h, dst_h), allowed_toks in port_reach.items():
                    if dst_h != hid:
                        continue
                    if reachability == "ADJACENT" and src_h != "EXTERNAL":
                        if hosts_by_id.get(src_h, {}).get("zone") != h["zone"]:
                            continue
                    if not service_is_reachable(allowed_toks, svc_name, svc_port, svc_proto):
                        continue

                    if src_h == "EXTERNAL":
                        src_nodes = ["attacker@EXTERNAL"] if pre_priv == "none" else []
                    else:
                        if pre_priv == "root":
                            src_nodes = [f"root@{src_h}"]
                        else:
                            src_nodes = [f"user@{src_h}", f"root@{src_h}"]

                    for sn in src_nodes:
                        add_attack_edge(
                            sn,
                            target_node,
                            edge_type="remote_exploit",
                            vuln_id=cve_id,
                            service=svc_name,
                            port=svc_port,
                            cvss=cvss_score,
                            rate=rate,
                            techniques=techs,
                            description=desc,
                        )
                        if post_priv == "root":
                            add_attack_edge(
                                sn,
                                f"user@{hid}",
                                edge_type="remote_exploit",
                                vuln_id=cve_id,
                                service=svc_name,
                                port=svc_port,
                                cvss=cvss_score,
                                rate=rate,
                                techniques=techs,
                                description=f"{desc} (user context)",
                            )

    # -----------------------------------------------------------------------
    # 2. Non-CVE Misconfigurations (MC1 on H12, MC2 on H26)
    # -----------------------------------------------------------------------
    misconfigs = _collect_misconfigurations(net, hosts_by_id, alias_to_id)
    for mc in misconfigs:
        mc_id = mc["id"]
        hid = mc["host"]
        if hid not in hosts_by_id:
            continue
        svc_name = mc.get("service", "admin")
        svc_port = mc.get("port", "")
        post_priv = normalize_privilege(mc.get("post_priv", "user"), default="user")
        cvss_score = float(mc.get("cvss", 7.5))
        rate = max(0.25, min(0.95, cvss_score / 10.0))
        desc = mc.get("description", f"Misconfiguration {mc_id} on {hid}")
        techs = ["T1078.001"] if mc_id == "MC1" else ["T1110"]

        for (src_h, dst_h), allowed_toks in port_reach.items():
            if dst_h != hid:
                continue
            if not service_is_reachable(allowed_toks, svc_name, svc_port if isinstance(svc_port, int) else None):
                continue
            src_nodes = ["attacker@EXTERNAL"] if src_h == "EXTERNAL" else [f"user@{src_h}", f"root@{src_h}"]
            for sn in src_nodes:
                add_attack_edge(
                    sn,
                    f"{post_priv}@{hid}",
                    edge_type="misconfiguration",
                    vuln_id=mc_id,
                    service=svc_name,
                    port=svc_port,
                    cvss=cvss_score,
                    rate=rate,
                    techniques=techs,
                    description=desc,
                )

    # -----------------------------------------------------------------------
    # 3. Lateral Movement via Trust Relations (T1-T9 in network.json)
    # -----------------------------------------------------------------------
    raw_trusts = _first_present(net, ["trust_relations", "trusts", "trust_relationships"], [])
    if isinstance(raw_trusts, list):
        for idx, tr in enumerate(raw_trusts, start=1):
            if not isinstance(tr, dict):
                continue
            tr_id = str(_first_present(tr, ["id", "trust_id", "name"], f"T{idx}")).strip()
            src_raw = _first_present(tr, ["from_host", "src", "from", "source", "src_host", "source_host"])
            dst_raw = _first_present(tr, ["to_host", "dst", "dest", "to", "destination", "target", "dst_host", "target_host"])

            srcs = resolve_targets(src_raw, hosts_by_id, alias_to_id, zone_to_hosts) - {"EXTERNAL"}
            dsts = resolve_targets(dst_raw, hosts_by_id, alias_to_id, zone_to_hosts) - {"EXTERNAL"}

            tr_type = str(_first_present(tr, ["type", "kind", "mechanism", "relation"], "trust_credential")).strip()
            # Honor `requires` ("root on source" vs "user on source") and `grants` ("root" vs "user")
            src_priv_req = normalize_privilege(
                _first_present(tr, ["requires", "src_priv", "required_priv", "from_priv", "source_privilege"], "user"),
                default="user",
            )
            dst_priv_gain = normalize_privilege(
                _first_present(
                    tr,
                    ["grants", "dst_priv", "granted_priv", "to_priv", "target_privilege", "privilege"],
                    "user",
                ),
                default="user",
            )
            desc = str(_first_present(tr, ["description", "note"], f"Trust relation {tr_id} ({tr_type})"))

            for u_h in srcs:
                for v_h in dsts:
                    if u_h == v_h:
                        continue
                    allowed_toks = port_reach.get((u_h, v_h), set())
                    if not allowed_toks:
                        continue

                    src_nodes = [f"root@{u_h}"] if src_priv_req == "root" else [f"user@{u_h}", f"root@{u_h}"]
                    for sn in src_nodes:
                        add_attack_edge(
                            sn,
                            f"{dst_priv_gain}@{v_h}",
                            edge_type="trust_relation",
                            vuln_id=tr_id,
                            service=tr_type,
                            port="",
                            cvss=8.0 if dst_priv_gain == "root" else 6.8,
                            rate=0.85 if dst_priv_gain == "root" else 0.75,
                            techniques=["T1078", "T1021"],
                            description=desc,
                        )
                        if dst_priv_gain == "root":
                            add_attack_edge(
                                sn,
                                f"user@{v_h}",
                                edge_type="trust_relation",
                                vuln_id=tr_id,
                                service=tr_type,
                                port="",
                                cvss=7.5,
                                rate=0.85,
                                techniques=["T1078", "T1021"],
                                description=f"{desc} (user access)",
                            )

    return G, hosts_by_id


def _collect_misconfigurations(
    net: Dict[str, Any],
    hosts_by_id: Dict[str, Dict[str, Any]],
    alias_to_id: Dict[str, str],
) -> List[Dict[str, Any]]:
    """Extract host-level or top-level misconfigurations (MC1, MC2) with exact service port resolution."""
    collected: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()

    def lookup_host_port(hid: str, svc_name: str) -> Any:
        h = hosts_by_id.get(hid, {})
        for s in h.get("services", []) or []:
            if isinstance(s, dict) and str(s.get("name", "")).lower() == svc_name.lower():
                return s.get("port", "")
        return {"http": 80, "https": 443, "ssh": 22}.get(svc_name.lower(), "")

    for hid, h in hosts_by_id.items():
        for key in ("misconfigurations", "weaknesses"):
            items = h.get(key, [])
            if isinstance(items, list):
                for idx, item in enumerate(items, start=1):
                    if isinstance(item, str):
                        mc_id = item.strip()
                        item_dict: Dict[str, Any] = {}
                    elif isinstance(item, dict):
                        mc_id = str(_first_present(item, ["id", "weakness_id", "name"], f"MC-{hid}-{idx}")).strip()
                        item_dict = item
                    else:
                        continue
                    if mc_id in seen_ids:
                        continue
                    seen_ids.add(mc_id)
                    svc = str(_first_present(item_dict, ["service", "protocol"], "admin"))
                    port = _first_present(item_dict, ["port"], lookup_host_port(hid, svc))
                    collected.append(
                        {
                            "id": mc_id,
                            "host": hid,
                            "service": svc,
                            "port": port,
                            "post_priv": _first_present(item_dict, ["grants", "post_priv", "privilege"], "user"),
                            "cvss": _first_present(item_dict, ["cvss", "score"], 7.8 if mc_id == "MC2" else 7.5),
                            "description": str(_first_present(item_dict, ["description", "name"], mc_id)),
                        }
                    )

    for key in ("misconfigurations", "weaknesses", "non_cve_weaknesses"):
        items = net.get(key, [])
        if isinstance(items, list):
            for idx, item in enumerate(items, start=1):
                if not isinstance(item, dict):
                    continue
                mc_id = str(_first_present(item, ["id", "weakness_id", "name"], f"MC{idx}")).strip()
                if mc_id in seen_ids:
                    continue
                h_raw = str(_first_present(item, ["host", "host_id", "target"], "")).strip()
                hid = alias_to_id.get(h_raw) or alias_to_id.get(h_raw.lower()) or h_raw
                if hid in hosts_by_id:
                    seen_ids.add(mc_id)
                    svc = str(_first_present(item, ["service", "protocol"], "ssh"))
                    port = _first_present(item, ["port"], lookup_host_port(hid, svc))
                    collected.append(
                        {
                            "id": mc_id,
                            "host": hid,
                            "service": svc,
                            "port": port,
                            "post_priv": _first_present(item, ["grants", "post_priv", "privilege"], "user"),
                            "cvss": _first_present(item, ["cvss", "score"], 7.5),
                            "description": str(_first_present(item, ["description", "name"], mc_id)),
                        }
                    )

    return collected


# ---------------------------------------------------------------------------
# Scenarios & Security Goals Directly Parsed from network.json
# ---------------------------------------------------------------------------
def define_scenarios_and_goals(
    hosts_by_id: Dict[str, Dict[str, Any]],
    net: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """
    Parse `attacker_scenarios` (S1, S2) and `goals` (G1, G2, G3) directly from `network.json`:
      - S1: External attacker (`entry_zone: internet`, `initial_privilege: none` -> `attacker@EXTERNAL`)
      - S2: Phished insider (`entry_host: H10`, `initial_privilege: user` -> `user@H10`)
      - G1: Exfiltrate customer PII (`host: H20`, `privilege: root` -> `root@H20`)
      - G2: Take over the domain (`host: H13`, `privilege: root` -> `root@H13`)
      - G3: Read payroll and ledger (`host: H21`, `privilege: user` -> `user@H21`, `root@H21`)
    """
    scenarios: Dict[str, Dict[str, Any]] = {}
    raw_scenarios = (net or {}).get("attacker_scenarios", []) if isinstance(net, dict) else []

    if raw_scenarios:
        for sc in raw_scenarios:
            sid = str(sc.get("id", "")).strip()
            sname = str(sc.get("name", sid)).strip()
            init_priv = normalize_privilege(sc.get("initial_privilege", "none"), default="none")
            if sc.get("entry_zone", "").lower() in ("internet", "external") or init_priv == "none":
                snodes = ["attacker@EXTERNAL"]
            elif sc.get("entry_host"):
                eh = str(sc["entry_host"]).strip()
                snodes = [f"{init_priv}@{eh}"] if eh in hosts_by_id else []
            else:
                snodes = ["attacker@EXTERNAL"]
            scenarios[sid] = {"id": sid, "name": sname, "start_nodes": snodes}
    else:
        scenarios = {
            "S1": {
                "id": "S1",
                "name": "External attacker",
                "start_nodes": ["attacker@EXTERNAL"],
            },
            "S2": {
                "id": "S2",
                "name": "Phished insider (HR workstation)",
                "start_nodes": ["user@H10"] if "H10" in hosts_by_id else [],
            },
        }

    goals: Dict[str, Dict[str, Any]] = {}
    raw_goals = (net or {}).get("goals", []) if isinstance(net, dict) else []

    if raw_goals:
        for g in raw_goals:
            gid = str(g.get("id", "")).strip()
            ghost = str(g.get("host", "")).strip()
            gpriv = normalize_privilege(g.get("privilege", "root"), default="root")
            gprop = str(g.get("property", "confidentiality")).strip()
            gdesc = str(g.get("description", gid)).strip()
            h_obj = hosts_by_id.get(ghost, {})
            h_name = h_obj.get("display_name", ghost)
            crit = float(h_obj.get("criticality", 5))

            if ghost not in hosts_by_id:
                tnodes = []
            elif gpriv == "root":
                tnodes = [f"root@{ghost}"]
            else:
                # Reaching root on the target host also satisfies a user-level confidentiality goal
                tnodes = [f"user@{ghost}", f"root@{ghost}"]

            base_imp = min(10.0, crit * 2.0) if gpriv == "root" else min(10.0, crit * 1.9)
            goals[gid] = {
                "id": gid,
                "name": f"{gdesc} ({ghost} {h_name}, {gpriv}@{ghost}, {gprop})",
                "host": ghost,
                "privilege": gpriv,
                "property": gprop,
                "target_nodes": tnodes,
                "base_impact": round(base_imp, 2),
            }
    else:
        goals = {
            "G1": {
                "id": "G1",
                "name": "Exfiltrate customer PII (H20 db-customers, root@H20, confidentiality)",
                "host": "H20",
                "privilege": "root",
                "property": "confidentiality",
                "target_nodes": ["root@H20"] if "H20" in hosts_by_id else [],
                "base_impact": 10.0,
            },
            "G2": {
                "id": "G2",
                "name": "Take over the domain (H13 dc01, root@H13, integrity)",
                "host": "H13",
                "privilege": "root",
                "property": "integrity",
                "target_nodes": ["root@H13"] if "H13" in hosts_by_id else [],
                "base_impact": 10.0,
            },
            "G3": {
                "id": "G3",
                "name": "Read payroll and ledger (H21 db-finance, user@H21, confidentiality)",
                "host": "H21",
                "privilege": "user",
                "property": "confidentiality",
                "target_nodes": [n for n in ("user@H21", "root@H21") if n.split("@")[1] in hosts_by_id],
                "base_impact": 9.5,
            },
        }

    return scenarios, goals


def enumerate_simple_paths_collapsed(
    G: nx.MultiDiGraph,
    start_nodes: List[str],
    target_nodes: Set[str],
    max_hops: int = 6,
    max_paths_per_pair: int = 5000,
) -> List[List[Tuple[str, str, Dict[str, Any]]]]:
    """
    Enumerate elementary (host-simple) attack paths from start_nodes to target_nodes using
    bounded DFS with dominant multi-edge collapse:
      - Parallel edges between the same (u, v) pair are collapsed to the highest-rate exploit
        for tractable path enumeration (all parallel CVEs remain in attack_graph.json).
      - A host may escalate locally (user@H -> root@H), but once an attacker pivots away from H,
        H cannot be revisited.
    """
    best_edge: Dict[Tuple[str, str], Dict[str, Any]] = {}
    adj: Dict[str, List[str]] = defaultdict(list)

    for u, v, data in G.edges(data=True):
        prev = best_edge.get((u, v))
        if prev is None or (data["rate"], data["cvss"]) > (prev["rate"], prev["cvss"]):
            if prev is None:
                adj[u].append(v)
            best_edge[(u, v)] = data

    for u in adj:
        adj[u].sort(key=lambda v: (-best_edge[(u, v)]["rate"], v))

    found_paths: List[List[Tuple[str, str, Dict[str, Any]]]] = []

    def dfs(
        curr: str,
        visited_states: Set[str],
        visited_hosts: Set[str],
        current_edges: List[Tuple[str, str, Dict[str, Any]]],
    ) -> None:
        if len(found_paths) >= max_paths_per_pair:
            return
        if curr in target_nodes and current_edges:
            found_paths.append(list(current_edges))
            return
        if len(current_edges) >= max_hops:
            return

        curr_host = curr.split("@", 1)[1]

        for nxt in adj.get(curr, []):
            if nxt in visited_states:
                continue
            nxt_host = nxt.split("@", 1)[1]

            if nxt_host != curr_host and nxt_host in visited_hosts:
                continue

            edge_data = best_edge[(curr, nxt)]
            visited_states.add(nxt)
            added_host = nxt_host not in visited_hosts
            if added_host:
                visited_hosts.add(nxt_host)

            current_edges.append((curr, nxt, edge_data))
            dfs(nxt, visited_states, visited_hosts, current_edges)
            current_edges.pop()

            if added_host:
                visited_hosts.remove(nxt_host)
            visited_states.remove(nxt)

    for s in start_nodes:
        if s not in G:
            continue
        s_host = s.split("@", 1)[1]
        dfs(s, {s}, {s_host}, [])

    return found_paths


# ---------------------------------------------------------------------------
# CTMC Quantitative Risk Calculation
# ---------------------------------------------------------------------------
def score_attack_path(
    path_edges: List[Tuple[str, str, Dict[str, Any]]],
    G: nx.MultiDiGraph,
    goal_base_impact: float,
) -> Dict[str, Any]:
    """
    Compute Continuous-Time Markov Chain (CTMC) path risk metrics:
      - MTAO = sum_{e in path} (1 / lambda_e)
      - Likelihood = min(10.0, 10.0 / MTAO)
      - Impact = min(10.0, max(goal_base_impact, target_criticality * 2.0 + asset_bonus))
      - Risk = Likelihood * Impact
    """
    mtao = sum(1.0 / max(e[2]["rate"], 1e-4) for e in path_edges)
    likelihood = min(10.0, 10.0 / max(mtao, 1e-4))

    terminal_node = path_edges[-1][1]
    n_attrs = G.nodes[terminal_node]
    crit = float(n_attrs.get("criticality", 5))
    has_assets = 0.5 if n_attrs.get("data_assets") else 0.0
    priv_bonus = 0.5 if n_attrs.get("privilege") == "root" else 0.0
    impact = min(10.0, max(goal_base_impact, crit * 2.0 + has_assets + priv_bonus))

    risk = likelihood * impact

    node_seq = [path_edges[0][0]] + [e[1] for e in path_edges]
    vuln_seq = [e[2]["vuln_id"] for e in path_edges]
    tech_seq: List[str] = []
    for e in path_edges:
        for t in e[2].get("techniques", []):
            if t not in tech_seq:
                tech_seq.append(t)

    return {
        "hops": len(path_edges),
        "start_node": node_seq[0],
        "target_node": node_seq[-1],
        "node_sequence": " -> ".join(node_seq),
        "exploit_sequence": " -> ".join(vuln_seq),
        "techniques": ";".join(tech_seq),
        "mtao": round(mtao, 4),
        "likelihood": round(likelihood, 4),
        "impact": round(impact, 4),
        "risk": round(risk, 4),
        "edges": [
            {
                "src": u,
                "dst": v,
                "vuln_id": d["vuln_id"],
                "edge_type": d["edge_type"],
                "cvss": d["cvss"],
                "rate": d["rate"],
            }
            for u, v, d in path_edges
        ],
    }


# ---------------------------------------------------------------------------
# Attack Graph Visualization (Top 3 Paths Highlighted)
# ---------------------------------------------------------------------------
def render_attack_graph_png(
    G: nx.MultiDiGraph,
    ranked_paths: List[Dict[str, Any]],
    output_png: Path,
) -> None:
    """
    Render the reachable attack subgraph grouped by network zone with the top 3
    highest-risk attack paths highlighted in distinct colors.
    """
    top3 = ranked_paths[:3]
    top_edge_styles: Dict[Tuple[str, str], Tuple[str, float, str]] = {}
    palette = [
        ("#D62728", 3.2, "Rank #1 Highest-Risk Path"),
        ("#FF7F0E", 2.6, "Rank #2 Path"),
        ("#9467BD", 2.2, "Rank #3 Path"),
    ]

    active_nodes: Set[str] = set()
    for p in ranked_paths[:45]:
        for e in p["edges"]:
            active_nodes.add(e["src"])
            active_nodes.add(e["dst"])

    if len(active_nodes) < 10:
        for u, v in G.edges():
            active_nodes.add(u)
            active_nodes.add(v)

    for rank_idx in reversed(range(len(top3))):
        color, lw, label = palette[rank_idx]
        for e in top3[rank_idx]["edges"]:
            top_edge_styles[(e["src"], e["dst"])] = (color, lw, label)
            active_nodes.add(e["src"])
            active_nodes.add(e["dst"])

    sub = nx.DiGraph()
    for n in active_nodes:
        if n in G:
            sub.add_node(n, **G.nodes[n])

    for u, v, d in G.edges(data=True):
        if u in sub and v in sub:
            if not sub.has_edge(u, v) or d["rate"] > sub[u][v]["rate"]:
                sub.add_edge(u, v, **d)

    zone_x = {
        "internet": 0.0,
        "external": 0.0,
        "dmz": 1.6,
        "corp-lan": 3.2,
        "dev-lan": 3.5,
        "mgmt": 4.8,
        "server-lan": 6.4,
        "db-zone": 8.2,
        "unknown": 5.0,
    }
    zone_colors = {
        "internet": "#4E79A7",
        "external": "#4E79A7",
        "dmz": "#F28E2B",
        "corp-lan": "#59A14F",
        "dev-lan": "#76B7B2",
        "mgmt": "#EDC948",
        "server-lan": "#E15759",
        "db-zone": "#B07AA1",
        "unknown": "#BAB0AC",
    }

    buckets: Dict[float, List[str]] = defaultdict(list)
    for n, attrs in sub.nodes(data=True):
        z = str(attrs.get("zone", "unknown")).lower()
        x = zone_x.get(z, 5.0)
        buckets[x].append(n)

    pos: Dict[str, Tuple[float, float]] = {}
    for x, n_list in buckets.items():
        n_list.sort()
        count = len(n_list)
        for i, n in enumerate(n_list):
            y = (i - (count - 1) / 2.0) * 1.15
            pos[n] = (x, y)

    fig, ax = plt.subplots(figsize=(16, 10), dpi=180)
    ax.set_title(
        "ACME Retail Multi-Step Privilege Attack Graph (Top 3 Highest-Risk Paths Highlighted)",
        fontsize=14,
        fontweight="bold",
        pad=16,
    )

    bg_edges = [(u, v) for u, v in sub.edges() if (u, v) not in top_edge_styles]
    nx.draw_networkx_edges(
        sub,
        pos,
        edgelist=bg_edges,
        ax=ax,
        edge_color="#CCCCCC",
        width=1.0,
        alpha=0.55,
        arrows=True,
        arrowsize=11,
        connectionstyle="arc3,rad=0.06",
    )

    edge_labels: Dict[Tuple[str, str], str] = {}
    for (u, v), (color, lw, _) in top_edge_styles.items():
        if sub.has_edge(u, v):
            nx.draw_networkx_edges(
                sub,
                pos,
                edgelist=[(u, v)],
                ax=ax,
                edge_color=color,
                width=lw,
                alpha=0.95,
                arrows=True,
                arrowsize=16,
                connectionstyle="arc3,rad=0.08",
            )
            edge_labels[(u, v)] = sub[u][v].get("vuln_id", "")

    node_list = list(sub.nodes())
    node_colors = [zone_colors.get(str(sub.nodes[n].get("zone", "unknown")).lower(), "#BAB0AC") for n in node_list]
    nx.draw_networkx_nodes(
        sub,
        pos,
        nodelist=node_list,
        ax=ax,
        node_color=node_colors,
        node_size=950,
        edgecolors="#222222",
        linewidths=1.2,
    )

    labels = {n: n.replace("@", "\n@") for n in node_list}
    nx.draw_networkx_labels(sub, pos, labels=labels, ax=ax, font_size=7.5, font_weight="bold")
    nx.draw_networkx_edge_labels(
        sub,
        pos,
        edge_labels=edge_labels,
        ax=ax,
        font_size=7.0,
        font_color="#111111",
        bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="none", alpha=0.8),
    )

    legend_handles = [
        mpatches.Patch(color="#D62728", label="Top Path #1 (Highest Risk)"),
        mpatches.Patch(color="#FF7F0E", label="Top Path #2"),
        mpatches.Patch(color="#9467BD", label="Top Path #3"),
        mpatches.Patch(color="#4E79A7", label="Zone: Internet / External"),
        mpatches.Patch(color="#F28E2B", label="Zone: DMZ"),
        mpatches.Patch(color="#59A14F", label="Zone: Corp/Dev LAN"),
        mpatches.Patch(color="#EDC948", label="Zone: Mgmt"),
        mpatches.Patch(color="#E15759", label="Zone: Server LAN"),
        mpatches.Patch(color="#B07AA1", label="Zone: DB Zone"),
    ]
    ax.legend(handles=legend_handles, loc="upper left", fontsize=8.5, framealpha=0.92, ncol=2)
    ax.axis("off")
    plt.tight_layout()
    output_png.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_png, bbox_inches="tight")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Main Pipeline Runner
# ---------------------------------------------------------------------------
def run_attack_graph(
    network_path: Path,
    mapping_report_path: Path,
    output_dir: Path,
    max_hops: int = 6,
) -> Dict[str, Any]:
    t0 = time.perf_counter()

    raw_net = json.loads(network_path.read_text(encoding="utf-8"))
    net = unwrap_network(raw_net)

    cve_meta_map, attack_tech_map = load_cve_mapping(mapping_report_path)
    system_model_path = output_dir / "system_model.json"

    G, hosts_by_id = build_attack_graph(
        net, cve_meta_map, attack_tech_map, system_model_path=system_model_path
    )
    scenarios, goals = define_scenarios_and_goals(hosts_by_id, net=net)

    all_scored_paths: List[Dict[str, Any]] = []
    goal_summary_rows: List[Dict[str, Any]] = []
    path_idx = 0

    for s_id, s_info in scenarios.items():
        for g_id, g_info in goals.items():
            t_pair_start = time.perf_counter()
            raw_paths = enumerate_simple_paths_collapsed(
                G,
                start_nodes=s_info["start_nodes"],
                target_nodes=set(g_info["target_nodes"]),
                max_hops=max_hops,
            )
            pair_elapsed_ms = (time.perf_counter() - t_pair_start) * 1000.0

            scored_pair: List[Dict[str, Any]] = []
            for p_edges in raw_paths:
                scored = score_attack_path(p_edges, G, goal_base_impact=g_info["base_impact"])
                scored["scenario_id"] = s_id
                scored["scenario_name"] = s_info["name"]
                scored["goal_id"] = g_id
                scored["goal_name"] = g_info["name"]
                scored_pair.append(scored)

            scored_pair.sort(key=lambda r: (-r["risk"], r["mtao"], r["hops"]))

            for rank, row in enumerate(scored_pair, start=1):
                path_idx += 1
                row["path_id"] = f"P{path_idx:04d}"
                row["pair_rank"] = rank
                all_scored_paths.append(row)

            if scored_pair:
                best = scored_pair[0]
                min_mtao = min(r["mtao"] for r in scored_pair)
                max_likelihood = max(r["likelihood"] for r in scored_pair)
                max_impact = max(r["impact"] for r in scored_pair)
                max_risk = best["risk"]
                top_path_str = best["node_sequence"]
                top_exploits_str = best["exploit_sequence"]
            else:
                min_mtao = 0.0
                max_likelihood = 0.0
                max_impact = g_info["base_impact"]
                max_risk = 0.0
                top_path_str = "UNREACHABLE"
                top_exploits_str = ""

            goal_summary_rows.append(
                {
                    "scenario_id": s_id,
                    "scenario_name": s_info["name"],
                    "goal_id": g_id,
                    "goal_name": g_info["name"],
                    "path_count": len(scored_pair),
                    "min_mtao": round(min_mtao, 4),
                    "max_likelihood": round(max_likelihood, 4),
                    "max_impact": round(max_impact, 4),
                    "max_risk": round(max_risk, 4),
                    "top_path": top_path_str,
                    "top_exploits": top_exploits_str,
                    "compute_time_ms": round(pair_elapsed_ms, 2),
                }
            )

    all_scored_paths.sort(key=lambda r: (-r["risk"], r["mtao"], r["hops"]))
    for g_rank, row in enumerate(all_scored_paths, start=1):
        row["global_rank"] = g_rank

    total_elapsed_ms = (time.perf_counter() - t0) * 1000.0
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Write output/attack_graph.json
    ag_json_payload = {
        "metadata": {
            "model_type": "Topological Privilege-State MultiDiGraph + CTMC Risk",
            "privilege_methodology": "CVSS v3.1 Precondition/Postcondition Rules + Trust/Misconfig Modeling",
            "scalability_method": f"Host-Elementary Bounded DFS (max_hops={max_hops}) with Dominant Multi-Edge Collapse",
            "node_count": G.number_of_nodes(),
            "edge_count": G.number_of_edges(),
            "total_paths_enumerated": len(all_scored_paths),
            "computation_time_ms": round(total_elapsed_ms, 2),
        },
        "scenarios": scenarios,
        "goals": goals,
        "nodes": [{"id": n, **attrs} for n, attrs in G.nodes(data=True)],
        "edges": [{"src": u, "dst": v, **attrs} for u, v, attrs in G.edges(data=True)],
        "goal_risk_summary": goal_summary_rows,
        "top_25_paths": all_scored_paths[:25],
    }
    (output_dir / "attack_graph.json").write_text(
        json.dumps(ag_json_payload, indent=2), encoding="utf-8"
    )

    # 2. Write output/attack_paths.csv
    path_fields = [
        "global_rank",
        "path_id",
        "scenario_id",
        "goal_id",
        "pair_rank",
        "hops",
        "start_node",
        "target_node",
        "mtao",
        "likelihood",
        "impact",
        "risk",
        "node_sequence",
        "exploit_sequence",
        "techniques",
    ]
    with (output_dir / "attack_paths.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=path_fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(all_scored_paths)

    # 3. Write output/goal_risk_summary.csv
    summary_fields = [
        "scenario_id",
        "scenario_name",
        "goal_id",
        "goal_name",
        "path_count",
        "min_mtao",
        "max_likelihood",
        "max_impact",
        "max_risk",
        "top_path",
        "top_exploits",
        "compute_time_ms",
    ]
    with (output_dir / "goal_risk_summary.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(goal_summary_rows)

    # 4. Write output/attack_graph.png
    render_attack_graph_png(G, all_scored_paths, output_dir / "attack_graph.png")

    print(f"[AG] Privilege-State MultiDiGraph built: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")
    print(f"[AG] Enumerated {len(all_scored_paths)} attack paths across {len(goal_summary_rows)} (Scenario, Goal) pairs in {total_elapsed_ms:.2f} ms")
    for row in goal_summary_rows:
        print(
            f"  - ({row['scenario_id']}, {row['goal_id']}): paths={row['path_count']}, "
            f"min_MTAO={row['min_mtao']}, max_Risk={row['max_risk']} | top={row['top_path']}"
        )

    return ag_json_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate Multi-Step Attack Graph and CTMC Path Risk.")
    parser.add_argument("--network", type=Path, default=Path("network.json"))
    parser.add_argument("--mapping-report", type=Path, default=Path("output/cve_mapping_report.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    parser.add_argument("--max-hops", type=int, default=6)
    args = parser.parse_args()

    run_attack_graph(args.network, args.mapping_report, args.output_dir, max_hops=args.max_hops)
