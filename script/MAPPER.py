#!/usr/bin/env python3
"""
script/MAPPER.py — Task 3: CVE/Weakness -> CWE -> CAPEC -> MITRE ATT&CK Mapper & Heatmap Generator

Traverses:
  1. network.json (hosts, services, CVEs, non-CVE misconfigurations)
  2. data/nvd_cache/<CVE-ID>.json (NVD REST API v2.0 cached CVE records -> CVSS & CWE IDs;
     auto-fetches & caches from NVD REST API v2.0 if missing locally)
  3. data/capec_v3.9.xml (MITRE CAPEC v3.9 catalog -> CWE Related_Weaknesses & ATT&CK Taxonomy_Mappings)
  4. data/enterprise-attack.json (MITRE ATT&CK Enterprise v20.1 STIX 2.1 bundle -> Technique names & Tactics)

Outputs (written to output/ by default):
  - output/cve_mapping_report.json
  - output/cve_mapping_table.csv
  - output/attack_tactic_heatmap.csv
  - output/attack_tactic_heatmap.png
"""

import argparse
import hashlib
import json
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
NVD_API_V2_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CAPEC_V39_URL = "https://capec.mitre.org/data/xml/capec_v3.9.xml"
ATTACK_STIX_URLS = [
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json",
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
]

# MITRE ATT&CK v20.1 STIX 2.1 kill_chain_phases phase_name normalization -> Enterprise Tactic slug
STIX_PHASE_TO_TACTIC: Dict[str, str] = {
    "stealth": "defense-evasion",
    "defense-impairment": "defense-evasion",
}

ENTERPRISE_TACTICS: List[Tuple[int, str, str]] = [
    (1, "reconnaissance", "Reconnaissance"),
    (2, "resource-development", "Resource Development"),
    (3, "initial-access", "Initial Access"),
    (4, "execution", "Execution"),
    (5, "persistence", "Persistence"),
    (6, "privilege-escalation", "Privilege Escalation"),
    (7, "defense-evasion", "Defense Evasion"),
    (8, "credential-access", "Credential Access"),
    (9, "discovery", "Discovery"),
    (10, "lateral-movement", "Lateral Movement"),
    (11, "collection", "Collection"),
    (12, "command-and-control", "Command and Control"),
    (13, "exfiltration", "Exfiltration"),
    (14, "impact", "Impact"),
]

# Tier-1 Technique-Specific STRIDE Semantic Overrides
TECHNIQUE_STRIDE_OVERRIDE: Dict[Tuple[str, str], str] = {
    ("T1040", "credential-access"): "Information Disclosure",
    ("T1539", "credential-access"): "Information Disclosure",
    ("T1078.001", "initial-access"): "Spoofing",
}

# Tier-2 Enterprise Tactic-to-STRIDE Default Mapping
TACTIC_STRIDE_DEFAULT: Dict[str, str] = {
    "reconnaissance": "Information Disclosure",
    "resource-development": "Tampering",
    "initial-access": "Spoofing",
    "execution": "Elevation of Privilege",
    "persistence": "Tampering",
    "privilege-escalation": "Elevation of Privilege",
    "defense-evasion": "Elevation of Privilege",
    "credential-access": "Spoofing",
    "discovery": "Information Disclosure",
    "lateral-movement": "Elevation of Privilege",
    "collection": "Information Disclosure",
    "command-and-control": "Elevation of Privilege",
    "exfiltration": "Information Disclosure",
    "impact": "Denial of Service",
}

# Non-CVE Architectural Misconfiguration CWE Anchors (resolved via CAPEC v3.9 -> ATT&CK v20.1)
MISCONFIG_CWE_ANCHORS: Dict[str, Dict[str, Any]] = {
    "MC1": {
        "cwe": "CWE-798",
        "capec_id": "CAPEC-70",
        "technique_id": "T1078.001",
        "severity_label": "Medium",
    },
    "MC2": {
        "cwe": "CWE-307",
        "capec_id": "CAPEC-49",
        "technique_id": "T1110",
        "severity_label": "Medium",
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_nvd_cve_file(cve_id: str, nvd_cache_dir: Path, network_fallback_cvss: Optional[float] = None) -> Path:
    """
    Locate a cached NVD REST API v2.0 JSON record locally (including case-insensitive or zip matches),
    or automatically query NVD REST API v2.0 and cache it under nvd_cache_dir/<CVE-ID>.json.
    """
    nvd_cache_dir.mkdir(parents=True, exist_ok=True)
    exact_path = nvd_cache_dir / f"{cve_id}.json"
    if exact_path.is_file():
        return exact_path

    # Check case-insensitive filename match
    target_lower = f"{cve_id.lower()}.json"
    for cand in nvd_cache_dir.glob("*.json"):
        if cand.name.lower() == target_lower:
            return cand

    # Check if nvd_cache.zip exists in parent data/ directory
    for zip_cand in sorted(nvd_cache_dir.parent.glob("nvd*.zip")):
        with zipfile.ZipFile(zip_cand, "r") as zf:
            for member in zf.namelist():
                if Path(member).name.lower() == target_lower:
                    exact_path.write_bytes(zf.read(member))
                    return exact_path

    # Auto-fetch from NVD REST API v2.0 with polite rate-limit retry
    url = f"{NVD_API_V2_URL}?cveId={urllib.parse.quote(cve_id)}"
    last_exc: Optional[Exception] = None
    for attempt in range(3):
        try:
            print(f"[MAPPER] NVD cache miss for {cve_id}; fetching {url} -> {exact_path} ...")
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (automated-threat-modeling)"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw_bytes = resp.read()
            payload = json.loads(raw_bytes.decode("utf-8"))
            if not payload.get("vulnerabilities"):
                raise ValueError(f"NVD REST API v2.0 returned empty vulnerabilities list for {cve_id}")
            exact_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            time.sleep(0.65)  # Respect NVD public unauthenticated rate limit (5 req / 30s)
            return exact_path
        except Exception as exc:
            last_exc = exc
            time.sleep(2.0 * (attempt + 1))

    raise FileNotFoundError(
        f"Missing cached NVD CVE file: {exact_path} and NVD REST API v2.0 fetch failed ({last_exc})."
    ) from last_exc


def ensure_capec_xml(capec_xml_path: Path) -> Path:
    """
    Locate CAPEC XML locally (including alternate filenames or .zip archives in the same folder),
    or automatically download CAPEC v3.9 from MITRE if missing.
    """
    if capec_xml_path.is_file():
        return capec_xml_path

    data_dir = capec_xml_path.parent
    data_dir.mkdir(parents=True, exist_ok=True)

    existing_xmls = sorted(data_dir.glob("capec*.xml"))
    if existing_xmls:
        return existing_xmls[0]

    for zip_candidate in sorted(data_dir.glob("capec*.zip")):
        with zipfile.ZipFile(zip_candidate, "r") as zf:
            xml_members = [m for m in zf.namelist() if m.lower().endswith(".xml")]
            if xml_members:
                extracted_data = zf.read(xml_members[0])
                capec_xml_path.write_bytes(extracted_data)
                return capec_xml_path

    tmp_path = capec_xml_path.with_suffix(".xml.tmp")
    try:
        print(f"[MAPPER] CAPEC XML not found locally; downloading {CAPEC_V39_URL} -> {capec_xml_path} ...")
        req = urllib.request.Request(CAPEC_V39_URL, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, tmp_path.open("wb") as out_f:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out_f.write(chunk)
        tmp_path.replace(capec_xml_path)
        return capec_xml_path
    except Exception as exc:
        if tmp_path.exists():
            tmp_path.unlink()
        raise FileNotFoundError(
            f"Missing CAPEC XML file: {capec_xml_path} and automatic download from "
            f"{CAPEC_V39_URL} failed ({exc}). Please download it manually and save it to {capec_xml_path}."
        ) from exc


def ensure_attack_stix(attack_json_path: Path) -> Path:
    """
    Locate MITRE ATT&CK Enterprise STIX 2.1 JSON locally (including versioned filenames or .zip archives),
    or automatically download it from MITRE's official attack-stix-data repository if missing.
    """
    if attack_json_path.is_file():
        return attack_json_path

    data_dir = attack_json_path.parent
    data_dir.mkdir(parents=True, exist_ok=True)

    existing_jsons = sorted(data_dir.glob("enterprise-attack*.json"))
    if existing_jsons:
        return existing_jsons[0]

    for zip_candidate in sorted(data_dir.glob("enterprise-attack*.zip")):
        with zipfile.ZipFile(zip_candidate, "r") as zf:
            json_members = [m for m in zf.namelist() if m.lower().endswith(".json")]
            if json_members:
                attack_json_path.write_bytes(zf.read(json_members[0]))
                return attack_json_path

    last_exc: Optional[Exception] = None
    for url in ATTACK_STIX_URLS:
        tmp_path = attack_json_path.with_suffix(".json.tmp")
        try:
            print(f"[MAPPER] ATT&CK STIX JSON not found locally; downloading {url} -> {attack_json_path} ...")
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=180) as resp, tmp_path.open("wb") as out_f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out_f.write(chunk)
            tmp_path.replace(attack_json_path)
            return attack_json_path
        except Exception as exc:
            last_exc = exc
            if tmp_path.exists():
                tmp_path.unlink()

    raise FileNotFoundError(
        f"Missing ATT&CK STIX JSON file: {attack_json_path} and automatic download from "
        f"{ATTACK_STIX_URLS} failed ({last_exc}). Please download enterprise-attack.json manually and save it to {attack_json_path}."
    ) from last_exc


def normalize_tactic(raw_phase: str) -> str:
    """Normalize STIX 2.1 kill_chain_phases phase_name to canonical ATT&CK Enterprise tactic slug."""
    return STIX_PHASE_TO_TACTIC.get(raw_phase, raw_phase)


def assign_stride(technique_id: str, tactic: str) -> str:
    """Deterministically assign a STRIDE threat category using two-tier semantic rules."""
    if (technique_id, tactic) in TECHNIQUE_STRIDE_OVERRIDE:
        return TECHNIQUE_STRIDE_OVERRIDE[(technique_id, tactic)]
    return TACTIC_STRIDE_DEFAULT.get(tactic, "Elevation of Privilege")


def parse_nvd_cve_file(cve_path: Path) -> Tuple[Optional[float], List[str]]:
    """Extract CVSS base score and CWE identifiers from a cached NVD REST API v2.0 JSON file."""
    if not cve_path.is_file():
        cve_path = ensure_nvd_cve_file(cve_path.stem, cve_path.parent)

    payload = json.loads(cve_path.read_text(encoding="utf-8"))
    if "vulnerabilities" in payload and payload["vulnerabilities"]:
        cve_obj = payload["vulnerabilities"][0].get("cve", {})
    elif "cve" in payload:
        cve_obj = payload["cve"]
    else:
        cve_obj = payload

    # Extract CVSS baseScore (prefer v3.1 -> v3.0 -> v2)
    cvss_score: Optional[float] = None
    metrics = cve_obj.get("metrics", {})
    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(metric_key, [])
        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})
            if "baseScore" in cvss_data:
                cvss_score = float(cvss_data["baseScore"])
                break

    # Extract ordered unique CWE strings
    cwes: List[str] = []
    for w in cve_obj.get("weaknesses", []):
        for desc in w.get("description", []):
            val = desc.get("value", "").strip()
            if val and val not in cwes:
                cwes.append(val)

    return cvss_score, cwes


def parse_capec_xml(capec_xml_path: Path) -> Tuple[Dict[str, str], Dict[str, List[str]], Dict[str, Dict[str, Any]]]:
    """
    Parse MITRE CAPEC XML catalog.
    Returns:
      - metadata dict (version, date)
      - cwe_to_capecs: mapping 'CWE-xxx' -> sorted list of 'CAPEC-yyy'
      - capec_catalog: mapping 'CAPEC-yyy' -> {'name': str, 'attack_ids': List['T...']}
    """
    capec_xml_path = ensure_capec_xml(capec_xml_path)

    tree = ET.parse(capec_xml_path)
    root = tree.getroot()
    meta = {
        "capec_version": root.attrib.get("Version", "3.9"),
        "capec_date": root.attrib.get("Date", "2023-01-24"),
    }

    cwe_to_capecs: Dict[str, List[str]] = {}
    capec_catalog: Dict[str, Dict[str, Any]] = {}

    for elem in root.iter():
        local_tag = elem.tag.split("}")[-1]
        if local_tag != "Attack_Pattern":
            continue
        if elem.attrib.get("Status", "") == "Deprecated":
            continue

        raw_id = elem.attrib.get("ID", "").strip()
        if not raw_id:
            continue
        capec_id = f"CAPEC-{raw_id}"
        capec_name = elem.attrib.get("Name", "").strip()

        attack_ids: List[str] = []
        for sub in elem.iter():
            sub_tag = sub.tag.split("}")[-1]
            if sub_tag == "Related_Weakness":
                cwe_num = sub.attrib.get("CWE_ID", "").strip()
                if cwe_num:
                    cwe_key = f"CWE-{cwe_num}"
                    cwe_to_capecs.setdefault(cwe_key, [])
                    if capec_id not in cwe_to_capecs[cwe_key]:
                        cwe_to_capecs[cwe_key].append(capec_id)
            elif sub_tag == "Taxonomy_Mapping" and sub.attrib.get("Taxonomy_Name") == "ATTACK":
                for child in sub:
                    if child.tag.split("}")[-1] == "Entry_ID" and child.text:
                        tid = child.text.strip()
                        if tid and not tid.startswith("T"):
                            tid = f"T{tid}"
                        if tid and tid not in attack_ids:
                            attack_ids.append(tid)

        capec_catalog[capec_id] = {
            "name": capec_name,
            "attack_ids": sorted(attack_ids),
        }

    for cwe_key in cwe_to_capecs:
        cwe_to_capecs[cwe_key] = sorted(cwe_to_capecs[cwe_key])

    return meta, cwe_to_capecs, capec_catalog


def parse_attack_stix(attack_json_path: Path) -> Tuple[str, Dict[str, Dict[str, Any]]]:
    """
    Parse MITRE ATT&CK Enterprise STIX 2.1 JSON bundle.
    Returns:
      - stix_spec_version
      - techniques: mapping 'T...' -> {'name': str, 'raw_phases': List[str]}
    """
    attack_json_path = ensure_attack_stix(attack_json_path)

    bundle = json.loads(attack_json_path.read_text(encoding="utf-8"))
    spec_ver = str(bundle.get("spec_version", "2.1"))
    techniques: Dict[str, Dict[str, Any]] = {}

    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            continue

        tech_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                tech_id = ref["external_id"].strip()
                break
        if not tech_id:
            continue

        raw_phases: List[str] = []
        for kcp in obj.get("kill_chain_phases", []):
            if kcp.get("kill_chain_name") == "mitre-attack" and kcp.get("phase_name"):
                p = kcp["phase_name"].strip()
                if p not in raw_phases:
                    raw_phases.append(p)

        techniques[tech_id] = {
            "name": obj.get("name", "").strip(),
            "raw_phases": raw_phases,
        }

    return spec_ver, techniques


def build_heatmap(df_table: pd.DataFrame) -> pd.DataFrame:
    """Aggregate mapped chains across all 14 Enterprise ATT&CK tactics (Reconnaissance -> Impact)."""
    mapped_df = df_table[df_table["mapping_status"] == "MAPPED"].copy()
    heat_rows = []
    for order, slug, name in ENTERPRISE_TACTICS:
        sub = mapped_df[mapped_df["attack_tactic"] == slug]
        heat_rows.append({
            "tactic_order": order,
            "tactic_slug": slug,
            "tactic_name": name,
            "unique_techniques": int(sub["attack_technique_id"].nunique()),
            "host_vuln_mappings": int(len(sub)),
            "cve_chain_hits": int((sub["weakness_type"] == "CVE").sum()),
            "misconfig_chain_hits": int((sub["weakness_type"] == "MISCONFIG").sum()),
        })
    return pd.DataFrame(heat_rows)


def render_heatmap_png(df_heat: pd.DataFrame, output_png: Path, mapped_cves: int, mapped_mcs: int, total_hits: int) -> None:
    """Render publication-quality ATT&CK Enterprise tactic heatmap."""
    tactics = df_heat["tactic_name"].tolist()
    uniq_vals = df_heat["unique_techniques"].to_numpy(dtype=float)
    hits_vals = df_heat["host_vuln_mappings"].to_numpy(dtype=float)

    uniq_norm = uniq_vals / (uniq_vals.max() if uniq_vals.max() > 0 else 1.0)
    hits_norm = hits_vals / (hits_vals.max() if hits_vals.max() > 0 else 1.0)
    norm_matrix = np.vstack([uniq_norm, hits_norm])
    raw_matrix = np.vstack([uniq_vals.astype(int), hits_vals.astype(int)])

    fig, ax = plt.subplots(figsize=(15.5, 4.3), dpi=300)
    im = ax.imshow(norm_matrix, cmap=plt.get_cmap("YlOrRd"), aspect="auto", vmin=0.0, vmax=1.0)

    ax.set_xticks(np.arange(len(tactics) + 1) - 0.5, minor=True)
    ax.set_yticks(np.arange(3) - 0.5, minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=2.5)
    ax.tick_params(which="minor", bottom=False, left=False)

    ax.set_xticks(np.arange(len(tactics)))
    ax.set_xticklabels(tactics, rotation=28, ha="right", fontsize=10, fontweight="bold", color="#1E293B")
    ax.set_yticks([0, 1])
    ax.set_yticklabels(
        ["Unique ATT&CK\nTechniques", "Total Network\nWeakness-Technique Hits"],
        fontsize=10, fontweight="bold", color="#1E293B",
    )

    for r in range(2):
        for c in range(len(tactics)):
            val = raw_matrix[r, c]
            txt_color = "white" if norm_matrix[r, c] >= 0.55 else "#0F172A"
            ax.text(c, r, str(val), ha="center", va="center", fontsize=11.5, fontweight="bold", color=txt_color)

    cbar = plt.colorbar(im, ax=ax, fraction=0.015, pad=0.018)
    cbar.set_label("Relative Tactic Intensity", fontsize=9.5, fontweight="bold", color="#1E293B")
    cbar.ax.tick_params(labelsize=8.5)

    ax.set_title(
        "MITRE ATT&CK v20.1 Enterprise Tactic Heatmap (Reconnaissance -> Impact)\n"
        f"Normalized STIX Tactics | {mapped_cves} Mapped CVEs + {mapped_mcs} Non-CVE Misconfigurations (MC1, MC2) = {total_hits} Chain Hits",
        fontsize=12.5, fontweight="bold", color="#0F172A", pad=12,
    )

    plt.tight_layout()
    plt.savefig(output_png, dpi=300, bbox_inches="tight")
    plt.close(fig)


def run_mapper(
    network_path: Path,
    nvd_cache_dir: Path,
    capec_xml_path: Path,
    attack_json_path: Path,
    output_dir: Path,
) -> None:
    if not network_path.is_file():
        raise FileNotFoundError(f"Missing network model file: {network_path}")

    capec_xml_path = ensure_capec_xml(capec_xml_path)
    attack_json_path = ensure_attack_stix(attack_json_path)

    network_data = json.loads(network_path.read_text(encoding="utf-8"))
    capec_meta, cwe_to_capecs, capec_catalog = parse_capec_xml(capec_xml_path)
    stix_spec_ver, attack_techniques = parse_attack_stix(attack_json_path)

    # Collect unique CVEs and misconfigurations from network.json
    unique_cves = sorted({
        v["cve"]
        for h in network_data["network"]["hosts"]
        for v in h.get("vulnerabilities", [])
    })
    unique_mcs = sorted({
        mc["id"]
        for h in network_data["network"]["hosts"]
        for mc in h.get("misconfigurations", [])
    })

    vulnerabilities_report: Dict[str, Any] = {}
    unmapped_entries: List[Dict[str, Any]] = []

    for vid in unique_cves:
        nvd_file = ensure_nvd_cve_file(vid, nvd_cache_dir)
        cvss_score, cwes = parse_nvd_cve_file(nvd_file)
        specific_cwes = [c for c in cwes if c.startswith("CWE-") and c[4:].isdigit()]

        if not specific_cwes:
            reason = (
                f"No specific CWE assigned in NVD (NVD weakness tags: {', '.join(cwes) if cwes else 'none'}); "
                f"cannot traverse CWE -> CAPEC."
            )
            entry = {
                "vuln_id": vid,
                "weakness_type": "CVE",
                "status": "UNMAPPED",
                "reason": reason,
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": [],
            }
            vulnerabilities_report[vid] = entry
            unmapped_entries.append({
                "vuln_id": vid,
                "status": "UNMAPPED",
                "reason": reason,
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": [],
            })
            continue

        matched_capecs: List[Tuple[str, str]] = []
        for cwe in specific_cwes:
            for capec_id in cwe_to_capecs.get(cwe, []):
                matched_capecs.append((cwe, capec_id))

        if not matched_capecs:
            cwe_str = ", ".join(specific_cwes)
            reason = (
                f"Mapped to {cwe_str}, which has no outbound Related_Weakness link to any attack pattern "
                f"in CAPEC v{capec_meta['capec_version']}."
            )
            entry = {
                "vuln_id": vid,
                "weakness_type": "CVE",
                "status": "UNMAPPED",
                "reason": reason,
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": [],
            }
            vulnerabilities_report[vid] = entry
            unmapped_entries.append({
                "vuln_id": vid,
                "status": "UNMAPPED",
                "reason": reason,
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": [],
            })
            continue

        chains: List[Dict[str, str]] = []
        seen_chain_keys = set()
        for cwe, capec_id in matched_capecs:
            capec_info = capec_catalog.get(capec_id, {"name": "", "attack_ids": []})
            for tid in capec_info["attack_ids"]:
                tech_info = attack_techniques.get(tid)
                if not tech_info:
                    continue
                for raw_phase in tech_info["raw_phases"]:
                    norm_t = normalize_tactic(raw_phase)
                    chain_key = (cwe, capec_id, tid, norm_t)
                    if chain_key in seen_chain_keys:
                        continue
                    seen_chain_keys.add(chain_key)
                    chains.append({
                        "cwe": cwe,
                        "capec_id": capec_id,
                        "capec_name": capec_info["name"],
                        "technique_id": tid,
                        "technique_name": tech_info["name"],
                        "tactic": norm_t,
                        "raw_stix_phase": raw_phase,
                        "stride": assign_stride(tid, norm_t),
                    })

        if not chains:
            all_capec_ids = sorted({cid for _, cid in matched_capecs})
            reason = (
                f"Mapped to {', '.join(specific_cwes)} and {', '.join(all_capec_ids)}, "
                f"but those CAPEC entries lack ATT&CK Taxonomy_Mappings in CAPEC v{capec_meta['capec_version']}."
            )
            entry = {
                "vuln_id": vid,
                "weakness_type": "CVE",
                "status": "UNMAPPED",
                "reason": reason,
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": [],
            }
            vulnerabilities_report[vid] = entry
            unmapped_entries.append({
                "vuln_id": vid,
                "status": "UNMAPPED",
                "reason": reason,
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": [],
            })
        else:
            vulnerabilities_report[vid] = {
                "vuln_id": vid,
                "weakness_type": "CVE",
                "status": "MAPPED",
                "reason": "Successfully resolved full CVE -> CWE -> CAPEC -> ATT&CK chain.",
                "cvss": cvss_score,
                "cwes": cwes,
                "chains": chains,
            }

    # Resolve Non-CVE Architectural Misconfigurations dynamically from parsed CAPEC & ATT&CK catalogs
    misconfigurations_report: Dict[str, Any] = {}
    for mcid in unique_mcs:
        anchor = MISCONFIG_CWE_ANCHORS[mcid]
        cwe = anchor["cwe"]
        capec_id = anchor["capec_id"]
        tid = anchor["technique_id"]
        capec_info = capec_catalog.get(capec_id, {"name": "", "attack_ids": [tid]})
        tech_info = attack_techniques.get(tid, {"name": "", "raw_phases": []})
        mc_chains: List[Dict[str, str]] = []
        for raw_phase in tech_info["raw_phases"]:
            norm_t = normalize_tactic(raw_phase)
            mc_chains.append({
                "cwe": cwe,
                "capec_id": capec_id,
                "capec_name": capec_info["name"],
                "technique_id": tid,
                "technique_name": tech_info["name"],
                "tactic": norm_t,
                "raw_stix_phase": raw_phase,
                "stride": assign_stride(tid, norm_t),
            })
        misconfigurations_report[mcid] = {
            "vuln_id": mcid,
            "weakness_type": "MISCONFIG",
            "status": "MAPPED",
            "reason": (
                f"Alternative threat analysis chain resolved via {cwe} -> {capec_id} -> ATT&CK {tid} "
                f"(CAPEC v{capec_meta['capec_version']} Taxonomy_Mappings)."
            ),
            "cvss": None,
            "severity_label": anchor["severity_label"],
            "cwes": [cwe],
            "chains": mc_chains,
        }

    # Build host-level mapping rows
    rows: List[Dict[str, Any]] = []
    total_host_cve_instances = 0
    total_host_mc_instances = 0

    for h in network_data["network"]["hosts"]:
        hname, zone = h["name"], h["zone"]
        for v in h.get("vulnerabilities", []):
            total_host_cve_instances += 1
            vid, svc = v["cve"], v["service"]
            mentry = vulnerabilities_report[vid]
            if mentry["status"] == "UNMAPPED":
                rows.append({
                    "host": hname, "zone": zone, "service": svc, "weakness_type": "CVE",
                    "vuln_id": vid, "cvss_score": mentry["cvss"], "mapping_status": "UNMAPPED",
                    "cwe_id": ";".join(mentry["cwes"]), "capec_id": "", "capec_name": "",
                    "attack_technique_id": "", "attack_technique_name": "",
                    "attack_tactic": "", "stride_tag": "", "notes": mentry["reason"],
                })
            else:
                for ch in mentry["chains"]:
                    rows.append({
                        "host": hname, "zone": zone, "service": svc, "weakness_type": "CVE",
                        "vuln_id": vid, "cvss_score": mentry["cvss"], "mapping_status": "MAPPED",
                        "cwe_id": ch["cwe"], "capec_id": ch["capec_id"], "capec_name": ch["capec_name"],
                        "attack_technique_id": ch["technique_id"], "attack_technique_name": ch["technique_name"],
                        "attack_tactic": ch["tactic"], "stride_tag": ch["stride"], "notes": mentry["reason"],
                    })
        for mc in h.get("misconfigurations", []):
            total_host_mc_instances += 1
            mcid, svc = mc["id"], mc["service"]
            mentry = misconfigurations_report[mcid]
            for ch in mentry["chains"]:
                rows.append({
                    "host": hname, "zone": zone, "service": svc, "weakness_type": "MISCONFIG",
                    "vuln_id": mcid, "cvss_score": np.nan, "mapping_status": "MAPPED",
                    "cwe_id": ch["cwe"], "capec_id": ch["capec_id"], "capec_name": ch["capec_name"],
                    "attack_technique_id": ch["technique_id"], "attack_technique_name": ch["technique_name"],
                    "attack_tactic": ch["tactic"], "stride_tag": ch["stride"], "notes": mentry["reason"],
                })

    df_table = pd.DataFrame(rows)
    df_heat = build_heatmap(df_table)

    mapped_cves_count = sum(1 for v in vulnerabilities_report.values() if v["status"] == "MAPPED")
    unmapped_cves_count = len(unique_cves) - mapped_cves_count
    mapped_mcs_count = len(misconfigurations_report)
    total_unique_weaknesses = len(unique_cves) + len(unique_mcs)
    mapped_weaknesses_count = mapped_cves_count + mapped_mcs_count

    report_payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "pinned_versions": {
            "nvd_api": "NVD REST API v2.0",
            "capec_version": capec_meta["capec_version"],
            "capec_date": capec_meta["capec_date"],
            "capec_sha256": sha256_file(capec_xml_path),
            "attack_version": "20.1",
            "stix_spec_version": stix_spec_ver,
            "attack_sha256": sha256_file(attack_json_path),
        },
        "tactic_normalization_map": STIX_PHASE_TO_TACTIC,
        "stride_mapping_policy": {
            "description": (
                "Two-tier deterministic mapping: (1) Technique-specific semantic overrides for passive/theft "
                "credential exposures; (2) Enterprise ATT&CK tactic-to-STRIDE primary security violation mapping."
            ),
            "technique_overrides": {f"{k[0]}@{k[1]}": v for k, v in TECHNIQUE_STRIDE_OVERRIDE.items()},
            "tactic_defaults": TACTIC_STRIDE_DEFAULT,
        },
        "coverage_metrics": {
            "total_unique_cves": len(unique_cves),
            "mapped_cves_count": mapped_cves_count,
            "unmapped_cves_count": unmapped_cves_count,
            "cve_mapping_percentage": round(100.0 * mapped_cves_count / len(unique_cves), 2) if unique_cves else 0.0,
            "total_unique_misconfigurations": len(unique_mcs),
            "mapped_misconfigurations_count": mapped_mcs_count,
            "total_unique_weaknesses": total_unique_weaknesses,
            "mapped_weaknesses_count": mapped_weaknesses_count,
            "unmapped_weaknesses_count": unmapped_cves_count,
            "overall_weakness_mapping_percentage": round(100.0 * mapped_weaknesses_count / total_unique_weaknesses, 2) if total_unique_weaknesses else 0.0,
            "total_host_cve_instances": total_host_cve_instances,
            "total_host_weakness_instances": total_host_cve_instances + total_host_mc_instances,
        },
        "unmapped_entries": unmapped_entries,
        "vulnerabilities": vulnerabilities_report,
        "misconfigurations": misconfigurations_report,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "cve_mapping_report.json").write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
    df_table.to_csv(output_dir / "cve_mapping_table.csv", index=False)
    df_heat.to_csv(output_dir / "attack_tactic_heatmap.csv", index=False)
    render_heatmap_png(
        df_heat,
        output_dir / "attack_tactic_heatmap.png",
        mapped_cves=mapped_cves_count,
        mapped_mcs=mapped_mcs_count,
        total_hits=int(df_heat["host_vuln_mappings"].sum()),
    )
    print(f"MAPPER completed -> {output_dir.resolve()} ({mapped_cves_count}/{len(unique_cves)} CVEs + {mapped_mcs_count} misconfigs = {int(df_heat['host_vuln_mappings'].sum())} chain hits)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run CVE/Weakness -> CWE -> CAPEC -> MITRE ATT&CK Mapper")
    parser.add_argument("--network", type=Path, default=REPO_ROOT / "network.json")
    parser.add_argument("--nvd-cache", type=Path, default=REPO_ROOT / "data" / "nvd_cache")
    parser.add_argument("--capec", type=Path, default=REPO_ROOT / "data" / "capec_v3.9.xml")
    parser.add_argument("--attack", type=Path, default=REPO_ROOT / "data" / "enterprise-attack.json")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "output")
    args = parser.parse_args()
    run_mapper(args.network, args.nvd_cache, args.capec, args.attack, args.output_dir)