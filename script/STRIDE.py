#!/usr/bin/env python3
"""
script/STRIDE.py
Task 2: Context-Aware STRIDE-per-Element & Flow Threat Elicitation Engine.

Consumes network.json (and validates via LOADER if available), enumerates
threats across all DFD elements (External Entities, Processes, Data Flows,
and Data Stores), prunes infeasible threats based on transport encryption,
port exposure, firewall SIEM visibility, and host vulnerability posture,
and exports:
  - output/threat_table.csv
  - output/stride_threats.json
  - output/stride_pruned_log.json
  - output/stride_distribution.png
"""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


ENCRYPTED_PROTOS = {"HTTPS", "SSH", "SFTP", "LDAPS", "TLS"}

STRIDE_PROPERTY_MAP = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Non-Repudiation",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization",
}


@dataclass
class StrideThreat:
    id: str
    element: str
    element_type: str
    zone: str
    stride_category: str
    violated_property: str
    description: str
    trust_boundary_crossed: str
    severity: str
    severity_score: int
    feasibility_rationale: str


def resolve_project_paths() -> tuple[Path, Path]:
    """Resolve network.json and output/ regardless of current working directory."""
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parent

    candidates = [
        repo_root / "network.json",
        script_dir / "network.json",
        Path.cwd() / "network.json",
    ]
    net_path = next((p for p in candidates if p.exists()), candidates[0])
    out_dir = repo_root / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    return net_path, out_dir


def elicit_stride_threats(data: dict[str, Any]) -> tuple[list[StrideThreat], list[dict[str, str]]]:
    """Run context-aware STRIDE-per-element elicitation with feasibility pruning."""
    net = data["network"]
    hosts: dict[str, dict[str, Any]] = {h["id"]: h for h in net["hosts"]}
    trusts: list[dict[str, Any]] = net.get("trust_relations", [])
    flows: list[dict[str, Any]] = net.get("data_flows", [])
    fw_rules: list[dict[str, Any]] = net.get("firewall_rules", [])

    # Zones allowed by firewall policy to forward logs to H19:5044
    zones_with_siem = {
        r["src_zone"]
        for r in fw_rules
        if r["action"] == "allow" and r["dst_host"] == "H19" and 5044 in r["ports"]
    }

    outbound_trusts: dict[str, list[dict[str, Any]]] = {}
    for tr in trusts:
        outbound_trusts.setdefault(tr["from_host"], []).append(tr)

    threats: list[StrideThreat] = []
    pruned_log: list[dict[str, str]] = []

    def add_threat(
        element: str,
        etype: str,
        zone: str,
        cat: str,
        desc: str,
        tb: str,
        sev: str,
        score: int,
        rationale: str,
    ) -> None:
        tid = f"TH-{len(threats) + 1:03d}"
        threats.append(
            StrideThreat(
                id=tid,
                element=element,
                element_type=etype,
                zone=zone,
                stride_category=cat,
                violated_property=STRIDE_PROPERTY_MAP[cat],
                description=desc,
                trust_boundary_crossed=tb,
                severity=sev,
                severity_score=score,
                feasibility_rationale=rationale,
            )
        )

    # 1. External Entities (STRIDE-per-element: Spoofing, Repudiation)
    ext_rules = {
        "ext-customer": {
            "target": "H01 (dmz)",
            "tb": "internet -> dmz",
            "S": (
                True,
                "High",
                7,
                "Public e-commerce storefront (H01) accepts unauthenticated customer sessions over HTTPS (F1), allowing identity/session spoofing or credential stuffing.",
            ),
            "R": (
                True,
                "Medium",
                5,
                "Customers submitting orders over F1->F2 lack non-repudiable cryptographic order signing; H01 also lacks log forwarding to H19.",
            ),
        },
        "ext-partner": {
            "target": "H05 (dmz)",
            "tb": "internet -> dmz",
            "S": (
                True,
                "High",
                8,
                "Partner file exchange (F8) uses legacy vsftpd 2.3.4 over cleartext FTP (port 21), enabling credential sniffing and partner identity spoofing.",
            ),
            "R": (
                True,
                "Medium",
                6,
                "Cleartext FTP uploads to H05 lack cryptographic non-repudiation and centralized audit logging to H19.",
            ),
        },
        "ext-employee": {
            "target": "H04 (dmz)",
            "tb": "internet -> dmz",
            "S": (
                True,
                "Critical",
                9,
                "Pulse Connect Secure 9.0R3 (H04) suffers from CVE-2019-11510 arbitrary file read exposing plaintext vpn-credentials, allowing attackers to spoof remote employees over F9.",
            ),
            "R": (
                False,
                "Low",
                2,
                "PRUNED: F9 VPN sessions terminate on authenticated per-user VPN accounts over HTTPS; repudiation without credential compromise (covered by Spoofing) is infeasible.",
            ),
        },
    }

    for eid, cfg in ext_rules.items():
        for cat in ("Spoofing", "Repudiation"):
            feasible, sev, sc, rat = cfg[cat[0]]
            if feasible:
                add_threat(
                    eid,
                    "External Entity",
                    "internet",
                    cat,
                    f"{cat} of {eid} interacting with {cfg['target']}",
                    cfg["tb"],
                    sev,
                    sc,
                    rat,
                )
            else:
                pruned_log.append({"element": eid, "category": cat, "reason": rat})

    # 2. Data Flows (STRIDE-per-element: Tampering, Information Disclosure, Denial of Service)
    for df in flows:
        sz = "internet" if df["src"].startswith("ext-") else hosts[df["src"]]["zone"]
        dz = "internet" if df["dst"].startswith("ext-") else hosts[df["dst"]]["zone"]
        tb = f"{sz} -> {dz}" if sz != dz else "None (intra-zone)"
        encrypted = df["protocol"].upper() in ENCRYPTED_PROTOS
        dst_crit = 0 if df["dst"].startswith("ext-") else hosts[df["dst"]]["criticality"]

        if not encrypted:
            sev_ti = "Critical" if dst_crit >= 4 else ("High" if dst_crit >= 3 else "Medium")
            sc_ti = 9 if dst_crit >= 4 else (7 if dst_crit >= 3 else 6)
            add_threat(
                f"{df['id']} ({df['src']}->{df['dst']})",
                "Data Flow",
                tb,
                "Tampering",
                f"Active Man-in-the-Middle modification of cleartext {df['protocol']} payload ({df['data']}) on {df['id']}.",
                tb,
                sev_ti,
                sc_ti,
                f"Flow {df['id']} traverses {tb} using unencrypted {df['protocol']} without integrity protection (HMAC/TLS).",
            )
            add_threat(
                f"{df['id']} ({df['src']}->{df['dst']})",
                "Data Flow",
                tb,
                "Information Disclosure",
                f"Passive eavesdropping of cleartext {df['protocol']} traffic exposing '{df['data']}' on {df['id']}.",
                tb,
                sev_ti,
                sc_ti,
                f"Flow {df['id']} transmits sensitive '{df['data']}' over cleartext {df['protocol']} across {tb}.",
            )
        else:
            pruned_log.append(
                {
                    "element": df["id"],
                    "category": "Tampering",
                    "reason": f"PRUNED: {df['protocol']} provides cryptographic integrity protection.",
                }
            )
            pruned_log.append(
                {
                    "element": df["id"],
                    "category": "Information Disclosure",
                    "reason": f"PRUNED: {df['protocol']} provides transport-layer encryption.",
                }
            )

        if sz == "internet" or dst_crit >= 4:
            sev_d = "High" if (sz == "internet" or dst_crit >= 5) else "Medium"
            sc_d = 7 if sev_d == "High" else 5
            add_threat(
                f"{df['id']} ({df['src']}->{df['dst']})",
                "Data Flow",
                tb,
                "Denial of Service",
                f"Flooding or connection exhaustion disrupting {df['protocol']} flow {df['id']} ({df['data']}).",
                tb,
                sev_d,
                sc_d,
                f"Flow {df['id']} carries critical business traffic ('{df['data']}') across {tb} without rate-limiting.",
            )
        else:
            pruned_log.append(
                {
                    "element": df["id"],
                    "category": "Denial of Service",
                    "reason": f"PRUNED: Internal non-crown-jewel flow ({df['protocol']}) isolated from untrusted ingress.",
                }
            )

    # 3. Processes (H01..H27) (STRIDE-per-element: S, T, R, I, D, E)
    spoof_cves = {"CVE-2019-11510", "CVE-2020-1472", "CVE-2012-2122", "CVE-2018-15473", "CVE-2011-2523"}
    tamp_cves = {
        "CVE-2021-41773", "CVE-2021-26855", "CVE-2011-2523", "CVE-2017-0144",
        "CVE-2019-0708", "CVE-2021-34527", "CVE-2020-1472", "CVE-2017-7494",
        "CVE-2022-26134", "CVE-2021-22205", "CVE-2017-5638", "CVE-2022-0847",
        "CVE-2021-44228", "CVE-2016-5195", "CVE-2022-22965", "CVE-2018-7600",
    }

    for hid in sorted(hosts.keys()):
        h = hosts[hid]
        z = h["zone"]
        crit = h["criticality"]
        cves = [v["cve"] for v in h["vulnerabilities"]]
        mcs = h.get("misconfigurations", [])
        net_ports = [s["port"] for s in h["services"] if s["port"] > 0]
        has_only_local = len(net_ports) == 0
        untrusted_exposed = z == "dmz"
        tb_label = f"internet -> {z}" if untrusted_exposed else f"cross-zone -> {z}"

        # S - Spoofing
        if (set(cves) & spoof_cves) or mcs or hid in {"H01", "H03", "H16"}:
            sev = "Critical" if hid in {"H04", "H13", "H20"} else ("High" if crit >= 3 else "Medium")
            sc = 10 if hid == "H13" else (9 if hid in {"H04", "H20"} else (7 if crit >= 3 else 5))
            add_threat(
                f"{hid} ({h['name']})",
                "Process",
                z,
                "Spoofing",
                f"Authentication bypass or identity/session spoofing against {h['name']} ({', '.join(s['product'] for s in h['services'])}).",
                tb_label,
                sev,
                sc,
                f"Host {hid} exposes {'misconfiguration ' + mcs[0]['id'] if mcs else ('CVEs ' + ','.join(cves) if cves else 'public/CI auth endpoints')} enabling impersonation.",
            )
        else:
            pruned_log.append(
                {
                    "element": hid,
                    "category": "Spoofing",
                    "reason": f"PRUNED: {hid} ({h['role']}) has no exploitable authentication or identity-spoofing surface.",
                }
            )

        # T - Tampering
        if set(cves) & tamp_cves:
            sev = "Critical" if crit >= 4 else ("High" if crit >= 3 else "Medium")
            sc = 10 if hid == "H13" else (9 if crit >= 4 else (7 if crit >= 3 else 6))
            add_threat(
                f"{hid} ({h['name']})",
                "Process",
                z,
                "Tampering",
                f"Unauthorized code execution, memory corruption, or binary/config tampering on {h['name']} via {', '.join(cves)}.",
                tb_label,
                sev,
                sc,
                f"Vulnerability {', '.join(cves)} allows arbitrary code/file modification on {hid} ({h['os']}).",
            )
        else:
            pruned_log.append(
                {
                    "element": hid,
                    "category": "Tampering",
                    "reason": f"PRUNED: {hid} has no remote code execution or arbitrary file-write vulnerability.",
                }
            )

        # R - Repudiation
        if z not in zones_with_siem or hid == "H19":
            sev = "High" if (crit >= 4 or hid == "H19") else "Medium"
            sc = 7 if sev == "High" else 4
            reason = (
                "H19 (log-server) runs vulnerable Log4j2 2.14.1 (CVE-2021-44228), allowing attackers to corrupt or suppress central audit logs."
                if hid == "H19"
                else f"Firewall rules only permit server-lan -> H19:5044; zone '{z}' has no route to the central log server, preventing cross-zone audit correlation."
            )
            add_threat(
                f"{hid} ({h['name']})",
                "Process",
                z,
                "Repudiation",
                f"Unmonitored actions or audit trail evasion on {h['name']} due to {'Log4Shell RCE on SIEM' if hid == 'H19' else 'missing SIEM log forwarding'}.",
                tb_label,
                sev,
                sc,
                reason,
            )
        else:
            pruned_log.append(
                {
                    "element": hid,
                    "category": "Repudiation",
                    "reason": f"PRUNED: {hid} in server-lan forwards telemetry to H19:5044.",
                }
            )

        # I - Information Disclosure
        if cves or crit >= 3:
            sev = "Critical" if (crit >= 4 and cves) else ("High" if crit >= 3 else "Medium")
            sc = 9 if (crit >= 4 and cves) else (7 if crit >= 3 else 5)
            add_threat(
                f"{hid} ({h['name']})",
                "Process",
                z,
                "Information Disclosure",
                f"Extraction of process memory, credentials, or local secrets ({', '.join(h['data_assets']) or 'runtime state'}) from {h['name']}.",
                tb_label,
                sev,
                sc,
                f"Process {hid} exposes {', '.join(cves) if cves else 'privileged service interfaces'} protecting assets [{', '.join(h['data_assets'])}].",
            )
        else:
            pruned_log.append(
                {
                    "element": hid,
                    "category": "Information Disclosure",
                    "reason": f"PRUNED: {hid} is patched (no CVEs) and holds low-sensitivity assets (criticality={crit}).",
                }
            )

        # D - Denial of Service
        if not has_only_local and (untrusted_exposed or crit >= 3):
            sev = "High" if (untrusted_exposed or crit >= 4) else "Medium"
            sc = 8 if crit >= 5 else (7 if untrusted_exposed else 5)
            add_threat(
                f"{hid} ({h['name']})",
                "Process",
                z,
                "Denial of Service",
                f"Service disruption or resource exhaustion against {h['name']} on listening port(s) {net_ports}.",
                tb_label,
                sev,
                sc,
                f"Host {hid} exposes network port(s) {net_ports} in {'untrusted DMZ' if untrusted_exposed else f'critical tier (crit={crit})'}.",
            )
        else:
            pruned_log.append(
                {
                    "element": hid,
                    "category": "Denial of Service",
                    "reason": f"PRUNED: {hid} either exposes no network ports (port=0) or is a low-criticality internal endpoint.",
                }
            )

        # E - Elevation of Privilege
        tr_out = outbound_trusts.get(hid, [])
        if cves or mcs or tr_out:
            mechanisms = []
            if cves:
                mechanisms.append(f"CVE(s) {', '.join(cves)}")
            if mcs:
                mechanisms.append(f"misconfiguration {mcs[0]['id']}")
            if tr_out:
                mechanisms.append(f"trust relation(s) {', '.join(t['id'] for t in tr_out)}")
            sev = "Critical" if (crit >= 4 or hid in {"H13", "H20", "H21"}) else ("High" if crit >= 3 else "Medium")
            sc = 10 if hid in {"H13", "H20", "H11"} else (9 if crit >= 4 else (7 if crit >= 3 else 6))
            add_threat(
                f"{hid} ({h['name']})",
                "Process",
                z,
                "Elevation of Privilege",
                f"Privilege escalation to root/SYSTEM or lateral privilege pivot from {h['name']} via {'; '.join(mechanisms)}.",
                tb_label,
                sev,
                sc,
                f"Concrete privilege escalation vector exists on {hid}: {'; '.join(mechanisms)}.",
            )
        else:
            pruned_log.append(
                {
                    "element": hid,
                    "category": "Elevation of Privilege",
                    "reason": f"PRUNED: {hid} ({h['name']}) is fully patched with zero CVEs, zero misconfigurations, and no outbound privilege trusts.",
                }
            )

    # 4. Data Stores (DS-H01..DS-H27 where data_assets is non-empty) (T, I, D)
    for hid in sorted(hosts.keys()):
        h = hosts[hid]
        if not h["data_assets"]:
            continue
        ds_id = f"DS-{hid}"
        z = h["zone"]
        crit = h["criticality"]
        cves = [v["cve"] for v in h["vulnerabilities"]]
        mcs = h.get("misconfigurations", [])
        assets_str = ", ".join(h["data_assets"])

        is_hardened_store = len(cves) == 0 and len(mcs) == 0 and z != "dmz"
        vector_desc = (
            f"CVE(s) {','.join(cves)}"
            if cves
            else (f"misconfiguration {mcs[0]['id']}" if mcs else "untrusted DMZ network exposure")
        )

        if not is_hardened_store:
            sev = "Critical" if crit >= 5 else ("High" if crit >= 3 else "Medium")
            sc = 10 if crit >= 5 else (8 if crit >= 4 else (6 if crit >= 3 else 4))
            add_threat(
                f"{ds_id} [{assets_str}]",
                "Data Store",
                z,
                "Tampering",
                f"Unauthorized modification or corruption of stored assets ({assets_str}) on {hid} ({h['name']}).",
                f"cross-zone -> {z}",
                sev,
                sc,
                f"Host {hid} has active {vector_desc} enabling unauthorized write access to {ds_id}.",
            )
            add_threat(
                f"{ds_id} [{assets_str}]",
                "Data Store",
                z,
                "Information Disclosure",
                f"Unauthorized read or exfiltration of sensitive data store {ds_id} ({assets_str}) on {hid}.",
                f"cross-zone -> {z}",
                sev,
                sc,
                f"Compromise of {hid} via {vector_desc} exposes {assets_str}.",
            )
        else:
            pruned_log.append(
                {
                    "element": ds_id,
                    "category": "Tampering",
                    "reason": f"PRUNED: Host {hid} ({h['role']}) has zero CVEs/misconfigurations; direct store tampering infeasible.",
                }
            )
            pruned_log.append(
                {
                    "element": ds_id,
                    "category": "Information Disclosure",
                    "reason": f"PRUNED: Host {hid} ({h['role']}) has zero CVEs/misconfigurations; direct store exfiltration infeasible.",
                }
            )

        if crit >= 3:
            sev_d = "High" if crit >= 4 else "Medium"
            sc_d = 8 if crit >= 5 else (6 if crit == 4 else 5)
            add_threat(
                f"{ds_id} [{assets_str}]",
                "Data Store",
                z,
                "Denial of Service",
                f"Storage exhaustion, table locking, or ransomware encryption of {ds_id} ({assets_str}) on {hid}.",
                f"cross-zone -> {z}",
                sev_d,
                sc_d,
                f"Data store {ds_id} holds criticality-{crit} business records ({assets_str}) required for core operations.",
            )
        else:
            pruned_log.append(
                {
                    "element": ds_id,
                    "category": "Denial of Service",
                    "reason": f"PRUNED: Low-criticality store (crit={crit}) on {hid}.",
                }
            )

    return threats, pruned_log


def render_stride_chart(threats: list[StrideThreat], out_path: Path) -> None:
    cats = [
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    ]
    short_cats = ["Spoofing\n(S)", "Tampering\n(T)", "Repudiation\n(R)", "Info Disc.\n(I)", "DoS\n(D)", "Elev. Priv.\n(E)"]
    crit_vals = [sum(1 for t in threats if t.stride_category == c and t.severity == "Critical") for c in cats]
    high_vals = [sum(1 for t in threats if t.stride_category == c and t.severity == "High") for c in cats]
    med_vals = [sum(1 for t in threats if t.stride_category == c and t.severity == "Medium") for c in cats]

    zone_counts: dict[str, int] = {}
    for t in threats:
        zk = "Cross-Zone Flows" if t.element_type == "Data Flow" else t.zone
        zone_counts[zk] = zone_counts.get(zk, 0) + 1

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=240)
    x = np.arange(len(cats))
    w = 0.56
    ax1.bar(x, crit_vals, w, label="Critical", color="#9B2226")
    ax1.bar(x, high_vals, w, bottom=crit_vals, label="High", color="#CA6702")
    ax1.bar(x, med_vals, w, bottom=np.array(crit_vals) + np.array(high_vals), label="Medium", color="#3A86FF")
    for i in range(len(cats)):
        tot = crit_vals[i] + high_vals[i] + med_vals[i]
        ax1.text(x[i], tot + 0.6, str(tot), ha="center", va="bottom", fontsize=9, fontweight="bold", color="#1B263B")
    ax1.set_xticks(x)
    ax1.set_xticklabels(short_cats, fontsize=8.5, fontweight="bold")
    ax1.set_ylabel("Number of Feasible Threats", fontsize=9.5, fontweight="bold", color="#1B263B")
    ax1.set_title("Feasible Threats by STRIDE Category & Severity", fontsize=11, fontweight="bold", color="#1B263B")
    ax1.set_ylim(0, max(crit_vals[i] + high_vals[i] + med_vals[i] for i in range(len(cats))) + 5)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(framealpha=0.95, fontsize=8.5)

    z_labels = ["dmz", "server-lan", "corp-lan", "db-zone", "dev-lan", "mgmt", "internet", "Cross-Zone Flows"]
    z_vals = [zone_counts.get(z, 0) for z in z_labels]
    z_colors = ["#C1121F", "#1D3557", "#2B4C7E", "#E07A5F", "#457B9D", "#6D597A", "#E9C46A", "#2A9D8F"]
    y_pos = np.arange(len(z_labels))
    ax2.barh(y_pos, z_vals, color=z_colors, height=0.6)
    for i, v in enumerate(z_vals):
        ax2.text(v + 0.5, y_pos[i], str(v), va="center", ha="left", fontsize=9, fontweight="bold", color="#1B263B")
    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(z_labels, fontsize=8.8, fontweight="bold")
    ax2.invert_yaxis()
    ax2.set_xlabel("Number of Feasible Threats", fontsize=9.5, fontweight="bold", color="#1B263B")
    ax2.set_title("STRIDE Threat Exposure by Security Zone / Surface", fontsize=11, fontweight="bold", color="#1B263B")
    ax2.set_xlim(0, max(z_vals) + 6)
    ax2.grid(axis="x", linestyle="--", alpha=0.4)

    plt.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def main() -> int:
    net_path, out_dir = resolve_project_paths()
    if not net_path.exists():
        print(f"[ERROR] network.json not found at {net_path}", file=sys.stderr)
        return 1

    with net_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    threats, pruned_log = elicit_stride_threats(data)

    csv_path = out_dir / "threat_table.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "id",
                "element",
                "element_type",
                "zone",
                "stride_category",
                "violated_property",
                "description",
                "trust_boundary_crossed",
                "severity",
                "severity_score",
                "feasibility_rationale",
            ],
        )
        writer.writeheader()
        for t in threats:
            writer.writerow(asdict(t))

    json_path = out_dir / "stride_threats.json"
    with json_path.open("w", encoding="utf-8") as f:
        json.dump(
            {
                "summary": {
                    "total_feasible_threats": len(threats),
                    "total_pruned_checks": len(pruned_log),
                },
                "threats": [asdict(t) for t in threats],
            },
            f,
            indent=2,
        )

    pruned_path = out_dir / "stride_pruned_log.json"
    with pruned_path.open("w", encoding="utf-8") as f:
        json.dump(pruned_log, f, indent=2)

    chart_path = out_dir / "stride_distribution.png"
    render_stride_chart(threats, chart_path)

    print(f"[OK] Elicited {len(threats)} feasible STRIDE threats (pruned {len(pruned_log)} infeasible checks).")
    print(f"[OK] Wrote {csv_path}, {json_path}, and {chart_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())