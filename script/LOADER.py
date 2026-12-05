"""
LOADER.py — Task 1: System Modeling, Validation, DFD Generation & Reachability Analysis.

Parses and strictly validates `network.json`, extracts Data Flow Diagram (DFD) elements
(External Entities, Processes, Data Stores, Data Flows, Trust Boundaries), computes the
27x27 host-to-host and internet-to-host reachability matrices under documented network
assumptions, and renders Level-0 and Level-1 DFD diagrams.
"""

from __future__ import annotations

import argparse
import csv
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")  # Headless rendering for CI/CLI environments
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches


VALID_PRIVILEGES = {"none", "user", "root"}
VALID_ACTIONS = {"allow", "deny"}
VALID_MITIGATION_TYPES = {
    "patch",
    "block_flow",
    "remove_trust",
    "scale_time",
    "fix_misconfig",
    "detect_only",
}
VALID_CIA_PROPERTIES = {"confidentiality", "integrity", "availability"}


class NetworkValidationError(ValueError):
    """Raised when network.json fails schema or referential integrity checks."""


@dataclass
class DFDElement:
    id: str
    label: str
    element_type: str  # external_entity | process | data_store
    zone: str
    trusted: bool
    criticality: int = 0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DFDFlow:
    id: str
    src: str
    dst: str
    protocol: str
    data: str
    src_zone: str
    dst_zone: str
    crosses_trust_boundary: bool
    encrypted: bool


class SystemModel:
    """Validated representation of the enterprise network, DFD, and reachability."""

    # Modeling assumptions documented in Report Section 1
    ASSUMPTIONS = {
        "intra_zone_trusted_reachability": (
            "Hosts within the same trusted internal zone (corp-lan, server-lan, dev-lan, "
            "db-zone, mgmt) reside on flat switched VLANs and can reach each other on all "
            "exposed network ports (port > 0) unless explicitly blocked."
        ),
        "intra_zone_untrusted_isolation": (
            "Hosts in untrusted zones (internet, dmz) do not have implicit lateral "
            "reachability to peer hosts in the same zone unless permitted by firewall rules."
        ),
        "default_firewall_deny": (
            "Inter-zone traffic follows a default-deny posture; only explicit 'allow' rules "
            "in firewall_rules permit cross-zone network connections."
        ),
        "local_service_port_zero": (
            "Services configured with port=0 (e.g., sudo, polkit, Linux kernel) represent "
            "local attack surfaces exploitable only after obtaining at least 'user' privilege "
            "on that specific host."
        ),
        "encrypted_protocols": (
            "HTTPS and SSH are treated as transport-encrypted protocols; HTTP, FTP, SMBv1, "
            "LDAP (389), MySQL (3306), PostgreSQL (5432), and Logstash (5044) are treated as "
            "cleartext unless encapsulated."
        ),
    }

    ENCRYPTED_PROTOCOLS = {"HTTPS", "SSH", "SFTP", "LDAPS", "TLS"}

    def __init__(self, raw_data: dict[str, Any]) -> None:
        self.raw = raw_data
        self.validate()

        self.metadata: dict[str, Any] = raw_data["metadata"]
        net = raw_data["network"]
        self.zones: dict[str, dict[str, Any]] = {z["id"]: z for z in net["zones"]}
        self.hosts: dict[str, dict[str, Any]] = {h["id"]: h for h in net["hosts"]}
        self.firewall_rules: list[dict[str, Any]] = net["firewall_rules"]
        self.trust_relations: dict[str, dict[str, Any]] = {
            t["id"]: t for t in net["trust_relations"]
        }
        self.data_flows: list[dict[str, Any]] = net["data_flows"]
        self.scenarios: list[dict[str, Any]] = raw_data["attacker_scenarios"]
        self.goals: list[dict[str, Any]] = raw_data["goals"]
        self.mitigations: list[dict[str, Any]] = raw_data["mitigations"]
        self.total_mitigation_cost: float = float(raw_data["total_mitigation_cost"])

        self.dfd_elements: list[DFDElement] = []
        self.dfd_flows: list[DFDFlow] = []
        self.reachability: dict[str, dict[str, list[int]]] = {}
        self.internet_reachability: dict[str, list[int]] = {}

        self._build_dfd()
        self._compute_reachability()

    def validate(self) -> None:
        """Strictly validate schema types, ranges, and cross-references."""
        if not isinstance(self.raw, dict):
            raise NetworkValidationError("Root JSON payload must be an object.")

        required_top = {
            "metadata",
            "network",
            "attacker_scenarios",
            "goals",
            "mitigations",
            "total_mitigation_cost",
        }
        missing_top = required_top - set(self.raw.keys())
        if missing_top:
            raise NetworkValidationError(f"Missing top-level keys: {sorted(missing_top)}")

        net = self.raw["network"]
        if not isinstance(net, dict):
            raise NetworkValidationError("'network' must be an object.")

        for key in ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows"):
            if key not in net or not isinstance(net[key], list):
                raise NetworkValidationError(f"'network.{key}' must be a non-null list.")

        # 1. Validate Zones
        zone_ids: set[str] = set()
        for z in net["zones"]:
            if not isinstance(z, dict) or "id" not in z or "trusted" not in z:
                raise NetworkValidationError(f"Malformed zone entry: {z}")
            if not isinstance(z["id"], str) or not z["id"].strip():
                raise NetworkValidationError(f"Invalid zone id: {z}")
            if not isinstance(z["trusted"], bool):
                raise NetworkValidationError(f"Zone '{z['id']}' 'trusted' must be boolean.")
            if z["id"] in zone_ids:
                raise NetworkValidationError(f"Duplicate zone id: '{z['id']}'")
            zone_ids.add(z["id"])

        # 2. Validate Hosts, Services, CVEs, Accounts, Misconfigurations
        host_ids: set[str] = set()
        misconfig_ids: set[str] = set()
        host_cves: set[tuple[str, str]] = set()

        for h in net["hosts"]:
            req_h = {
                "id",
                "name",
                "zone",
                "os",
                "role",
                "criticality",
                "services",
                "vulnerabilities",
                "accounts",
                "data_assets",
            }
            missing_h = req_h - set(h.keys())
            if missing_h:
                raise NetworkValidationError(
                    f"Host '{h.get('id', '?')}' missing fields: {sorted(missing_h)}"
                )
            hid = h["id"]
            if hid in host_ids:
                raise NetworkValidationError(f"Duplicate host id: '{hid}'")
            host_ids.add(hid)

            if h["zone"] not in zone_ids:
                raise NetworkValidationError(
                    f"Host '{hid}' references unknown zone '{h['zone']}'"
                )
            if not isinstance(h["criticality"], int) or not (1 <= h["criticality"] <= 5):
                raise NetworkValidationError(
                    f"Host '{hid}' criticality must be integer 1..5, got {h['criticality']}"
                )

            service_names: set[str] = set()
            for svc in h["services"]:
                if not {"name", "product", "version", "port"} <= set(svc.keys()):
                    raise NetworkValidationError(f"Malformed service on '{hid}': {svc}")
                port = svc["port"]
                if not isinstance(port, int) or not (0 <= port <= 65535):
                    raise NetworkValidationError(
                        f"Invalid port {port} on host '{hid}' service '{svc['name']}'"
                    )
                service_names.add(svc["name"])

            for vuln in h["vulnerabilities"]:
                if not {"cve", "service"} <= set(vuln.keys()):
                    raise NetworkValidationError(f"Malformed vulnerability on '{hid}': {vuln}")
                if not str(vuln["cve"]).startswith("CVE-"):
                    raise NetworkValidationError(
                        f"Invalid CVE identifier '{vuln['cve']}' on '{hid}'"
                    )
                if vuln["service"] not in service_names:
                    raise NetworkValidationError(
                        f"Vulnerability '{vuln['cve']}' on '{hid}' references undefined "
                        f"service '{vuln['service']}'"
                    )
                host_cves.add((hid, vuln["cve"]))

            for acc in h["accounts"]:
                if acc.get("privilege") not in VALID_PRIVILEGES - {"none"}:
                    raise NetworkValidationError(
                        f"Invalid account privilege '{acc.get('privilege')}' on '{hid}'"
                    )

            for mc in h.get("misconfigurations", []):
                if not {"id", "description", "service", "grants"} <= set(mc.keys()):
                    raise NetworkValidationError(f"Malformed misconfiguration on '{hid}': {mc}")
                if mc["id"] in misconfig_ids:
                    raise NetworkValidationError(f"Duplicate misconfiguration id: '{mc['id']}'")
                if mc["service"] not in service_names:
                    raise NetworkValidationError(
                        f"Misconfig '{mc['id']}' references unknown service '{mc['service']}'"
                    )
                if mc["grants"] not in VALID_PRIVILEGES - {"none"}:
                    raise NetworkValidationError(
                        f"Misconfig '{mc['id']}' grants invalid privilege '{mc['grants']}'"
                    )
                misconfig_ids.add(mc["id"])

        expected_hosts = self.raw["metadata"].get("hosts")
        if expected_hosts is not None and len(host_ids) != expected_hosts:
            raise NetworkValidationError(
                f"Metadata claims {expected_hosts} hosts, found {len(host_ids)}."
            )

        # 3. Validate Firewall Rules
        for idx, rule in enumerate(net["firewall_rules"]):
            req_r = {"src_zone", "src_host", "dst_zone", "dst_host", "ports", "action"}
            if not req_r <= set(rule.keys()):
                raise NetworkValidationError(f"Firewall rule #{idx} missing required keys: {rule}")
            if rule["src_zone"] not in zone_ids or rule["dst_zone"] not in zone_ids:
                raise NetworkValidationError(f"Firewall rule #{idx} references unknown zone: {rule}")
            if rule["src_host"] != "*" and rule["src_host"] not in host_ids:
                raise NetworkValidationError(
                    f"Firewall rule #{idx} unknown src_host '{rule['src_host']}'"
                )
            if rule["dst_host"] != "*" and rule["dst_host"] not in host_ids:
                raise NetworkValidationError(
                    f"Firewall rule #{idx} unknown dst_host '{rule['dst_host']}'"
                )
            if rule["action"] not in VALID_ACTIONS:
                raise NetworkValidationError(
                    f"Firewall rule #{idx} invalid action '{rule['action']}'"
                )
            if not isinstance(rule["ports"], list) or not all(
                isinstance(p, int) and 1 <= p <= 65535 for p in rule["ports"]
            ):
                raise NetworkValidationError(f"Firewall rule #{idx} invalid ports: {rule['ports']}")

        # 4. Validate Trust Relations
        trust_ids: set[str] = set()
        for tr in net["trust_relations"]:
            if not {"id", "from_host", "to_host", "type", "grants"} <= set(tr.keys()):
                raise NetworkValidationError(f"Malformed trust relation: {tr}")
            if tr["id"] in trust_ids:
                raise NetworkValidationError(f"Duplicate trust id: '{tr['id']}'")
            trust_ids.add(tr["id"])
            if tr["from_host"] not in host_ids or tr["to_host"] not in host_ids:
                raise NetworkValidationError(
                    f"Trust '{tr['id']}' references unknown host ({tr['from_host']} -> {tr['to_host']})"
                )
            if tr["grants"] not in VALID_PRIVILEGES - {"none"}:
                raise NetworkValidationError(
                    f"Trust '{tr['id']}' grants invalid privilege '{tr['grants']}'"
                )

        # 5. Validate Data Flows
        flow_ids: set[str] = set()
        for df in net["data_flows"]:
            if not {"id", "src", "dst", "protocol", "data"} <= set(df.keys()):
                raise NetworkValidationError(f"Malformed data flow: {df}")
            if df["id"] in flow_ids:
                raise NetworkValidationError(f"Duplicate data flow id: '{df['id']}'")
            flow_ids.add(df["id"])
            for endpoint in (df["src"], df["dst"]):
                if endpoint not in host_ids and not str(endpoint).startswith("ext-"):
                    raise NetworkValidationError(
                        f"Data flow '{df['id']}' references unknown endpoint '{endpoint}'"
                    )

        # 6. Validate Attacker Scenarios & Goals
        for sc in self.raw["attacker_scenarios"]:
            if not {"id", "name", "initial_privilege"} <= set(sc.keys()):
                raise NetworkValidationError(f"Malformed attacker scenario: {sc}")
            if sc["initial_privilege"] not in VALID_PRIVILEGES:
                raise NetworkValidationError(
                    f"Scenario '{sc['id']}' invalid privilege '{sc['initial_privilege']}'"
                )
            if "entry_zone" not in sc and "entry_host" not in sc:
                raise NetworkValidationError(
                    f"Scenario '{sc['id']}' must define 'entry_zone' or 'entry_host'"
                )
            if "entry_zone" in sc and sc["entry_zone"] not in zone_ids:
                raise NetworkValidationError(
                    f"Scenario '{sc['id']}' unknown entry_zone '{sc['entry_zone']}'"
                )
            if "entry_host" in sc and sc["entry_host"] not in host_ids:
                raise NetworkValidationError(
                    f"Scenario '{sc['id']}' unknown entry_host '{sc['entry_host']}'"
                )

        for goal in self.raw["goals"]:
            if not {"id", "host", "privilege", "property", "description"} <= set(goal.keys()):
                raise NetworkValidationError(f"Malformed goal: {goal}")
            if goal["host"] not in host_ids:
                raise NetworkValidationError(f"Goal '{goal['id']}' unknown host '{goal['host']}'")
            if goal["privilege"] not in VALID_PRIVILEGES - {"none"}:
                raise NetworkValidationError(
                    f"Goal '{goal['id']}' invalid privilege '{goal['privilege']}'"
                )
            if goal["property"] not in VALID_CIA_PROPERTIES:
                raise NetworkValidationError(
                    f"Goal '{goal['id']}' invalid CIA property '{goal['property']}'"
                )

        # 7. Validate Mitigations & Total Cost
        computed_cost = 0.0
        valid_entities = host_ids | zone_ids
        for mit in self.raw["mitigations"]:
            if not {"id", "name", "cost", "type"} <= set(mit.keys()):
                raise NetworkValidationError(f"Malformed mitigation: {mit}")
            if mit["cost"] <= 0:
                raise NetworkValidationError(f"Mitigation '{mit['id']}' cost must be > 0.")
            computed_cost += float(mit["cost"])
            mtype = mit["type"]
            if mtype not in VALID_MITIGATION_TYPES:
                raise NetworkValidationError(f"Mitigation '{mit['id']}' unknown type '{mtype}'")
            if mtype == "patch":
                for pair in mit.get("targets", []):
                    if tuple(pair) not in host_cves:
                        raise NetworkValidationError(
                            f"Mitigation '{mit['id']}' targets non-existent (host, cve) {pair}"
                        )
            elif mtype == "block_flow":
                for fl in mit.get("flows", []):
                    if len(fl) != 3 or fl[0] not in valid_entities or fl[1] not in valid_entities:
                        raise NetworkValidationError(
                            f"Mitigation '{mit['id']}' invalid flow spec {fl}"
                        )
            elif mtype == "remove_trust":
                for tid in mit.get("trusts", []):
                    if tid not in trust_ids:
                        raise NetworkValidationError(
                            f"Mitigation '{mit['id']}' references unknown trust '{tid}'"
                        )
            elif mtype == "fix_misconfig":
                for mcid in mit.get("targets", []):
                    if mcid not in misconfig_ids:
                        raise NetworkValidationError(
                            f"Mitigation '{mit['id']}' references unknown misconfig '{mcid}'"
                        )
            elif mtype == "scale_time":
                if mit.get("factor", 0) <= 0:
                    raise NetworkValidationError(f"Mitigation '{mit['id']}' invalid factor")

        expected_total = float(self.raw["total_mitigation_cost"])
        if abs(computed_cost - expected_total) > 1e-6:
            raise NetworkValidationError(
                f"Sum of mitigation costs ({computed_cost}) != total_mitigation_cost ({expected_total})"
            )

    def _resolve_endpoint_zone(self, endpoint: str) -> str:
        if endpoint.startswith("ext-"):
            return "internet"
        return self.hosts[endpoint]["zone"]

    def _build_dfd(self) -> None:
        """Extract DFD External Entities, Processes, Data Stores, and Flows."""
        # 1. External Entities from data_flows (ext-*)
        ext_ids: set[str] = set()
        for df in self.data_flows:
            for ep in (df["src"], df["dst"]):
                if ep.startswith("ext-"):
                    ext_ids.add(ep)

        ext_labels = {
            "ext-customer": "External Customer",
            "ext-partner": "Business Partner",
            "ext-employee": "Remote Employee",
        }
        for eid in sorted(ext_ids):
            self.dfd_elements.append(
                DFDElement(
                    id=eid,
                    label=ext_labels.get(eid, eid),
                    element_type="external_entity",
                    zone="internet",
                    trusted=False,
                    criticality=0,
                )
            )

        # 2. Processes (hosts) and Data Stores (non-empty data_assets per host)
        for hid in sorted(self.hosts.keys()):
            h = self.hosts[hid]
            z = self.zones[h["zone"]]
            self.dfd_elements.append(
                DFDElement(
                    id=hid,
                    label=f"{hid}: {h['name']}\n({h['role']})",
                    element_type="process",
                    zone=h["zone"],
                    trusted=z["trusted"],
                    criticality=h["criticality"],
                    details={
                        "os": h["os"],
                        "services": h["services"],
                        "vulnerabilities": [v["cve"] for v in h["vulnerabilities"]],
                        "misconfigurations": [m["id"] for m in h.get("misconfigurations", [])],
                    },
                )
            )
            if h["data_assets"]:
                ds_id = f"DS-{hid}"
                self.dfd_elements.append(
                    DFDElement(
                        id=ds_id,
                        label=f"{ds_id} ({h['name']})\n[{', '.join(h['data_assets'])}]",
                        element_type="data_store",
                        zone=h["zone"],
                        trusted=z["trusted"],
                        criticality=h["criticality"],
                        details={"host": hid, "assets": h["data_assets"]},
                    )
                )

        # 3. Data Flows
        for df in self.data_flows:
            sz = self._resolve_endpoint_zone(df["src"])
            dz = self._resolve_endpoint_zone(df["dst"])
            proto = df["protocol"].upper()
            self.dfd_flows.append(
                DFDFlow(
                    id=df["id"],
                    src=df["src"],
                    dst=df["dst"],
                    protocol=df["protocol"],
                    data=df["data"],
                    src_zone=sz,
                    dst_zone=dz,
                    crosses_trust_boundary=(sz != dz),
                    encrypted=(proto in self.ENCRYPTED_PROTOCOLS),
                )
            )

    def _listening_ports(self, host_id: str) -> set[int]:
        return {
            svc["port"]
            for svc in self.hosts[host_id]["services"]
            if svc["port"] > 0
        }

    def _compute_reachability(self) -> None:
        """Compute 27x27 host-to-host and internet-to-host port reachability."""
        host_ids = sorted(self.hosts.keys())

        # Initialize matrices
        for u in host_ids:
            self.reachability[u] = {v: [] for v in host_ids}
        self.internet_reachability = {v: [] for v in host_ids}

        # 1. Self-reachability for local services (port 0)
        for u in host_ids:
            local_ports = [
                svc["port"] for svc in self.hosts[u]["services"] if svc["port"] == 0
            ]
            if local_ports:
                self.reachability[u][u] = [0]

        # 2. Intra-zone reachability within trusted zones
        for u in host_ids:
            uz = self.hosts[u]["zone"]
            if not self.zones[uz]["trusted"]:
                continue
            for v in host_ids:
                if u == v:
                    continue
                if self.hosts[v]["zone"] == uz:
                    ports = sorted(self._listening_ports(v))
                    self.reachability[u][v] = ports

        # 3. Explicit firewall rules (allow / deny)
        for rule in self.firewall_rules:
            action = rule["action"]
            rule_ports = set(rule["ports"])

            dst_candidates = (
                [h for h in host_ids if self.hosts[h]["zone"] == rule["dst_zone"]]
                if rule["dst_host"] == "*"
                else [rule["dst_host"]]
            )

            if rule["src_zone"] == "internet":
                for v in dst_candidates:
                    effective = sorted(rule_ports & self._listening_ports(v))
                    current = set(self.internet_reachability[v])
                    if action == "allow":
                        current.update(effective)
                    else:
                        current.difference_update(rule_ports)
                    self.internet_reachability[v] = sorted(current)
                continue

            src_candidates = (
                [h for h in host_ids if self.hosts[h]["zone"] == rule["src_zone"]]
                if rule["src_host"] == "*"
                else [rule["src_host"]]
            )
            for u in src_candidates:
                for v in dst_candidates:
                    if u == v:
                        continue
                    effective = sorted(rule_ports & self._listening_ports(v))
                    current = set(self.reachability[u][v])
                    if action == "allow":
                        current.update(effective)
                    else:
                        current.difference_update(rule_ports)
                    self.reachability[u][v] = sorted(current)

    def export_reachability_csv(self, path: Path) -> None:
        """Export the 27x27 host reachability matrix (plus INTERNET row) to CSV."""
        host_ids = sorted(self.hosts.keys())
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["SRC \\ DST"] + host_ids)
            inet_row = ["INTERNET"] + [
                ";".join(map(str, self.internet_reachability[v])) or "-"
                for v in host_ids
            ]
            writer.writerow(inet_row)
            for u in host_ids:
                row = [u] + [
                    ";".join(map(str, self.reachability[u][v])) or "-"
                    for v in host_ids
                ]
                writer.writerow(row)

    def render_dfd_level0(self, path: Path) -> None:
        """Render Level-0 Context DFD showing External Entities, ACME System, and Flows."""
        fig, ax = plt.subplots(figsize=(12, 7), dpi=200)
        ax.set_xlim(0, 12)
        ax.set_ylim(0, 7)
        ax.axis("off")

        ax.text(
            6.0,
            6.6,
            "ACME Retail Ltd — Level-0 Context Data Flow Diagram (DFD)",
            ha="center",
            va="center",
            fontsize=14,
            fontweight="bold",
            color="#1B263B",
        )
        ax.text(
            6.0,
            6.25,
            "Trust Boundary: Untrusted Internet vs. ACME Enterprise Network (27 Hosts across 6 Internal/DMZ Zones)",
            ha="center",
            va="center",
            fontsize=9.5,
            color="#415A77",
        )

        # Trust boundary box around central process
        tb = mpatches.FancyBboxPatch(
            (4.6, 1.0),
            6.8,
            4.8,
            boxstyle="round,pad=0.15",
            linewidth=2,
            edgecolor="#D62828",
            facecolor="#F8F9FA",
            linestyle="--",
        )
        ax.add_patch(tb)
        ax.text(
            8.0,
            5.6,
            "TRUST BOUNDARY: ACME Enterprise Infrastructure",
            ha="center",
            va="center",
            fontsize=9,
            fontweight="bold",
            color="#D62828",
        )

        # Central Process (P0)
        proc = mpatches.FancyBboxPatch(
            (5.5, 2.2),
            5.0,
            2.6,
            boxstyle="round,pad=0.2",
            linewidth=2,
            edgecolor="#1D3557",
            facecolor="#A8DADC",
        )
        ax.add_patch(proc)
        ax.text(
            8.0,
            3.5,
            "0.0\nACME Retail Enterprise System\n\n"
            "• DMZ Perimeter (6 hosts)\n"
            "• Corporate LAN (6 hosts)\n"
            "• Server LAN (7 hosts) & Dev LAN (3 hosts)\n"
            "• Database Zone (3 hosts) & Mgmt (2 hosts)",
            ha="center",
            va="center",
            fontsize=9.5,
            fontweight="bold",
            color="#1D3557",
        )

        # External Entities on Left
        externals = [
            ("ext-customer", "External Customer\n(Web Shop Orders)", 4.8, "F1: HTTPS (orders)"),
            ("ext-partner", "Business Partner\n(B2B File Exchange)", 3.3, "F8: FTP [CLEARTEXT]"),
            ("ext-employee", "Remote Employee\n(VPN Access)", 1.8, "F9: HTTPS (vpn-session)"),
        ]
        for eid, label, y, flow_txt in externals:
            box = mpatches.Rectangle(
                (0.6, y - 0.45),
                2.5,
                0.9,
                linewidth=1.8,
                edgecolor="#2B2D42",
                facecolor="#FFE8D6",
            )
            ax.add_patch(box)
            ax.text(
                1.85,
                y,
                label,
                ha="center",
                va="center",
                fontsize=9,
                fontweight="bold",
                color="#2B2D42",
            )
            ax.annotate(
                "",
                xy=(5.45, y),
                xytext=(3.15, y),
                arrowprops=dict(arrowstyle="->", lw=1.8, color="#1D3557"),
            )
            ax.text(
                4.3,
                y + 0.18,
                flow_txt,
                ha="center",
                va="center",
                fontsize=8,
                fontweight="bold",
                color="#D62828" if "CLEARTEXT" in flow_txt else "#1D3557",
            )

        plt.tight_layout()
        fig.savefig(path, bbox_inches="tight")
        plt.close(fig)

    def render_dfd_level1(self, path: Path) -> None:
        """Render Level-1 DFD showing Trust Zones, Processes, Data Stores, and Flows F1..F10."""
        fig, ax = plt.subplots(figsize=(18, 11), dpi=220)
        ax.set_xlim(0, 18)
        ax.set_ylim(0, 11)
        ax.axis("off")

        ax.text(
            9.0,
            10.65,
            "ACME Retail Ltd — Level-1 Data Flow Diagram (DFD) with Trust Boundaries",
            ha="center",
            va="center",
            fontsize=15,
            fontweight="bold",
            color="#1B263B",
        )
        ax.text(
            9.0,
            10.3,
            "Red dashed boxes = Untrusted Zones | Blue dashed boxes = Trusted Internal Zones | Solid arrows = Data Flows (F1–F10)",
            ha="center",
            va="center",
            fontsize=9.5,
            color="#415A77",
        )

        # Zone containers: (x, y, w, h, title, trusted)
        zone_boxes = {
            "internet": (0.3, 1.0, 2.6, 8.9, "ZONE: internet [UNTRUSTED]", False),
            "dmz": (3.3, 1.0, 3.6, 8.9, "ZONE: dmz [UNTRUSTED]", False),
            "corp-lan": (7.3, 6.9, 4.8, 3.0, "ZONE: corp-lan [TRUSTED]", True),
            "dev-lan": (12.5, 6.9, 5.1, 3.0, "ZONE: dev-lan [TRUSTED]", True),
            "server-lan": (7.3, 3.5, 6.2, 3.1, "ZONE: server-lan [TRUSTED]", True),
            "mgmt": (13.9, 3.5, 3.7, 3.1, "ZONE: mgmt [TRUSTED]", True),
            "db-zone": (7.3, 0.5, 10.3, 2.7, "ZONE: db-zone [TRUSTED]", True),
        }

        for zid, (x, y, w, h, title, trusted) in zone_boxes.items():
            edge_c = "#1D3557" if trusted else "#D62828"
            face_c = "#F1FAEE" if trusted else "#FFF1F2"
            rect = mpatches.FancyBboxPatch(
                (x, y),
                w,
                h,
                boxstyle="round,pad=0.08",
                linewidth=1.8,
                edgecolor=edge_c,
                facecolor=face_c,
                linestyle="--",
            )
            ax.add_patch(rect)
            ax.text(
                x + 0.15,
                y + h - 0.22,
                title,
                ha="left",
                va="center",
                fontsize=8.5,
                fontweight="bold",
                color=edge_c,
            )

        # Node positions (cx, cy)
        node_pos: dict[str, tuple[float, float]] = {
            # Internet External Entities
            "ext-customer": (1.6, 8.4),
            "ext-partner": (1.6, 5.2),
            "ext-employee": (1.6, 2.3),
            # DMZ
            "H01": (5.1, 8.4),
            "H02": (5.1, 7.0),
            "H03": (5.1, 5.8),
            "H05": (5.1, 4.5),
            "H06": (5.1, 3.2),
            "H04": (5.1, 1.9),
            # Corp LAN
            "H07": (8.3, 8.9),
            "H08": (9.8, 8.9),
            "H09": (11.2, 8.9),
            "H10": (8.3, 7.6),
            "H11": (9.8, 7.6),
            "H12": (11.2, 7.6),
            # Dev LAN
            "H23": (13.6, 8.9),
            "H24": (15.2, 8.9),
            "H25": (16.6, 8.9),
            # Server LAN
            "H17": (8.4, 5.6),
            "H13": (10.3, 5.6),
            "H15": (12.3, 5.6),
            "H18": (8.4, 4.2),
            "H19": (10.3, 4.2),
            "H16": (12.1, 4.2),
            "H14": (12.8, 4.9),
            # Mgmt
            "H26": (15.7, 5.6),
            "H27": (15.7, 4.2),
            # DB Zone
            "H20": (9.0, 1.7),
            "H21": (12.4, 1.7),
            "H22": (15.8, 1.7),
        }

        # Draw External Entities
        for eid in ("ext-customer", "ext-partner", "ext-employee"):
            cx, cy = node_pos[eid]
            box = mpatches.Rectangle(
                (cx - 1.05, cy - 0.38),
                2.1,
                0.76,
                linewidth=1.5,
                edgecolor="#2B2D42",
                facecolor="#FFE8D6",
                zorder=3,
            )
            ax.add_patch(box)
            ax.text(
                cx,
                cy,
                eid,
                ha="center",
                va="center",
                fontsize=8.5,
                fontweight="bold",
                color="#2B2D42",
                zorder=4,
            )

        # Draw Host Processes & attached Data Store badges
        for hid, (cx, cy) in node_pos.items():
            if hid.startswith("ext-"):
                continue
            h = self.hosts[hid]
            crit = h["criticality"]
            fill = "#FFD166" if crit >= 5 else ("#A8DADC" if crit >= 3 else "#E0FBFC")
            proc = mpatches.FancyBboxPatch(
                (cx - 0.68, cy - 0.33),
                1.36,
                0.66,
                boxstyle="round,pad=0.05",
                linewidth=1.3,
                edgecolor="#1D3557",
                facecolor=fill,
                zorder=3,
            )
            ax.add_patch(proc)
            ax.text(
                cx,
                cy + 0.06,
                f"{hid} ({h['name']})",
                ha="center",
                va="center",
                fontsize=7.3,
                fontweight="bold",
                color="#1D3557",
                zorder=4,
            )
            if h["data_assets"]:
                ds_txt = ",".join(h["data_assets"])
                if len(ds_txt) > 22:
                    ds_txt = ds_txt[:20] + ".."
                ax.text(
                    cx,
                    cy - 0.17,
                    f"DS: [{ds_txt}]",
                    ha="center",
                    va="center",
                    fontsize=6.0,
                    color="#3D405B",
                    zorder=4,
                )

        # Draw Data Flows F1..F10
        for df in self.dfd_flows:
            if df.src not in node_pos or df.dst not in node_pos:
                continue
            x1, y1 = node_pos[df.src]
            x2, y2 = node_pos[df.dst]
            color = "#2A9D8F" if df.encrypted else "#D62828"
            rad = 0.14 if df.id in {"F4", "F6", "F7"} else 0.05
            ax.annotate(
                "",
                xy=(x2, y2),
                xytext=(x1, y1),
                arrowprops=dict(
                    arrowstyle="-|>",
                    lw=1.5,
                    color=color,
                    connectionstyle=f"arc3,rad={rad}",
                    shrinkA=18,
                    shrinkB=18,
                ),
                zorder=5,
            )
            mx, my = (x1 + x2) / 2.0, (y1 + y2) / 2.0
            ax.text(
                mx,
                my + 0.14,
                f"{df.id}:{df.protocol}",
                ha="center",
                va="center",
                fontsize=6.8,
                fontweight="bold",
                color=color,
                bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.85),
                zorder=6,
            )

        # Legend
        legend_handles = [
            mpatches.Patch(facecolor="#FFD166", edgecolor="#1D3557", label="Criticality 5 Host (Crown Jewel)"),
            mpatches.Patch(facecolor="#A8DADC", edgecolor="#1D3557", label="Criticality 3–4 Host"),
            mpatches.Patch(facecolor="#E0FBFC", edgecolor="#1D3557", label="Criticality 1–2 Host"),
            mpatches.Patch(facecolor="#FFE8D6", edgecolor="#2B2D42", label="External Entity"),
            mpatches.Patch(facecolor="#2A9D8F", label="Encrypted Flow (HTTPS/SSH)"),
            mpatches.Patch(facecolor="#D62828", label="Cleartext Flow (HTTP/FTP/DB)"),
        ]
        ax.legend(handles=legend_handles, loc="lower left", fontsize=7.5, framealpha=0.95)

        plt.tight_layout()
        fig.savefig(path, bbox_inches="tight")
        plt.close(fig)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "metadata": self.metadata,
            "assumptions": self.ASSUMPTIONS,
            "counts": {
                "zones": len(self.zones),
                "hosts": len(self.hosts),
                "external_entities": sum(
                    1 for e in self.dfd_elements if e.element_type == "external_entity"
                ),
                "processes": sum(
                    1 for e in self.dfd_elements if e.element_type == "process"
                ),
                "data_stores": sum(
                    1 for e in self.dfd_elements if e.element_type == "data_store"
                ),
                "data_flows": len(self.dfd_flows),
                "firewall_rules": len(self.firewall_rules),
                "trust_relations": len(self.trust_relations),
                "goals": len(self.goals),
                "mitigations": len(self.mitigations),
                "total_mitigation_cost": self.total_mitigation_cost,
            },
            "dfd_elements": [asdict(e) for e in self.dfd_elements],
            "dfd_flows": [asdict(f) for f in self.dfd_flows],
            "internet_reachability": self.internet_reachability,
            "reachability_matrix": self.reachability,
            "goals": self.goals,
        }


def load_system_model(json_path: str | Path) -> SystemModel:
    path = Path(json_path)
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return SystemModel(data)


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 1: Load and validate network.json")
    parser.add_argument("--input", default="network.json", help="Path to network.json")
    parser.add_argument("--output-dir", default="output", help="Directory for output artifacts")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    model = load_system_model(args.input)
    model.render_dfd_level0(out_dir / "dfd_level0.png")
    model.render_dfd_level1(out_dir / "dfd_level1.png")
    model.export_reachability_csv(out_dir / "reachability_matrix.csv")

    with (out_dir / "system_model.json").open("w", encoding="utf-8") as f:
        json.dump(model.to_summary_dict(), f, indent=2)

    print(f"[LOADER] Successfully validated '{model.metadata['name']}' ({len(model.hosts)} hosts).")
    print(f"[LOADER] Generated DFD diagrams, reachability_matrix.csv, and system_model.json in '{out_dir}/'.")


if __name__ == "__main__":
    main()
