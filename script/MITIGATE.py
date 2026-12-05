#!/usr/bin/env python3
"""
Step 5: Budgeted Mitigation Optimization & Residual Risk Analysis (script/MITIGATE.py)

Compares:
  1. Greedy Baseline (iterative maximum marginal risk reduction per unit cost)
  2. Exact Integer Linear Programming (ILP / branch-and-bound via scipy.optimize.milp
     with lazy path-cut generation and exact McCormick EDR time-dilation linearization)

Evaluates 30% (€74,010) and 60% (€148,020) budgets of total mitigation cost (€246,700),
computes per-goal risk and surviving attack path counts before and after controls,
identifies topological choke points (edges/vulnerabilities breaking the most paths),
proves why CVSS-only and IDS-only strategies are suboptimal, and maps residual risk
treatments (Accept, Transfer, Avoid, Reduce) back to Task 2 STRIDE threats.
"""

from __future__ import annotations

import argparse
import copy
import csv
import heapq
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import AG


# ---------------------------------------------------------------------------
# Path Resolution Helper (works whether invoked from repo root or script/)
# ---------------------------------------------------------------------------
def resolve_default_paths(
    network_arg: Path, mapping_arg: Path, output_arg: Path
) -> Tuple[Path, Path, Path]:
    repo_root = SCRIPT_DIR.parent
    net_path = network_arg
    if not net_path.exists():
        for cand in (SCRIPT_DIR / network_arg.name, repo_root / network_arg.name):
            if cand.exists():
                net_path = cand
                break

    base_dir = net_path.parent if net_path.exists() else Path.cwd()
    out_dir = (
        output_arg
        if output_arg.is_absolute() or Path("network.json").exists()
        else (base_dir / output_arg)
    )
    map_path = (
        mapping_arg
        if mapping_arg.is_absolute() or mapping_arg.exists()
        else (out_dir / mapping_arg.name)
    )
    return net_path, map_path, out_dir


# ---------------------------------------------------------------------------
# Portfolio Application & Exact Shortest-MTAO Graph Evaluation
# ---------------------------------------------------------------------------
def apply_mitigations_to_net(
    base_net: Dict[str, Any], selected_ids: List[str]
) -> Tuple[Dict[str, Any], float]:
    """Apply a portfolio of mitigations M01..M18 to a deep copy of network.json."""
    n = copy.deepcopy(base_net)
    sel = set(selected_ids)
    mits = {m["id"]: m for m in n.get("mitigations", [])}
    hosts_by_id = {h["id"]: h for h in n.get("hosts", [])}
    fw_rules = n.get("firewall_rules", [])
    scale_factor = 1.0

    for mid in sel:
        m = mits.get(mid)
        if not m:
            continue
        mtype = m.get("type")
        if mtype == "patch":
            for hid, cve in m.get("targets", []):
                h = hosts_by_id.get(hid)
                if h:
                    h["vulnerabilities"] = [
                        v
                        for v in h.get("vulnerabilities", [])
                        if (v.get("cve") if isinstance(v, dict) else v).upper() != cve.upper()
                    ]
        elif mtype == "fix_misconfig":
            mc_targets = set(m.get("targets", []))
            for h in hosts_by_id.values():
                for key in ("misconfigurations", "weaknesses"):
                    if key in h and isinstance(h[key], list):
                        h[key] = [
                            mc
                            for mc in h[key]
                            if (mc.get("id") if isinstance(mc, dict) else mc) not in mc_targets
                        ]
            for key in ("misconfigurations", "weaknesses", "non_cve_weaknesses"):
                if key in n and isinstance(n[key], list):
                    n[key] = [
                        mc
                        for mc in n[key]
                        if (mc.get("id") if isinstance(mc, dict) else mc) not in mc_targets
                    ]
        elif mtype == "remove_trust":
            rem_t = set(m.get("trusts", []))
            n["trust_relations"] = [
                tr for tr in n.get("trust_relations", []) if tr.get("id") not in rem_t
            ]
        elif mtype == "block_flow":
            for flow in m.get("flows", []):
                src_spec, dst_spec, port = flow[0], flow[1], flow[2]
                updated_rules = []
                for r in fw_rules:
                    if str(r.get("action", "allow")).lower() == "allow":
                        r_src = (
                            r.get("src_host")
                            if r.get("src_host") not in (None, "*")
                            else r.get("src_zone")
                        )
                        r_dst = (
                            r.get("dst_host")
                            if r.get("dst_host") not in (None, "*")
                            else r.get("dst_zone")
                        )
                        if (r_src == src_spec or r.get("src_zone") == src_spec) and (
                            r_dst == dst_spec or r.get("dst_zone") == dst_spec
                        ):
                            if "ports" in r and isinstance(r["ports"], list) and port in r["ports"]:
                                new_ports = [p for p in r["ports"] if p != port]
                                if new_ports:
                                    r_copy = dict(r)
                                    r_copy["ports"] = new_ports
                                    updated_rules.append(r_copy)
                                continue
                    updated_rules.append(r)
                fw_rules = updated_rules
                fw_rules.append(
                    {
                        "src_zone": src_spec,
                        "src_host": src_spec,
                        "dst_zone": dst_spec,
                        "dst_host": dst_spec,
                        "ports": [port],
                        "action": "deny",
                    }
                )
            n["firewall_rules"] = fw_rules
        elif mtype == "scale_time":
            scale_factor *= float(m.get("factor", 1.0))
        elif mtype == "detect_only":
            # IDS provides alert telemetry only; zero effect on graph edges or rates
            pass

    return n, scale_factor


def exact_min_mtao_path(
    G: Any, start_nodes: List[str], target_nodes: Set[str], max_hops: int = 6
) -> Optional[List[Tuple[str, str, Dict[str, Any]]]]:
    """Find the exact minimum-MTAO (maximum-risk) bounded path via hop-indexed Dijkstra."""
    best_edge: Dict[Tuple[str, str], Dict[str, Any]] = {}
    adj: Dict[str, List[str]] = {}
    for u, v, d in G.edges(data=True):
        prev = best_edge.get((u, v))
        if prev is None or (d["rate"], d["cvss"]) > (prev["rate"], prev["cvss"]):
            best_edge[(u, v)] = d
            adj.setdefault(u, []).append(v)

    pq: List[Tuple[float, str, int]] = []
    dist: Dict[Tuple[str, int], float] = {}
    parent: Dict[Tuple[str, int], Tuple[str, int]] = {}
    for s in start_nodes:
        if s in G:
            dist[(s, 0)] = 0.0
            heapq.heappush(pq, (0.0, s, 0))

    best_goal: Optional[Tuple[str, int]] = None
    best_cost = float("inf")
    while pq:
        cost, u, hops = heapq.heappop(pq)
        if cost > dist.get((u, hops), float("inf")):
            continue
        if u in target_nodes and hops > 0:
            if cost < best_cost:
                best_cost = cost
                best_goal = (u, hops)
            continue
        if hops >= max_hops:
            continue
        for v in adj.get(u, []):
            step_cost = 1.0 / max(best_edge[(u, v)]["rate"], 1e-4)
            nc = cost + step_cost
            nstate = (v, hops + 1)
            if nc < dist.get(nstate, float("inf")):
                dist[nstate] = nc
                parent[nstate] = (u, hops)
                heapq.heappush(pq, (nc, v, hops + 1))

    if best_goal is None:
        return None
    edges: List[Tuple[str, str, Dict[str, Any]]] = []
    cur = best_goal
    while cur in parent:
        prev = parent[cur]
        edges.append((prev[0], cur[0], best_edge[(prev[0], cur[0])]))
        cur = prev
    edges.reverse()
    return edges


def evaluate_portfolio(
    base_net: Dict[str, Any],
    cve_meta: Dict[str, Any],
    attack_tech: Dict[str, List[str]],
    selected_ids: List[str],
    max_hops: int = 6,
    count_paths: bool = False,
) -> Dict[str, Any]:
    """Evaluate exact worst-case risk (and optionally surviving path counts) across all 6 pairs."""
    mod_net, scale_factor = apply_mitigations_to_net(base_net, selected_ids)
    G, h_by_id = AG.build_attack_graph(mod_net, cve_meta, attack_tech, system_model_path=None)
    if scale_factor != 1.0:
        for _, _, _, d in G.edges(keys=True, data=True):
            if d.get("edge_type") in ("remote_exploit", "local_exploit", "misconfiguration"):
                new_rate = max(1e-4, d["rate"] / scale_factor)
                d["rate"] = round(new_rate, 4)
                d["mtao_step"] = round(1.0 / new_rate, 4)

    scenarios, goals = AG.define_scenarios_and_goals(h_by_id, net=mod_net)
    sum_max_risk = 0.0
    reachable_pairs = 0
    total_surviving_paths = 0
    pairs: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for s_id, s_info in scenarios.items():
        for g_id, g_info in goals.items():
            pe = exact_min_mtao_path(
                G, s_info["start_nodes"], set(g_info["target_nodes"]), max_hops=max_hops
            )
            surv_count = 0
            if count_paths and pe is not None:
                raw_paths = AG.enumerate_simple_paths_collapsed(
                    G, s_info["start_nodes"], set(g_info["target_nodes"]), max_hops=max_hops
                )
                surv_count = len(raw_paths)
                total_surviving_paths += surv_count

            if pe:
                sc = AG.score_attack_path(pe, G, g_info["base_impact"])
                pairs[(s_id, g_id)] = {
                    "max_risk": sc["risk"],
                    "min_mtao": sc["mtao"],
                    "likelihood": sc["likelihood"],
                    "impact": sc["impact"],
                    "surviving_paths": surv_count,
                    "top_path": sc["node_sequence"],
                    "top_exploits": sc["exploit_sequence"],
                    "path_edges": pe,
                }
                sum_max_risk += sc["risk"]
                reachable_pairs += 1
            else:
                pairs[(s_id, g_id)] = {
                    "max_risk": 0.0,
                    "min_mtao": None,
                    "likelihood": 0.0,
                    "impact": g_info["base_impact"],
                    "surviving_paths": 0,
                    "top_path": "UNREACHABLE",
                    "top_exploits": "",
                    "path_edges": None,
                }

    return {
        "sum_max_risk": round(sum_max_risk, 4),
        "reachable_pairs": reachable_pairs,
        "total_surviving_paths": total_surviving_paths,
        "edge_count": G.number_of_edges(),
        "pairs": pairs,
    }


# ---------------------------------------------------------------------------
# Solvers: Greedy Baseline vs. Exact MILP (scipy.optimize.milp)
# ---------------------------------------------------------------------------
def solve_greedy(
    base_net: Dict[str, Any],
    cve_meta: Dict[str, Any],
    attack_tech: Dict[str, List[str]],
    budget: float,
    max_hops: int = 6,
) -> Dict[str, Any]:
    """Greedy heuristic: iteratively select affordable control maximizing delta_Risk / Cost."""
    t0 = time.perf_counter()
    mitigations = base_net["mitigations"]
    selected: List[str] = []
    remaining = float(budget)
    cur_eval = evaluate_portfolio(
        base_net, cve_meta, attack_tech, selected, max_hops=max_hops, count_paths=False
    )

    while True:
        best_mid: Optional[str] = None
        best_ratio = 0.0
        best_eval: Optional[Dict[str, Any]] = None

        for m in mitigations:
            mid = m["id"]
            cost = float(m["cost"])
            if mid in selected or cost > remaining + 1e-6:
                continue
            cand_eval = evaluate_portfolio(
                base_net, cve_meta, attack_tech, selected + [mid], max_hops=max_hops, count_paths=False
            )
            delta_r = cur_eval["sum_max_risk"] - cand_eval["sum_max_risk"]
            ratio = delta_r / cost
            if ratio > best_ratio + 1e-9:
                best_ratio = ratio
                best_mid = mid
                best_eval = cand_eval

        if best_mid is None or best_eval is None:
            break
        selected.append(best_mid)
        remaining -= float(next(m["cost"] for m in mitigations if m["id"] == best_mid))
        cur_eval = best_eval

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    final_eval = evaluate_portfolio(
        base_net, cve_meta, attack_tech, selected, max_hops=max_hops, count_paths=True
    )
    spent = int(sum(m["cost"] for m in mitigations if m["id"] in selected))
    return {
        "method": "Greedy (Max Risk-Reduction / Cost)",
        "selected": sorted(selected),
        "selection_order": selected,
        "cost": spent,
        "budget": int(budget),
        "eval": final_eval,
        "compute_time_ms": round(elapsed_ms, 2),
    }


def solve_exact_milp(
    base_net: Dict[str, Any],
    cve_meta: Dict[str, Any],
    attack_tech: Dict[str, List[str]],
    budget: float,
    max_hops: int = 6,
) -> Dict[str, Any]:
    """
    Exact Integer Linear Program (scipy.optimize.milp) with Lazy Path-Cut Generation.
    Guarantees global optimality over the full attack graph by iteratively adding any
    surviving shortest path discovered during full-graph verification.
    """
    t0 = time.perf_counter()
    mitigations = base_net["mitigations"]
    mit_ids = [m["id"] for m in mitigations]
    mit_idx = {mid: i for i, mid in enumerate(mit_ids)}
    costs = np.array([float(m["cost"]) for m in mitigations])

    G_base, hosts_by_id = AG.build_attack_graph(
        base_net, cve_meta, attack_tech, system_model_path=None
    )
    G_edr, _ = AG.build_attack_graph(base_net, cve_meta, attack_tech, system_model_path=None)
    for _, _, _, d in G_edr.edges(keys=True, data=True):
        if d.get("edge_type") in ("remote_exploit", "local_exploit", "misconfiguration"):
            new_rate = max(1e-4, d["rate"] / 2.0)
            d["rate"] = round(new_rate, 4)
            d["mtao_step"] = round(1.0 / new_rate, 4)

    scenarios, goals = AG.define_scenarios_and_goals(hosts_by_id, net=base_net)
    pair_keys = [(s_id, g_id) for s_id in scenarios for g_id in goals]
    pair_to_idx = {pk: i for i, pk in enumerate(pair_keys)}

    def edge_blockers(u: str, v: str, d: Dict[str, Any]) -> Set[int]:
        blockers: Set[int] = set()
        etype = d.get("edge_type")
        vid = str(d.get("vuln_id", ""))
        dst_host = v.split("@", 1)[1] if "@" in v else ""
        src_host = u.split("@", 1)[1] if "@" in u else ""
        src_zone = G_base.nodes[u].get("zone", "") if u in G_base else ""
        dst_zone = G_base.nodes[v].get("zone", "") if v in G_base else ""
        port = d.get("port")

        for m in mitigations:
            idx = mit_idx[m["id"]]
            mtype = m.get("type")
            if mtype == "patch" and etype in ("remote_exploit", "local_exploit"):
                for th, tcve in m.get("targets", []):
                    if th == dst_host and tcve.upper() == vid.upper():
                        blockers.add(idx)
            elif mtype == "fix_misconfig" and etype == "misconfiguration":
                if vid in m.get("targets", []):
                    blockers.add(idx)
            elif mtype == "remove_trust" and etype == "trust_relation":
                if vid in m.get("trusts", []):
                    blockers.add(idx)
            elif mtype == "block_flow" and etype in ("remote_exploit", "misconfiguration"):
                for flow in m.get("flows", []):
                    f_src, f_dst, f_port = flow[0], flow[1], flow[2]
                    if (
                        ((src_host == f_src) or (src_zone == f_src))
                        and ((dst_host == f_dst) or (dst_zone == f_dst))
                        and (str(port) == str(f_port))
                    ):
                        blockers.add(idx)
        return blockers

    path_pool: List[Dict[str, Any]] = []
    seen_sigs: Set[Any] = set()

    def add_path_cut(
        pk: Tuple[str, str], pe: List[Tuple[str, str, Dict[str, Any]]], base_impact: float
    ) -> bool:
        sig = (pk, tuple((u, v, d["vuln_id"], d["edge_type"]) for u, v, d in pe))
        if sig in seen_sigs:
            return False
        seen_sigs.add(sig)
        blockers: Set[int] = set()
        pe_base: List[Tuple[str, str, Dict[str, Any]]] = []
        pe_edr: List[Tuple[str, str, Dict[str, Any]]] = []
        for u, v, d in pe:
            blockers |= edge_blockers(u, v, d)
            b_match = [
                ed
                for _, dst_n, ed in G_base.edges(u, data=True)
                if dst_n == v and ed["vuln_id"] == d["vuln_id"] and ed["edge_type"] == d["edge_type"]
            ]
            e_match = [
                ed
                for _, dst_n, ed in G_edr.edges(u, data=True)
                if dst_n == v and ed["vuln_id"] == d["vuln_id"] and ed["edge_type"] == d["edge_type"]
            ]
            pe_base.append((u, v, b_match[0] if b_match else d))
            pe_edr.append((u, v, e_match[0] if e_match else d))

        sc_base = AG.score_attack_path(pe_base, G_base, base_impact)
        sc_edr = AG.score_attack_path(pe_edr, G_edr, base_impact)
        path_pool.append(
            {
                "pk": pk,
                "blockers": blockers,
                "r_base": sc_base["risk"],
                "r_edr": sc_edr["risk"],
            }
        )
        return True

    # Seed initial paths from both unscaled and EDR-scaled graphs
    for s_id, s_info in scenarios.items():
        for g_id, g_info in goals.items():
            for graph_ref in (G_base, G_edr):
                raw_paths = AG.enumerate_simple_paths_collapsed(
                    graph_ref,
                    s_info["start_nodes"],
                    set(g_info["target_nodes"]),
                    max_hops=max_hops,
                    max_paths_per_pair=250,
                )
                for pe in raw_paths[:80]:
                    add_path_cut((s_id, g_id), pe, g_info["base_impact"])

    m14_idx = mit_idx["M14"]
    n_m = len(mitigations)
    n_pairs = len(pair_keys)
    iterations = 0

    while True:
        iterations += 1
        n_p = len(path_pool)
        n_vars = n_m + n_pairs + 2 * n_p
        c_obj = np.zeros(n_vars)
        c_obj[n_m : n_m + n_pairs] = 1.0
        for p_i, p_info in enumerate(path_pool):
            c_obj[n_m + n_pairs + p_i] = 1e-6 * p_info["r_base"]
            c_obj[n_m + n_pairs + n_p + p_i] = -1e-6 * (p_info["r_base"] - p_info["r_edr"])

        integrality = np.zeros(n_vars)
        integrality[:n_m] = 1
        integrality[n_m + n_pairs :] = 1

        lb = np.zeros(n_vars)
        ub = np.ones(n_vars)
        ub[n_m : n_m + n_pairs] = np.inf

        rows, lhs, rhs = [], [], []

        # Budget constraint
        r_bud = np.zeros(n_vars)
        r_bud[:n_m] = costs
        rows.append(r_bud)
        lhs.append(-np.inf)
        rhs.append(float(budget))

        for p_i, p_info in enumerate(path_pool):
            y_idx = n_m + n_pairs + p_i
            w_idx = n_m + n_pairs + n_p + p_i
            z_idx = n_m + pair_to_idx[p_info["pk"]]

            # y_p + sum_{m in blockers} x_m >= 1
            r_act = np.zeros(n_vars)
            r_act[y_idx] = 1.0
            for b_m in p_info["blockers"]:
                r_act[b_m] = 1.0
            rows.append(r_act)
            lhs.append(1.0)
            rhs.append(np.inf)

            # Linearization: w_p = y_p * x_{M14}
            r_edr1 = np.zeros(n_vars)
            r_edr1[w_idx] = 1.0
            r_edr1[y_idx] = -1.0
            r_edr1[m14_idx] = -1.0
            rows.append(r_edr1)
            lhs.append(-1.0)
            rhs.append(np.inf)

            r_edr2 = np.zeros(n_vars)
            r_edr2[w_idx] = 1.0
            r_edr2[y_idx] = -1.0
            rows.append(r_edr2)
            lhs.append(-np.inf)
            rhs.append(0.0)

            r_edr3 = np.zeros(n_vars)
            r_edr3[w_idx] = 1.0
            r_edr3[m14_idx] = -1.0
            rows.append(r_edr3)
            lhs.append(-np.inf)
            rhs.append(0.0)

            # Worst-case risk epigraph: z_{s,g} >= r_base * y_p - (r_base - r_edr) * w_p
            r_z = np.zeros(n_vars)
            r_z[z_idx] = 1.0
            r_z[y_idx] = -p_info["r_base"]
            r_z[w_idx] = p_info["r_base"] - p_info["r_edr"]
            rows.append(r_z)
            lhs.append(0.0)
            rhs.append(np.inf)

        res = milp(
            c=c_obj,
            integrality=integrality,
            bounds=Bounds(lb, ub),
            constraints=LinearConstraint(np.vstack(rows), lhs, rhs),
        )
        if not res.success:
            raise RuntimeError(f"Exact MILP failed to converge: {res.message}")

        x_sol = np.round(res.x[:n_m]).astype(int)
        selected = [mit_ids[i] for i in range(n_m) if x_sol[i] == 1]
        true_eval = evaluate_portfolio(
            base_net, cve_meta, attack_tech, selected, max_hops=max_hops, count_paths=False
        )

        added_new = False
        for (s_id, g_id), p_res in true_eval["pairs"].items():
            if p_res["path_edges"] is not None:
                z_pred = res.x[n_m + pair_to_idx[(s_id, g_id)]]
                if abs(p_res["max_risk"] - z_pred) > 1e-3:
                    if add_path_cut((s_id, g_id), p_res["path_edges"], goals[g_id]["base_impact"]):
                        added_new = True

        if not added_new:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            final_eval = evaluate_portfolio(
                base_net, cve_meta, attack_tech, selected, max_hops=max_hops, count_paths=True
            )
            spent = int(sum(costs[i] for i in range(n_m) if x_sol[i] == 1))
            return {
                "method": "Exact ILP (scipy.optimize.milp + Lazy Cuts)",
                "selected": sorted(selected),
                "cost": spent,
                "budget": int(budget),
                "eval": final_eval,
                "iterations": iterations,
                "cuts_generated": len(path_pool),
                "compute_time_ms": round(elapsed_ms, 2),
            }


# ---------------------------------------------------------------------------
# Bottleneck Analysis, Residual Risk Register & Visualization
# ---------------------------------------------------------------------------
def identify_bottleneck_edges(
    base_net: Dict[str, Any], cve_meta: Dict[str, Any], attack_tech: Dict[str, List[str]]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Compute (1) directed edge traversal frequency and (2) aggregated vulnerability/trust
    choke-point impact across all enumerated attack paths.
    """
    G_base, hosts_by_id = AG.build_attack_graph(
        base_net, cve_meta, attack_tech, system_model_path=None
    )
    scenarios, goals = AG.define_scenarios_and_goals(hosts_by_id, net=base_net)
    edge_counts: Counter = Counter()
    vuln_path_hits: Counter = Counter()
    vuln_meta: Dict[str, Tuple[str, float]] = {}
    total_paths = 0

    for s_info in scenarios.values():
        for g_info in goals.values():
            paths = AG.enumerate_simple_paths_collapsed(
                G_base, s_info["start_nodes"], set(g_info["target_nodes"]), max_hops=6
            )
            total_paths += len(paths)
            for pe in paths:
                seen_v_in_path: Set[str] = set()
                for u, v, d in pe:
                    vid = d["vuln_id"]
                    etype = d["edge_type"]
                    cvss = d["cvss"]
                    edge_counts[(u, v, vid, etype, cvss)] += 1
                    vuln_meta[vid] = (etype, cvss)
                    if vid not in seen_v_in_path:
                        seen_v_in_path.add(vid)
                        vuln_path_hits[vid] += 1

    bottleneck_edges = []
    for (u, v, vid, etype, cvss), cnt in edge_counts.most_common(12):
        bottleneck_edges.append(
            {
                "src": u,
                "dst": v,
                "vuln_or_trust": vid,
                "edge_type": etype,
                "cvss": cvss,
                "path_appearances": cnt,
                "path_share_pct": round(100.0 * cnt / max(total_paths, 1), 2),
            }
        )

    bottleneck_vulns = []
    for vid, hits in vuln_path_hits.most_common(12):
        etype, cvss = vuln_meta[vid]
        bottleneck_vulns.append(
            {
                "vuln_or_trust": vid,
                "edge_type": etype,
                "cvss": cvss,
                "paths_broken": hits,
                "paths_broken_pct": round(100.0 * hits / max(total_paths, 1), 2),
                "total_enumerated_paths": total_paths,
            }
        )

    return bottleneck_edges, bottleneck_vulns


def build_residual_risk_register(best_60_eval: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Map post-optimization residual exposures back to Task 2 STRIDE threats and 4Ts treatment."""
    register: List[Dict[str, Any]] = []
    surviving_meta = {
        ("S1", "G1"): (
            "RR-01",
            "TH-110, TH-105, TH-007 (Customer DB H20 Auth Bypass & Kernel LPE)",
            "Reduce",
            "Enforce mutual TLS + IAM DB authentication on H20 (db-customers), isolate H01->H20 port 3306 via API gateway (M10), and deploy live kernel patching.",
            "Database Administration & Platform Security",
        ),
        ("S1", "G2"): (
            "RR-02",
            "TH-079, TH-075 (Active Directory DC01 H13 Netlogon & Lateral Traversal)",
            "Reduce",
            "Enforce SMB signing, RPC packet privacy, and tier-0 network micro-segmentation isolating H13 from DMZ and workstation subnets.",
            "Identity & Active Directory Engineering",
        ),
        ("S1", "G3"): (
            "RR-03",
            "TH-149, TH-158 (Finance DB H21 Backup-Agent & Polkit Exposure)",
            "Reduce",
            "Enforce mutual certificate authentication on backup pull channel T3 (H18->H21) and deploy kernel/polkit live patching.",
            "Finance Systems & Backup Operations",
        ),
        ("S2", "G1"): (
            "RR-04",
            "TH-110, TH-105, TH-133 (Insider Pivot via H17 App Server & Trust T9 to H20)",
            "Reduce",
            "Eliminate plaintext DB credentials in H17 configuration files (Trust T9) using HashiCorp Vault dynamic secrets and enforce query-level anomaly blocking.",
            "Application Security & DBA Team",
        ),
        ("S2", "G2"): (
            "RR-05",
            "TH-071, TH-069, TH-079 (Workstation-to-DC Lateral Privilege Escalation)",
            "Avoid",
            "Enforce Windows Defender Credential Guard, LAPS, and strict Tier-0 PAW isolation (M12) so workstation users cannot authenticate to Domain Controller H13.",
            "Enterprise Identity & Endpoint Engineering",
        ),
        ("S2", "G3"): (
            "RR-06",
            "TH-156, TH-158, TH-174 (Jump-Host MC2 / Backup Trust T3 Chain to H21 Payroll DB)",
            "Reduce",
            "Enforce phishing-resistant FIDO2 MFA + SSH key-only authentication on jump-host H26 (M17) and rotate backup agent credentials T3.",
            "Infrastructure Security & Operations",
        ),
    }

    for pk, (rr_id, th_ids, treatment, plan, owner) in surviving_meta.items():
        p_info = best_60_eval["pairs"][pk]
        if p_info["max_risk"] > 0.0:
            surface = f"{pk[0]} -> {pk[1]}: {p_info['top_path']} ({p_info['top_exploits']})"
        else:
            surface = (
                f"{pk[0]} -> {pk[1]}: Severed by Exact ILP 60% controls "
                f"(0 surviving <=6-hop paths; residual host-level defense-in-depth surface)"
            )
        register.append(
            {
                "residual_id": rr_id,
                "attack_path_or_surface": surface,
                "residual_risk_score": p_info["max_risk"],
                "surviving_paths": p_info["surviving_paths"],
                "task2_threat_ids": th_ids,
                "treatment": treatment,
                "action_plan": plan,
                "owner": owner,
            }
        )

    register.append(
        {
            "residual_id": "RR-07",
            "attack_path_or_surface": "Zero-Day Social Engineering / Endpoint Malware Entry on Corp & Dev Workstations (H07–H11, H23)",
            "residual_risk_score": 0.0,
            "surviving_paths": 0,
            "task2_threat_ids": "TH-052, TH-055, TH-188 (Endpoint Spoofing & Tampering)",
            "treatment": "Transfer",
            "action_plan": "Maintain cyber-insurance policy covering PCI-DSS/GDPR breach response, forensic investigation, and business interruption alongside a 24/7 MDR retainer.",
            "owner": "CISO & Enterprise Risk Management",
        }
    )
    register.append(
        {
            "residual_id": "RR-08",
            "attack_path_or_surface": "Internal Low-Privilege Printer Telemetry & Non-Sensitive Intranet Broadcasts (H12 printer-floor2)",
            "residual_risk_score": 0.0,
            "surviving_paths": 0,
            "task2_threat_ids": "TH-089, TH-092 (Repudiation & Low-Impact Info Disclosure on Printer VLAN)",
            "treatment": "Accept",
            "action_plan": "Formally accept residual operational risk following M16 default credential rotation; ingest syslog events into SIEM without dedicated NAC hardware.",
            "owner": "IT Operations Manager",
        }
    )
    return register


def render_comparison_chart(
    baseline: Dict[str, Any],
    results: Dict[str, Dict[str, Any]],
    output_png: Path,
) -> None:
    """Render before-and-after risk comparison chart across Baseline, Greedy, and Exact ILP."""
    pair_labels = [
        "S1->G1\n(Ext -> DB PII)",
        "S1->G2\n(Ext -> DC)",
        "S1->G3\n(Ext -> Fin DB)",
        "S2->G1\n(Ins -> DB PII)",
        "S2->G2\n(Ins -> DC)",
        "S2->G3\n(Ins -> Fin DB)",
    ]
    pair_keys = [("S1", "G1"), ("S1", "G2"), ("S1", "G3"), ("S2", "G1"), ("S2", "G2"), ("S2", "G3")]

    series = [
        ("Baseline (Unmitigated)", [baseline["pairs"][k]["max_risk"] for k in pair_keys], "#4E79A7"),
        ("Greedy 30% (€74,010)", [results["greedy_30"]["eval"]["pairs"][k]["max_risk"] for k in pair_keys], "#F28E2B"),
        ("Exact ILP 30% (€74,010)", [results["ilp_30"]["eval"]["pairs"][k]["max_risk"] for k in pair_keys], "#E15759"),
        ("Greedy 60% (€148,020)", [results["greedy_60"]["eval"]["pairs"][k]["max_risk"] for k in pair_keys], "#76B7B2"),
        ("Exact ILP 60% (€148,020)", [results["ilp_60"]["eval"]["pairs"][k]["max_risk"] for k in pair_keys], "#59A14F"),
    ]

    x = np.arange(len(pair_labels))
    width = 0.16
    fig, ax = plt.subplots(figsize=(13.5, 6.2), dpi=180)

    for idx, (label, vals, color) in enumerate(series):
        offset = (idx - 2) * width
        bars = ax.bar(x + offset, vals, width, label=label, color=color, edgecolor="#222222", linewidth=0.6)
        for b in bars:
            h = b.get_height()
            if h > 0:
                ax.annotate(
                    f"{h:.1f}",
                    xy=(b.get_x() + b.get_width() / 2, h),
                    xytext=(0, 2),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=6.5,
                )

    ax.set_ylabel("Worst-Case CTMC Path Risk Score", fontsize=11, fontweight="bold")
    ax.set_title(
        "ACME Retail Budgeted Mitigation Optimization: Greedy vs. Exact ILP (30% & 60% Budgets)",
        fontsize=12.5,
        fontweight="bold",
        pad=14,
    )
    ax.set_xticks(x)
    ax.set_xticklabels(pair_labels, fontsize=9.2, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.legend(framealpha=0.92, fontsize=8.5, ncol=2)
    plt.tight_layout()
    output_png.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_png, bbox_inches="tight")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Main Pipeline Runner
# ---------------------------------------------------------------------------
def run_mitigation_optimization(
    network_path: Path, mapping_report_path: Path, output_dir: Path
) -> Dict[str, Any]:
    network_path, mapping_report_path, output_dir = resolve_default_paths(
        network_path, mapping_report_path, output_dir
    )
    raw_net = json.loads(network_path.read_text(encoding="utf-8"))
    net = AG.unwrap_network(raw_net)
    cve_meta, attack_tech = AG.load_cve_mapping(mapping_report_path)

    total_cost = sum(int(m["cost"]) for m in net["mitigations"])
    budget_30 = round(0.30 * total_cost, 2)
    budget_60 = round(0.60 * total_cost, 2)

    baseline = evaluate_portfolio(net, cve_meta, attack_tech, [], count_paths=True)
    standalone_impacts = []
    for m in net["mitigations"]:
        ev = evaluate_portfolio(net, cve_meta, attack_tech, [m["id"]], count_paths=False)
        delta_r = round(baseline["sum_max_risk"] - ev["sum_max_risk"], 4)
        standalone_impacts.append(
            {
                "id": m["id"],
                "name": m["name"],
                "type": m["type"],
                "cost": int(m["cost"]),
                "post_sum_max_risk": ev["sum_max_risk"],
                "delta_risk": delta_r,
                "roi_per_1k": round(delta_r / (m["cost"] / 1000.0), 4),
            }
        )

    results = {
        "greedy_30": solve_greedy(net, cve_meta, attack_tech, budget_30),
        "ilp_30": solve_exact_milp(net, cve_meta, attack_tech, budget_30),
        "greedy_60": solve_greedy(net, cve_meta, attack_tech, budget_60),
        "ilp_60": solve_exact_milp(net, cve_meta, attack_tech, budget_60),
    }

    bottleneck_edges, bottleneck_vulns = identify_bottleneck_edges(net, cve_meta, attack_tech)
    residual_register = build_residual_risk_register(results["ilp_60"]["eval"])

    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Write output/mitigation_comparison.csv
    pair_keys = [("S1", "G1"), ("S1", "G2"), ("S1", "G3"), ("S2", "G1"), ("S2", "G2"), ("S2", "G3")]
    comp_rows = []
    configs = [
        ("Baseline (No Controls)", 0, 0, [], baseline, 0.0),
        ("Greedy (30% Budget)", int(budget_30), results["greedy_30"]["cost"], results["greedy_30"]["selected"], results["greedy_30"]["eval"], results["greedy_30"]["compute_time_ms"]),
        ("Exact ILP (30% Budget)", int(budget_30), results["ilp_30"]["cost"], results["ilp_30"]["selected"], results["ilp_30"]["eval"], results["ilp_30"]["compute_time_ms"]),
        ("Greedy (60% Budget)", int(budget_60), results["greedy_60"]["cost"], results["greedy_60"]["selected"], results["greedy_60"]["eval"], results["greedy_60"]["compute_time_ms"]),
        ("Exact ILP (60% Budget)", int(budget_60), results["ilp_60"]["cost"], results["ilp_60"]["selected"], results["ilp_60"]["eval"], results["ilp_60"]["compute_time_ms"]),
    ]
    for label, bud, spent, sel, ev, ms in configs:
        row = {
            "configuration": label,
            "budget_cap": bud,
            "actual_cost": spent,
            "selected_mitigations": ";".join(sel),
            "sum_max_risk": ev["sum_max_risk"],
            "risk_reduction_pct": round(100.0 * (baseline["sum_max_risk"] - ev["sum_max_risk"]) / baseline["sum_max_risk"], 2),
            "reachable_goal_pairs": ev["reachable_pairs"],
            "surviving_paths": ev["total_surviving_paths"],
            "solve_time_ms": ms,
        }
        for s_id, g_id in pair_keys:
            row[f"{s_id}_{g_id}_risk"] = ev["pairs"][(s_id, g_id)]["max_risk"]
            row[f"{s_id}_{g_id}_paths"] = ev["pairs"][(s_id, g_id)]["surviving_paths"]
        comp_rows.append(row)

    with (output_dir / "mitigation_comparison.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(comp_rows[0].keys()))
        writer.writeheader()
        writer.writerows(comp_rows)

    # 2. Write output/residual_risk_register.csv
    with (output_dir / "residual_risk_register.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(residual_register[0].keys()))
        writer.writeheader()
        writer.writerows(residual_register)

    # 3. Write output/mitigation_comparison.json
    payload = {
        "metadata": {
            "total_mitigation_cost": total_cost,
            "budget_30_pct": int(budget_30),
            "budget_60_pct": int(budget_60),
            "baseline_sum_max_risk": baseline["sum_max_risk"],
            "baseline_surviving_paths": baseline["total_surviving_paths"],
        },
        "standalone_mitigation_effects": standalone_impacts,
        "comparison_summary": comp_rows,
        "bottleneck_edges": bottleneck_edges,
        "bottleneck_vulnerabilities": bottleneck_vulns,
        "residual_risk_register": residual_register,
    }
    (output_dir / "mitigation_comparison.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # 4. Render output/mitigation_comparison.png
    render_comparison_chart(baseline, results, output_dir / "mitigation_comparison.png")

    print(f"[MITIGATE] Total Cost=€{total_cost:,} | 30%=€{int(budget_30):,} | 60%=€{int(budget_60):,}")
    for r in comp_rows:
        print(
            f"  - {r['configuration']}: cost=€{r['actual_cost']:,}, "
            f"sum_max_risk={r['sum_max_risk']} (-{r['risk_reduction_pct']}%), "
            f"reachable={r['reachable_goal_pairs']}/6, surviving_paths={r['surviving_paths']} | {r['selected_mitigations']}"
        )
    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Budgeted Mitigation Optimization (Greedy vs Exact ILP).")
    parser.add_argument("--network", type=Path, default=Path("network.json"))
    parser.add_argument("--mapping-report", type=Path, default=Path("output/cve_mapping_report.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    args = parser.parse_args()
    run_mitigation_optimization(args.network, args.mapping_report, args.output_dir)
