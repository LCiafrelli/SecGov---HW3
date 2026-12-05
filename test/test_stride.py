#!/usr/bin/env python3
"""
test/test_stride.py
Sanity and regression tests for script/STRIDE.py.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

from STRIDE import elicit_stride_threats, resolve_project_paths  # noqa: E402


def load_net() -> dict:
    net_path, _ = resolve_project_paths()
    with net_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def test_all_stride_categories_covered() -> None:
    threats, _ = elicit_stride_threats(load_net())
    cats = {t.stride_category for t in threats}
    expected = {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    }
    assert cats == expected, f"Missing STRIDE categories: {expected - cats}"
    assert len(threats) == 204


def test_encrypted_flows_pruned_for_sniffing_and_tampering() -> None:
    threats, _ = elicit_stride_threats(load_net())
    encrypted_flow_ids = ("F1 ", "F5 ", "F6 ", "F7 ", "F9 ")
    for t in threats:
        if t.element_type == "Data Flow" and t.element.startswith(encrypted_flow_ids):
            assert t.stride_category not in {"Tampering", "Information Disclosure"}, (
                f"Encrypted flow {t.element} should not have {t.stride_category}"
            )


def test_patched_hosts_have_no_elevation_of_privilege() -> None:
    threats, _ = elicit_stride_threats(load_net())
    for hid in ("H02", "H06", "H22"):
        eop = [
            t for t in threats
            if t.element.startswith(hid + " ") and t.stride_category == "Elevation of Privilege"
        ]
        assert len(eop) == 0, f"Patched host {hid} unexpectedly generated EoP threats: {eop}"


def test_siem_log_forwarding_prunes_repudiation_in_server_lan_except_h19() -> None:
    threats, _ = elicit_stride_threats(load_net())
    server_rep = [
        t for t in threats
        if t.element_type == "Process"
        and t.zone == "server-lan"
        and t.stride_category == "Repudiation"
    ]
    assert len(server_rep) == 1 and server_rep[0].element.startswith("H19 ")


if __name__ == "__main__":
    test_all_stride_categories_covered()
    test_encrypted_flows_pruned_for_sniffing_and_tampering()
    test_patched_hosts_have_no_elevation_of_privilege()
    test_siem_log_forwarding_prunes_repudiation_in_server_lan_except_h19()
    print("[PASS] All STRIDE unit tests passed.")