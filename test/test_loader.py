"""
test_loader.py — Sanity and negative validation tests for LOADER.py.
"""

import copy
import json
import sys
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from script.LOADER import SystemModel, NetworkValidationError, load_system_model


NETWORK_PATH = REPO_ROOT / "network.json"


@pytest.fixture
def valid_raw_data() -> dict:
    with NETWORK_PATH.open("r", encoding="utf-8") as f:
        return json.load(f)


def test_load_valid_network_counts(tmp_path: Path) -> None:
    model = load_system_model(NETWORK_PATH)
    assert len(model.zones) == 7
    assert len(model.hosts) == 27
    assert len(model.firewall_rules) == 28
    assert len(model.trust_relations) == 9
    assert len(model.dfd_flows) == 10
    assert model.total_mitigation_cost == 246700.0

    # Verify artifact generation
    dfd0 = tmp_path / "dfd0.png"
    dfd1 = tmp_path / "dfd1.png"
    csv_out = tmp_path / "reach.csv"
    model.render_dfd_level0(dfd0)
    model.render_dfd_level1(dfd1)
    model.export_reachability_csv(csv_out)
    assert dfd0.exists() and dfd0.stat().st_size > 0
    assert dfd1.exists() and dfd1.stat().st_size > 0
    assert csv_out.exists() and csv_out.stat().st_size > 0


def test_reachability_key_paths() -> None:
    model = load_system_model(NETWORK_PATH)
    # Internet can reach DMZ web-shop (H01) on 80, 443, but NOT DB H20 directly
    assert model.internet_reachability["H01"] == [80, 443]
    assert model.internet_reachability["H20"] == []
    # Architectural anomaly: H01 in DMZ can reach H20 in db-zone on 3306
    assert model.reachability["H01"]["H20"] == [3306]
    # Intra-zone trusted reachability: H10 (ws-hr) can reach H11 (ws-admin) on SSH (22)
    assert 22 in model.reachability["H10"]["H11"]
    # Untrusted DMZ hosts cannot laterally reach each other without firewall rule
    assert model.reachability["H01"]["H03"] == []


def test_reject_unknown_zone_reference(valid_raw_data: dict) -> None:
    bad = copy.deepcopy(valid_raw_data)
    bad["network"]["hosts"][0]["zone"] = "non-existent-zone"
    with pytest.raises(NetworkValidationError, match="unknown zone"):
        SystemModel(bad)


def test_reject_invalid_port(valid_raw_data: dict) -> None:
    bad = copy.deepcopy(valid_raw_data)
    bad["network"]["hosts"][0]["services"][0]["port"] = 70000
    with pytest.raises(NetworkValidationError, match="Invalid port"):
        SystemModel(bad)


def test_reject_dangling_firewall_host(valid_raw_data: dict) -> None:
    bad = copy.deepcopy(valid_raw_data)
    bad["network"]["firewall_rules"][0]["dst_host"] = "H99"
    with pytest.raises(NetworkValidationError, match="unknown dst_host"):
        SystemModel(bad)


def test_reject_mismatched_mitigation_cost(valid_raw_data: dict) -> None:
    bad = copy.deepcopy(valid_raw_data)
    bad["total_mitigation_cost"] = 999999
    with pytest.raises(NetworkValidationError, match="total_mitigation_cost"):
        SystemModel(bad)


if __name__ == "__main__":
    sys.exit(pytest.main(["-v", __file__]))