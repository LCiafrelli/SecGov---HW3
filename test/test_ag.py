import csv
import json
import math
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT_DIR / "output"
AG_SCRIPT = ROOT_DIR / "script" / "AG.py"


class TestAttackGraphOutputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ag_json_path = OUTPUT_DIR / "attack_graph.json"
        subprocess.run(
            [sys.executable, str(AG_SCRIPT)],
            cwd=str(ROOT_DIR),
            check=True,
        )

        cls.ag_json = json.loads(ag_json_path.read_text(encoding="utf-8"))
        with (OUTPUT_DIR / "attack_paths.csv").open(encoding="utf-8", newline="") as f:
            cls.paths = list(csv.DictReader(f))
        with (OUTPUT_DIR / "goal_risk_summary.csv").open(encoding="utf-8", newline="") as f:
            cls.summary = list(csv.DictReader(f))

    def test_graph_structure_and_dimensions(self):
        nodes = self.ag_json.get("nodes", [])
        edges = self.ag_json.get("edges", [])
        self.assertGreater(len(nodes), 0, "Attack graph must contain privilege-state nodes.")
        self.assertGreater(len(edges), 0, "Attack graph must contain exploit transition edges.")
        self.assertTrue(len(self.paths) > 0, "attack_paths.csv must not be empty.")

    def test_all_scenario_goal_pairs_evaluated_and_reachable(self):
        expected_pairs = {(s, g) for s in ("S1", "S2") for g in ("G1", "G2", "G3")}
        observed_pairs = {(row["scenario_id"], row["goal_id"]) for row in self.summary}
        self.assertEqual(expected_pairs, observed_pairs)
        for row in self.summary:
            self.assertGreater(
                int(row["path_count"]),
                0,
                f"Expected at least one path for ({row['scenario_id']}, {row['goal_id']}).",
            )

    def test_ctmc_risk_and_mtao_invariants(self):
        for row in self.paths:
            mtao = float(row["mtao"])
            likelihood = float(row["likelihood"])
            impact = float(row["impact"])
            risk = float(row["risk"])

            self.assertGreater(mtao, 0.0)
            self.assertGreater(likelihood, 0.0)
            self.assertGreater(impact, 0.0)
            self.assertTrue(
                math.isclose(risk, likelihood * impact, rel_tol=1e-2, abs_tol=1e-2),
                f"Risk {risk} != Likelihood {likelihood} * Impact {impact}",
            )

        for s_row in self.summary:
            pair_risks = [
                float(p["risk"])
                for p in self.paths
                if p["scenario_id"] == s_row["scenario_id"] and p["goal_id"] == s_row["goal_id"]
            ]
            self.assertTrue(
                math.isclose(float(s_row["max_risk"]), max(pair_risks), rel_tol=1e-3, abs_tol=1e-3)
            )

    def test_patched_host_h22_never_compromised(self):
        for edge in self.ag_json.get("edges", []):
            target = str(edge.get("target", edge.get("dst", "")))
            self.assertNotIn("H22", target, f"Patched host H22 must not be compromised via {edge}")

    def test_png_artifact_generated(self):
        png_path = OUTPUT_DIR / "attack_graph.png"
        self.assertTrue(png_path.exists(), "attack_graph.png must exist in output/.")
        self.assertGreater(png_path.stat().st_size, 0, "attack_graph.png must not be empty.")


if __name__ == "__main__":
    unittest.main()
