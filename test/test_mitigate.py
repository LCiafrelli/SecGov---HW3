import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT_DIR / "output"
MITIGATE_SCRIPT = ROOT_DIR / "script" / "MITIGATE.py"


class TestMitigationOptimization(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = dict(**__import__("os").environ)
        env["PYTHONPATH"] = str(ROOT_DIR / "script")
        subprocess.run(
            [sys.executable, str(MITIGATE_SCRIPT)],
            cwd=str(ROOT_DIR),
            env=env,
            check=True,
        )
        cls.report = json.loads((OUTPUT_DIR / "mitigation_comparison.json").read_text(encoding="utf-8"))
        with (OUTPUT_DIR / "mitigation_comparison.csv").open(encoding="utf-8", newline="") as f:
            cls.comp_rows = list(csv.DictReader(f))
        with (OUTPUT_DIR / "residual_risk_register.csv").open(encoding="utf-8", newline="") as f:
            cls.residual_rows = list(csv.DictReader(f))

    def test_budget_constants_and_constraints(self):
        meta = self.report["metadata"]
        self.assertEqual(meta["total_mitigation_cost"], 246700)
        self.assertEqual(meta["budget_30_pct"], 74010)
        self.assertEqual(meta["budget_60_pct"], 148020)

        for row in self.comp_rows:
            cap = int(row["budget_cap"])
            spent = int(row["actual_cost"])
            self.assertLessEqual(spent, cap, f"Portfolio {row['configuration']} exceeded budget {cap}.")

    def test_exact_ilp_dominates_or_equals_greedy(self):
        by_cfg = {r["configuration"]: r for r in self.comp_rows}
        baseline_risk = float(by_cfg["Baseline (No Controls)"]["sum_max_risk"])

        g30 = float(by_cfg["Greedy (30% Budget)"]["sum_max_risk"])
        ilp30 = float(by_cfg["Exact ILP (30% Budget)"]["sum_max_risk"])
        self.assertLessEqual(ilp30, g30 + 1e-4, "Exact ILP (30%) must be <= Greedy (30%).")
        self.assertLess(ilp30, baseline_risk)

        g60 = float(by_cfg["Greedy (60% Budget)"]["sum_max_risk"])
        ilp60 = float(by_cfg["Exact ILP (60% Budget)"]["sum_max_risk"])
        self.assertLessEqual(ilp60, g60 + 1e-4, "Exact ILP (60%) must be <= Greedy (60%).")
        self.assertLessEqual(ilp60, ilp30 + 1e-4, "60% budget risk must be <= 30% budget risk.")

    def test_m18_ids_zero_path_breaking_effect(self):
        standalone = {m["id"]: m for m in self.report["standalone_mitigation_effects"]}
        self.assertIn("M18", standalone)
        self.assertEqual(standalone["M18"]["delta_risk"], 0.0)
        for row in self.comp_rows:
            selected = row["selected_mitigations"].split(";") if row["selected_mitigations"] else []
            self.assertNotIn("M18", selected, "M18 (detect_only) must never be chosen by budget optimizers.")

    def test_residual_risk_treatments_complete(self):
        treatments = {r["treatment"] for r in self.residual_rows}
        self.assertEqual(treatments, {"Accept", "Transfer", "Avoid", "Reduce"})
        png_path = OUTPUT_DIR / "mitigation_comparison.png"
        self.assertTrue(png_path.exists() and png_path.stat().st_size > 0)


if __name__ == "__main__":
    unittest.main()