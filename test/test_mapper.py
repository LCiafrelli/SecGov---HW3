#!/usr/bin/env python3
"""
test/test_mapper.py — Sanity Checks for Task 3 CVE/Weakness -> MITRE ATT&CK Mapper
"""

import json
import sys
import unittest
from pathlib import Path
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from script.MAPPER import run_mapper

OUTPUT_DIR = REPO_ROOT / "output"


class TestMapperOutputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required_files = [
            OUTPUT_DIR / "cve_mapping_report.json",
            OUTPUT_DIR / "cve_mapping_table.csv",
            OUTPUT_DIR / "attack_tactic_heatmap.csv",
            OUTPUT_DIR / "attack_tactic_heatmap.png",
        ]
        if not all(p.is_file() for p in required_files):
            run_mapper(
                network_path=REPO_ROOT / "network.json",
                nvd_cache_dir=REPO_ROOT / "data" / "nvd_cache",
                capec_xml_path=REPO_ROOT / "data" / "capec_v3.9.xml",
                attack_json_path=REPO_ROOT / "data" / "enterprise-attack.json",
                output_dir=OUTPUT_DIR,
            )

        cls.net = json.loads((REPO_ROOT / "network.json").read_text(encoding="utf-8"))
        cls.rep = json.loads((OUTPUT_DIR / "cve_mapping_report.json").read_text(encoding="utf-8"))
        cls.df_map = pd.read_csv(OUTPUT_DIR / "cve_mapping_table.csv")
        cls.df_heat = pd.read_csv(OUTPUT_DIR / "attack_tactic_heatmap.csv")

    def test_pinned_versions_present(self):
        pv = self.rep["pinned_versions"]
        self.assertEqual(pv["capec_version"], "3.9")
        self.assertEqual(pv["attack_version"], "20.1")
        self.assertIn("capec_sha256", pv)
        self.assertIn("attack_sha256", pv)

    def test_all_cves_and_misconfigs_accounted_for(self):
        net_cves = {
            v["cve"]
            for h in self.net["network"]["hosts"]
            for v in h.get("vulnerabilities", [])
        }
        net_mcs = {
            mc["id"]
            for h in self.net["network"]["hosts"]
            for mc in h.get("misconfigurations", [])
        }
        self.assertEqual(len(net_cves), 22)
        self.assertEqual(len(net_mcs), 2)
        self.assertEqual(set(self.rep["vulnerabilities"].keys()), net_cves)
        self.assertEqual(set(self.rep["misconfigurations"].keys()), net_mcs)

    def test_coverage_metrics_exact(self):
        cm = self.rep["coverage_metrics"]
        self.assertEqual(cm["mapped_cves_count"], 6)
        self.assertEqual(cm["unmapped_cves_count"], 16)
        self.assertAlmostEqual(cm["cve_mapping_percentage"], 27.27, places=2)
        self.assertEqual(cm["mapped_weaknesses_count"], 8)
        self.assertAlmostEqual(cm["overall_weakness_mapping_percentage"], 33.33, places=2)

    def test_unmapped_entries_retained_not_dropped(self):
        unmapped_df = self.df_map[self.df_map["mapping_status"] == "UNMAPPED"]
        self.assertEqual(unmapped_df["vuln_id"].nunique(), 16)
        self.assertEqual(len(unmapped_df), 18)  # 16 unique CVEs across 18 host-CVE pairs
        self.assertTrue((unmapped_df["notes"].str.len() > 10).all())

    def test_heatmap_accounts_for_all_mapped_rows_without_drops(self):
        mapped_df = self.df_map[self.df_map["mapping_status"] == "MAPPED"]
        self.assertEqual(len(self.df_heat), 14)
        self.assertEqual(int(self.df_heat["host_vuln_mappings"].sum()), len(mapped_df))
        # Verify Defense Evasion captured normalized stealth + defense-impairment chains
        de_row = self.df_heat[self.df_heat["tactic_slug"] == "defense-evasion"].iloc[0]
        self.assertEqual(int(de_row["unique_techniques"]), 10)
        self.assertEqual(int(de_row["host_vuln_mappings"]), 21)

    def test_stride_tags_valid_on_all_mapped_chains(self):
        valid_stride = {
            "Spoofing",
            "Tampering",
            "Repudiation",
            "Information Disclosure",
            "Denial of Service",
            "Elevation of Privilege",
        }
        mapped_df = self.df_map[self.df_map["mapping_status"] == "MAPPED"]
        self.assertTrue(set(mapped_df["stride_tag"]).issubset(valid_stride))
        self.assertFalse(mapped_df["stride_tag"].isna().any())


if __name__ == "__main__":
    unittest.main(verbosity=2)