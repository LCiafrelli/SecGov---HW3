# Automated Threat Modeling & Risk Mitigation — ACME Retail Ltd

End-to-end automated threat modeling and risk optimization pipeline developed for **Security Governance (Homework 3, AY 2026–2027)**. Given a machine-readable enterprise network specification (`network.json`), the pipeline generates Data Flow Diagrams (DFDs), elicits feasible STRIDE threats, maps weaknesses to MITRE ATT&CK Enterprise tactics, builds a multi-step CTMC privilege attack graph, and computes optimal budget-constrained mitigations.

## Repository Structure

```text
.
├── network.json          # Input network specification for ACME Retail Ltd (v1.0)
├── script/
│   ├── LOADER.py         # Task 1: Schema validation, Level-0/1 DFDs & 27×27 host reachability
│   ├── STRIDE.py         # Task 2: Rule-based STRIDE-per-Element elicitation & noise pruning
│   ├── MAPPER.py         # Task 3: CVE -> CWE -> CAPEC v3.9 -> MITRE ATT&CK v20.1 & heatmap
│   ├── AG.py             # Task 4: Privilege-state attack graph & CTMC path risk scoring
│   └── MITIGATE.py       # Task 5: Greedy vs. Exact MILP mitigation optimizer & residual risk
├── test/                 # Automated pytest unit, integration, and negative validation suites
├── data/                 # Cached threat intelligence standards (CAPEC v3.9 & ATT&CK v20.1)
└── output/               # Target directory for generated diagrams, CSV tables & JSON reports
```

> **Note on `output/` and `data/` Directories:** The `output/` folder is intentionally kept clean in the repository (although all scripts were executed to produce the artifacts analyzed in the final report); running the scripts below will populate `output/` locally. The `data/` folder is included to provide cached MITRE CAPEC v3.9 and ATT&CK v20.1 reference datasets for offline reproducibility.

## Prerequisites

The scripts run directly with **Python 3.10+** (tested on Python 3.12) using the following third-party libraries:

```bash
pip install networkx scipy pandas numpy matplotlib requests pytest
```

## Running the Pipeline

Execute the scripts sequentially from the repository root (`python script/<SCRIPT>.py --help` displays all optional CLI flags and default paths):

```bash
# Step 1: Validate network.json, generate Level-0/1 DFDs & host reachability matrix
python script/LOADER.py

# Step 2: Elicit feasible STRIDE threats across DFD elements & flows
python script/STRIDE.py

# Step 3: Map CVEs & misconfigurations to CWE -> CAPEC -> MITRE ATT&CK v20.1
python script/MAPPER.py

# Step 4: Build privilege-state attack graph & score CTMC attack paths
python script/AG.py

# Step 5: Optimize mitigation controls (30% & 60% budgets) & evaluate residual risk
python script/MITIGATE.py
```

### Running Tests

```bash
pytest -v
```

## Pipeline Summary & Key Results

* **System Model (`LOADER.py`):** Validates 27 hosts across 7 zones (`internet`, `dmz`, `corp-lan`, `server-lan`, `dev-lan`, `db-zone`, `mgmt`), 37 services, 26 data stores, 28 firewall rules, 9 trust relations, 10 data flows, and 3 crown-jewel security goals (`G1`: `H20 db-customers`, `G2`: `H13 dc01`, `G3`: `H21 db-finance`).
* **STRIDE Elicitation (`STRIDE.py`):** Evaluates 276 candidate checks across 66 DFD entities and prunes 72 infeasible threats (encrypted `HTTPS`/`SSH` flows, `port = 0` local services, centralized SIEM coverage), retaining **204 feasible threats**.
* **ATT&CK Mapping (`MAPPER.py`):** Links 22 CVEs and 2 misconfigurations (`MC1`, `MC2`) via NIST NVD v2.0, MITRE CAPEC v3.9, and ATT&CK v20.1, yielding **43 normalized technique chains** across 10 active tactics while explicitly documenting the 16 CVEs without CAPEC-to-ATT&CK links.
* **Attack Graph (`AG.py`):** Builds a 55-state, 506-edge privilege graph and enumerates **13,822 elementary paths** ($\le 6$ hops) across External (`S1`) and Phished Insider (`S2`) scenarios. Worst-case baseline risk reaches **100.0** on `S2 -> G2` (1-hop Zerologon `CVE-2020-1472` from `H10` to `H13`).
* **Mitigation Optimization (`MITIGATE.py`):** Compares Greedy marginal-ROI and Exact MILP (SciPy HiGHS) across 18 controls (`M01`–`M18`, total cost €246,700) under **30% (€74,010)** and **60% (€148,020)** budgets. Deploying `{M07, M09, M17}` for **€18,500** eliminates **100%** of modeled paths (`13,822 -> 0`), while Exact ILP layers perimeter (`M03`) and endpoint (`M05`) defense-in-depth within budget.

## Provenance & Generative AI Disclosure

* **Pinned Standards:** NIST NVD REST API v2.0, MITRE CAPEC v3.9 (`2023-01-24`), and MITRE ATT&CK Enterprise v20.1 (STIX 2.1).
* **Generative AI Disclosure:** Generative AI assistance (Google Gemini) was used as an engineering collaborator to structure CLI/test boilerplate, debug STIX tactic normalization and MILP constraints, and refine documentation. All modeling assumptions, pruning rules, security goals, and risk treatments were authored and verified against deterministic script outputs by the project team.
