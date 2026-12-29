# Cloud Storage Security Auditor & IAM Policy Analyzer

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Audit%20Engine-100%25%20Offline-brightgreen.svg)]()
[![Tests](https://img.shields.io/badge/Tests-35%2F35%20Passing-success.svg)]()
[![License](https://img.shields.io/badge/Project-B.Tech%20PBL%20(Group%2017)-orange.svg)]()

> A 100% local, offline static analysis tool that ingests cloud storage inventories (`CSV`) and AWS IAM/Bucket policies (`JSON`), performs deterministic rule evaluation mapped to **CIS AWS Foundations Benchmarks**, identifies cross-file drift, calculates a quantitative **Security Posture Score (0–100)**, and provides both a CLI runner and an interactive **Web Dashboard** with exportable audit reports.

---

## 1. Problem Statement & Project Scope

Cloud storage misconfiguration and overly permissive IAM entitlements represent the **leading causes of cloud data breaches**. Development teams frequently deploy cloud resources with:
- Wildcard permissions (`Action: "*"` / `Resource: "*"`) granting administrative control.
- Anonymous public access via `Principal: "*"`.
- Orphaned storage buckets without explicit governing policies.
- Inconsistent access states where declarative inventory flags contradict attached security policies.

### Strict Scope & Constraints
- **100% Offline & Local:** Operates entirely statically without requiring cloud credentials, AWS APIs, live network access, or resource provisioning.
- **Read-Only Ingestion:** The input dataset (`input/Group_17_Cloud_IAM/`) is strictly read-only and preserved with cryptographic integrity checks.
- **Zero Hallucination:** Every security finding is directly derived from parsed input fields and mapped to compliance benchmarks.

---

## 2. Key Features

- **Multi-File Ingestion & Schema Validation:** Safely parses and normalises AWS IAM identity policies, S3 resource/bucket policies, and inventory CSV files.
- **CIS Benchmark-Mapped Rule Engine:** Evaluates controls including CIS 1.16 (IAM Wildcards), CIS 2.1.2 (S3 Public Bucket Policies), CIS 2.1.1 (Public Storage Access), and CIS 2.1.3 (Encryption).
- **Cross-File Correlator:** Identifies architectural drift:
  - **Orphaned Buckets:** Inventoried buckets lacking any attached policy.
  - **Phantom References:** Policies that reference bucket ARNs absent from inventory.
  - **Access Contradictions:** Inventory declarative flags (e.g., `public-read`) that conflict with attached policies.
- **Deterministic Risk Scoring:** Quantitative 0–100 Security Posture Score using transparent deduction weights:
  - Critical: `-25` pts | High: `-15` pts | Medium: `-10` pts | Low: `-5` pts.
- **Actionable Remediation Engine:** Provides copy-pasteable, compliant JSON policy snippets for rapid remediation.
- **Interactive Web Dashboard:** Dark-themed responsive UI with one-click sample analysis, interactive filters, drift visualizer, and export options (HTML & JSON).

---

## 3. System Architecture

```mermaid
flowchart TD
    subgraph INPUT["📂 Input Layer (Read-Only)"]
        A1["storage_inventory.csv"]
        A2["sample_bucket_policy.json"]
        A3["sample_iam_policy.json"]
        A4["README.txt"]
    end

    subgraph INGESTION["⬇️ Ingestion Module"]
        B1["CSV Parser (csv_parser.py)"]
        B2["JSON Policy Parser (policy_parser.py)"]
        B3["Schema Validator"]
    end

    subgraph ENGINE["⚙️ Analysis Engine"]
        C1["Rule Engine (CIS Benchmark Rules)"]
        C2["Cross-Reference Correlator (correlator.py)"]
        C3["Contradiction Detector (contradictions.py)"]
        C4["Risk Scorer (scorer.py)"]
    end

    subgraph OUTPUT["📊 Output Layer"]
        D1["Structured Audit JSON (output/audit_report.json)"]
        D2["Terminal CLI Runner (main.py)"]
        D3["Interactive Web Dashboard (app.py)"]
        D4["Exportable Academic HTML Report"]
    end

    A1 --> B1
    A2 --> B2
    A3 --> B2
    A4 --> B3

    B1 --> B3
    B2 --> B3

    B3 --> C1
    B3 --> C2
    B3 --> C3

    C1 --> C4
    C2 --> C4
    C3 --> C4

    C4 --> D1
    D1 --> D2
    D1 --> D3
    D3 --> D4
```

---

## 4. Project Structure

```text
├── app.py                      # Flask Web Dashboard Application
├── main.py                     # CLI Audit Runner & Pipeline Orchestrator
├── requirements.txt            # Project Dependencies
├── PROJECT_ANALYSIS.md         # Phase 1 Problem Analysis & Architecture Specification
├── VIVA_PREP.md                # 3-Minute Live Demo Script & 10 Viva Q&As
│
├── analysis/                   # Cross-file analysis & risk scoring
│   ├── contradictions.py       # Detects CSV vs. policy permission contradictions
│   ├── correlator.py           # Orphaned bucket & phantom reference detection
│   └── scorer.py               # Deterministic 0–100 posture scoring formula
│
├── config/                     # Configuration & standards mapping
│   └── cis_benchmarks.py       # CIS AWS Foundations Benchmark control definitions
│
├── models/                     # Type-annotated data models
│   └── findings.py             # PolicyStatement, PolicyDocument, BucketRecord, Finding
│
├── parsers/                    # Input ingestion & schema validation
│   ├── csv_parser.py           # Validates & loads storage_inventory.csv
│   └── policy_parser.py        # Normalises & parses AWS IAM & bucket policies
│
├── rules/                      # Security rule engines
│   ├── bucket_rules.py         # S3 public access, wildcard principal, encryption checks
│   └── iam_rules.py            # Overly permissive action, wildcard resource, condition checks
│
├── templates/                  # Web dashboard UI & report templates
│   ├── dashboard.html          # Single-Page Interactive Web Dashboard
│   └── export_report.html      # Print-ready Academic Audit Report Template
│
├── tests/                      # Automated test suite (35 tests)
│   ├── test_analysis.py        # Correlator, contradictions, and scoring tests
│   ├── test_dashboard.py       # Flask routes, API, and export tests
│   ├── test_edge_cases.py      # Hardened/clean environment and edge case tests
│   ├── test_parsers.py         # Ingestion and malformed input tests
│   └── test_rules.py           # IAM and Bucket rule engine tests
│
├── input/                      # Read-only dataset (Group 17)
│   └── Group_17_Cloud_IAM/
│       ├── README.txt
│       ├── sample_bucket_policy.json
│       ├── sample_iam_policy.json
│       └── storage_inventory.csv
│
└── output/                     # Generated audit reports
    └── audit_report.json
```

---

## 5. Quickstart & Installation

### Prerequisites
- Python 3.10, 3.11, or 3.12 installed locally.

### Step 1: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 2: Run the CLI Audit Tool
Run the static analysis engine directly from your terminal:
```powershell
python main.py --input-dir input/Group_17_Cloud_IAM/ --output output/audit_report.json
```
*Exit Codes:*
- `0`: Scan clean (no findings)
- `1`: Informational / Medium / High findings detected
- `2`: Critical severity findings detected

### Step 3: Launch the Interactive Web Dashboard
```powershell
python app.py
```
Open your web browser and navigate to:
```text
http://127.0.0.1:5000
```
- Click **"Load Sample Dataset (Group_17_Cloud_IAM)"** for an instant live demo.
- Explore findings, filter by severity/file, inspect cross-file drift, and download HTML/JSON reports.

---

## 6. Running Automated Tests

Run the full automated test suite containing **35 test cases**:
```powershell
pytest -v
```
All tests run 100% offline in under a second:
```text
tests/test_analysis.py    .....   [PASSED]
tests/test_dashboard.py   ....    [PASSED]
tests/test_edge_cases.py  ....    [PASSED]
tests/test_parsers.py     ........... [PASSED]
tests/test_rules.py       ........    [PASSED]
======================== 35 passed in 0.72s ========================
```

---

## 7. Compliance & Standards Alignment

| Finding Type | Benchmark / Standard | Description | Severity |
|---|---|---|---|
| Wildcard Action | **CIS 1.16** | Ensure IAM policies do not allow full `"*:*"` administrative privileges | Critical |
| Wildcard Principal | **CIS 2.1.2** | Ensure S3 bucket policy does not grant public anonymous access | Critical |
| Public Inventory Flag | **CIS 2.1.1** | Ensure S3 buckets are not publicly accessible | High |
| Missing Encryption | **CIS 2.1.3** | Ensure server-side encryption is enforced on all buckets | High |
| Missing Logging/Versioning | **CIS 2.1.4** | Ensure S3 bucket access logging and versioning are enabled | Medium |
| Cross-File Contradiction | **Least Privilege** | Ensure access flags match governing bucket policies | Critical / High |
| Missing Condition / Deny | **AWS Best Practice** | Defense-in-depth enforcement via explicit deny and MFA constraints | Medium |
