# Viva & Technical Demonstration Guide
## Cloud Storage Security Auditor and IAM Policy Analyzer (Group 17)

This guide provides an evaluation walkthrough for project reviews, lab assessments, and final B.Tech PBL viva examinations.

---

## Part 1: The 3-Minute Live Demonstration Script

Follow this script to showcase the project to evaluators in 180 seconds.

### **Phase 1: Terminal Demonstration & Integrity (0:00 – 0:45)**
1. **Open terminal** in the project directory:
   ```powershell
   python main.py --input-dir input/Group_17_Cloud_IAM/ --output output/audit_report.json
   ```
2. **Spoken Pitch (What to say):**
   > *"Respected evaluators, cloud storage leaks remain the leading cause of enterprise cloud security incidents. Our project is a 100% offline static analyzer that audits both declarative inventory metadata and AWS IAM/Bucket policies. Notice how the scan executes instantly, processes both CSV and JSON definitions, and outputs a semantic exit code 2 because critical violations were detected."*
3. **Show test coverage**:
   ```powershell
   pytest
   ```
   > *"We have 35 passing automated tests covering all parsers, compliance rules, edge cases, and even a mock clean environment scoring 90+ out of 100."*

---

### **Phase 2: Launching the Web Dashboard (0:45 – 1:45)**
1. **Launch the dashboard**:
   ```powershell
   python app.py
   ```
2. **Open browser** to `http://127.0.0.1:5000`.
3. **Click "Load Sample Dataset (Group_17_Cloud_IAM)"**:
   > *"For evaluation convenience, we engineered a one-click demo mode. Notice the top Executive Overview: our environment receives a **0 / 100 (CRITICAL)** security score."*
4. **Point to the KPI cards & Severity Distribution**:
   > *"The dashboard instantly aggregates 13 total findings: 2 Critical, 5 High, and 6 Medium issues across 2 storage buckets and 2 policies."*

---

### **Phase 3: Deep Dive into Findings & Cross-File Drift (1:45 – 2:30)**
1. **Findings Explorer Tab**:
   - Filter by **Severity: Critical**.
   - Expand the first finding: **"Unrestricted IAM Actions (Action: \"*\")"**.
   - Show the **CIS 1.16** reference and the copyable remediation snippet.
   > *"Every finding is mapped to industry standards like CIS AWS Foundations Benchmark v3.0.0. The evaluator or administrator can immediately copy the hardened, least-privilege JSON snippet right into their infrastructure-as-code repo."*
2. **Cross-File Drift Tab**:
   - Click on the **"Cross-File Drift"** tab.
   > *"This is our strongest architectural feature. Traditional scanners inspect files in isolation. Our engine correlates `storage_inventory.csv` with policy files to detect architectural drift: `training-bucket-01` is flagged public-read with no attached policy, and `example-training-bucket` is a phantom policy referencing a non-existent bucket."*

---

### **Phase 4: Exporting Academic Deliverables (2:30 – 3:00)**
1. **Export & Report Tab**:
   - Click on **"Export & Report"**.
   - Click **"HTML Audit Report"** to download the standalone report.
   - Open the downloaded `audit_report.html` in the browser or trigger `Ctrl+P`.
   > *"Finally, the system generates an academic, print-ready audit report with complete mathematical deduction breakdowns and remediation instructions, ready for audit compliance or grading submission."*

---

## Part 2: Top 10 Likely Viva Questions & Technical Answers

### Q1. Why did you choose static offline analysis instead of querying live AWS APIs via `boto3`?
**Answer:**
> *"There are three distinct architectural reasons:*
> 1. *Security & Cost:* Static analysis requires zero cloud credentials or privileges, eliminating credential exfiltration risks and AWS API call costs.
> 2. *Shift-Left CI/CD Integration:* Static analyzers run directly in developer workstations or pre-commit git pipelines before misconfigurations ever reach production.
> 3. *Academic Reproducibility:* It allows deterministic testing and evaluation without dependencies on active internet connectivity or paid cloud accounts.*"

---

### Q2. What is the fundamental difference between an IAM Identity-Based Policy and an S3 Bucket Policy?
**Answer:**
> *"An **IAM identity-based policy** is attached to an IAM identity (User, Group, or Role) and specifies what that identity can do. It does not contain a `Principal` field because the principal is implicitly the entity to which it is attached.*
> *In contrast, an **S3 bucket policy** is a resource-based policy attached directly to the S3 bucket. It **must** explicitly define a `Principal` element stating who (an AWS account, user, role, or `"*"` for anonymous public access) is allowed or denied access to the bucket's objects.*"

---

### Q3. How does your tool detect "Wildcard Actions" and why is it categorized as Critical (CIS 1.16)?
**Answer:**
> *"The parser normalises all `Action` keys into a Python list of strings. The IAM rule engine inspects statements where `Effect == 'Allow'`. If `*` is present in `actions` or `resources`, it flags an `IAM-WILDCARD-ACTIONS` violation.*
> *It is classified as **Critical** under **CIS 1.16** because `Action: "*"` combined with `Resource: "*"` grants full administrative privileges, violating the Principle of Least Privilege and exposing the entire AWS tenant to total account takeover.*"

---

### Q4. Explain the difference between `Confirmed` confidence and `Needs Context` in your findings matrix.
**Answer:**
> *"A finding marked **Confirmed** is a mathematically verifiable structural defect present directly in the input file—such as `Principal: "*"` in a JSON document.*
> *A finding marked **Needs Context** identifies an absence of protective controls (e.g., missing encryption or logging metadata in the inventory schema). In enterprise environments, encryption might be enforced at the organization SCP level or AWS KMS default settings. Therefore, we flag it for human verification without making unverified assumptions.*"

---

### Q5. What is "Cross-File Architectural Drift" and how did your correlator identify it?
**Answer:**
> *"Cross-file drift occurs when declarative infrastructure manifests and policy documents become desynchronized over time. Our `correlator.py` module:*
> 1. *Parses bucket names from `storage_inventory.csv`.*
> 2. *Extracts resource ARNs (`arn:aws:s3:::<bucket-name>/*`) from all policy files.*
> 3. *Computes the set difference to identify **Orphaned Buckets** (buckets in CSV with no governing policy) and **Phantom References** (policies granting access to buckets that no longer exist in the inventory).*"

---

### Q6. Walk us through your Security Posture Score mathematical formula.
**Answer:**
> *"We utilize a bounded, weighted severity deduction model:*
> $$\text{Score} = \max\left(0,\, 100 - \sum \text{weight}(f.\text{severity})\right)$$
> *Where weights are:*
> - *Critical Finding:* $-25\text{ pts}$
> - *High Finding:* $-15\text{ pts}$
> - *Medium Finding:* $-10\text{ pts}$
> - *Low Finding:* $-5\text{ pts}$
> *On the sample dataset, 2 Critical ($-50$), 5 High ($-75$), and 6 Medium ($-60$) result in a raw score of $-85$, which floors at **$0 / 100$ (Critical Risk)**.*
> *When tested against our clean production fixture in `test_edge_cases.py`, the score recovers to $90+$ (Excellent).*"

---

### Q7. How does the S3 policy evaluation logic handle conflicts between `Allow` and `Deny`?
**Answer:**
> *"AWS IAM employs an **explicit deny precedence** rule:*
> 1. *By default, all requests are implicitly denied.*
> 2. *An explicit `Allow` in any relevant policy overrides this default.*
> 3. *However, an explicit `Deny` anywhere in any governing policy (bucket policy, IAM policy, or SCP) **unconditionally overrides** any and all `Allow` statements.*
> *This is why our remediation engine recommends explicit `Deny` statements with `aws:SecureTransport: false` as defense-in-depth guardrails.*"

---

### Q8. What would happen if an attacker compromised an IAM role with `sample_iam_policy.json`?
**Answer:**
> *"Because `sample_iam_policy.json` grants `Action: "*"` on `Resource: "*"`, the compromised role has unrestricted root-equivalent capabilities. The attacker could:*
> 1. *Delete all S3 buckets and cloud backups.*
> 2. *Create backdoor IAM users and access keys.*
> 3. *Spin up unauthorized GPU/Compute instances for cryptomining.*
> 4. *Exfiltrate all sensitive customer data stored across any AWS service in that account.*"

---

### Q9. What design patterns did you use in the codebase to keep it maintainable and extensible?
**Answer:**
> *"We adhered to four clean software engineering principles:*
> 1. *Separation of Concerns:* Ingestion (`parsers/`), domain types (`models/`), rule evaluation (`rules/`), cross-file logic (`analysis/`), and UI presentation (`templates/`) are decoupled.
> 2. *Data Normalisation:* AWS policies allow `Action` and `Resource` to be either a string or an array; our parser normalises everything into typed lists upon ingestion.
> 3. *Functional Rule Engine:* Rules are pure functions accepting a parsed document and returning a list of `Finding` dataclass instances. Adding a new CIS check requires adding a single function without touching the core engine.
> 4. *Zero External Core Dependencies:* The core analyzer runs exclusively on the Python standard library.*"

---

### Q10. How would you scale this tool to a live enterprise cloud environment in the future?
**Answer:**
> *"For an enterprise production deployment, we would expand in three areas:*
> 1. *Multi-Cloud Ingestion:* Add parsers for Azure Blob Storage RBAC and Google Cloud Platform (GCP) IAM bindings.
> 2. *CI/CD GitHub Action:* Package the CLI tool into a GitHub Action / GitLab CI runner that automatically blocks Pull Requests if the Security Posture Score drops below 80.
> 3. *Terraform / IaC AST Parsing:* Ingest Terraform HCL plans (`.tf` / `tfplan.json`) to catch misconfigured bucket policies before `terraform apply` executes.*"
