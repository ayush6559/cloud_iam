"""
Cloud Storage Security Auditor & IAM Policy Analyzer
=====================================================
Group 17 — B.Tech PBL Project

CLI entry point that orchestrates the full audit pipeline:

    Ingestion  →  Rule Engine  →  Cross-Reference Correlator  →  Risk Scorer

Usage:
    python main.py --input-dir input/Group_17_Cloud_IAM/
    python main.py --input-dir input/Group_17_Cloud_IAM/ --output output/audit.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime

from parsers.csv_parser import parse_storage_inventory
from parsers.policy_parser import load_all_policies
from rules.iam_rules import run_iam_rules
from rules.bucket_rules import run_bucket_rules
from analysis.correlator import run_correlator
from analysis.contradictions import run_contradiction_checks
from analysis.scorer import compute_security_score, get_score_formula_description
from models.findings import AuditResult, Finding


# ═══════════════════════════════════════════════════════════════════════════════
#  Core pipeline
# ═══════════════════════════════════════════════════════════════════════════════

def run_audit(input_dir: str, output_path: str | None = None) -> AuditResult:
    """
    Execute the complete audit pipeline on *input_dir*.

    1. Ingest & validate CSV inventory and JSON policy files
    2. Run IAM security rules on every policy
    3. Run bucket-level rules on inventory + policies
    4. Cross-reference inventory buckets ↔ policy ARNs
    5. Detect contradictions between CSV flags and policy permissions
    6. Compute the Security Posture Score
    7. Optionally save the structured JSON report

    Args:
        input_dir:   Path to the folder with CSV + JSON input files.
        output_path: Optional path for the JSON audit report.

    Returns:
        A fully populated AuditResult.
    """
    banner = (
        "\n" + "=" * 64 + "\n"
        "  Cloud Storage Security Auditor & IAM Policy Analyzer\n"
        "  Group 17 - B.Tech PBL\n"
        + "=" * 64
    )
    print(banner)
    print(f"\n[*] Input directory : {os.path.abspath(input_dir)}")
    print(f"[*] Scan started   : {datetime.now().isoformat()}")

    # ── Stage 1: Ingestion ───────────────────────────────────────────────
    print(f"\n{'—'*50}")
    print("  Stage 1: Ingestion & Validation")
    print(f"{'—'*50}")

    csv_path = os.path.join(input_dir, "storage_inventory.csv")
    print(f"  [+] Parsing: storage_inventory.csv")
    buckets = parse_storage_inventory(csv_path)
    print(f"      -> {len(buckets)} bucket(s) loaded")

    print(f"  [+] Loading policy files...")
    policies = load_all_policies(input_dir)
    for p in policies:
        stmt_count = len(p.statements)
        print(
            f"      -> {p.file_name}  "
            f"[type={p.policy_type}, statements={stmt_count}]"
        )

    files_analyzed = ["storage_inventory.csv"] + [p.file_name for p in policies]
    print(f"  [=] Files analysed: {len(files_analyzed)}")

    # ── Stage 2: Security Rule Engine ────────────────────────────────────
    print(f"\n{'—'*50}")
    print("  Stage 2: Security Rule Engine")
    print(f"{'—'*50}")

    all_findings: list[Finding] = []

    # IAM rules — run against EVERY policy (IAM and bucket alike may
    # contain Allow-without-Condition, missing-Deny, etc.)
    for policy in policies:
        iam_findings = run_iam_rules(policy)
        all_findings.extend(iam_findings)
        print(f"  [+] IAM rules  -> {policy.file_name}: "
              f"{len(iam_findings)} finding(s)")

    # Bucket rules
    bucket_findings = run_bucket_rules(buckets, policies)
    all_findings.extend(bucket_findings)
    print(f"  [+] Bucket rules -> {len(bucket_findings)} finding(s)")

    # ── Stage 3: Cross-Reference Correlation ─────────────────────────────
    print(f"\n{'—'*50}")
    print("  Stage 3: Cross-Reference Correlation")
    print(f"{'—'*50}")

    correlator_findings = run_correlator(buckets, policies)
    all_findings.extend(correlator_findings)
    print(f"  [+] Correlator           -> {len(correlator_findings)} finding(s)")

    contradiction_findings = run_contradiction_checks(buckets, policies)
    all_findings.extend(contradiction_findings)
    print(f"  [+] Contradiction checks -> {len(contradiction_findings)} finding(s)")

    # ── Stage 4: Risk Scoring ────────────────────────────────────────────
    print(f"\n{'—'*50}")
    print("  Stage 4: Risk Scoring")
    print(f"{'—'*50}")

    score, interpretation, severity_counts = compute_security_score(all_findings)
    formula = get_score_formula_description()
    print(f"  [+] Formula: {formula.splitlines()[0]}")
    print(f"  [+] Score  : {score:.0f} / 100")

    # ── Build the result container ───────────────────────────────────────
    result = AuditResult(
        input_directory=os.path.abspath(input_dir),
        files_analyzed=files_analyzed,
        total_findings=len(all_findings),
        findings_by_severity=severity_counts,
        security_posture_score=score,
        score_interpretation=interpretation,
        score_formula=formula,
        findings=[f.to_dict() for f in all_findings],
        buckets_analyzed=len(buckets),
        policies_analyzed=len(policies),
    )

    # ── Print summary ────────────────────────────────────────────────────
    print(f"\n{'=' * 64}")
    print("  AUDIT RESULTS")
    print(f"{'=' * 64}")
    print(f"  Security Posture Score : {score:.0f} / 100")
    print(f"  Interpretation         : {interpretation}")
    print(f"  Total Findings         : {len(all_findings)}")
    print(f"  +-- Critical : {severity_counts.get('Critical', 0)}")
    print(f"  +-- High     : {severity_counts.get('High', 0)}")
    print(f"  +-- Medium   : {severity_counts.get('Medium', 0)}")
    print(f"  +-- Low      : {severity_counts.get('Low', 0)}")
    print(f"  Buckets analysed       : {len(buckets)}")
    print(f"  Policies analysed      : {len(policies)}")
    print(f"{'=' * 64}")

    # ── Print detailed findings ──────────────────────────────────────────
    severity_icons = {
        "Critical": "[CRIT]",
        "High":     "[HIGH]",
        "Medium":   "[MED ]",
        "Low":      "[LOW ]",
    }

    print(f"\n{'—'*50}")
    print("  Detailed Findings")
    print(f"{'—'*50}\n")

    for idx, finding in enumerate(all_findings, 1):
        icon = severity_icons.get(finding.severity, "[????]")
        print(f"  [{idx:>2}] {icon} {finding.title}")
        print(f"       Source    : {finding.source_file}")
        print(f"       Reference : {finding.source_reference}")
        print(f"       CIS      : {finding.cis_benchmark}")
        print(f"       Confidence: {finding.confidence}")
        print(f"       Fix       : {finding.remediation}")
        if finding.remediation_snippet:
            snippet_json = json.dumps(finding.remediation_snippet, indent=6)
            # Indent and truncate for readability
            snippet_lines = snippet_json.splitlines()
            if len(snippet_lines) > 12:
                snippet_preview = "\n".join(
                    f"       | {line}" for line in snippet_lines[:12]
                )
                snippet_preview += "\n       | ... (truncated)"
            else:
                snippet_preview = "\n".join(
                    f"       | {line}" for line in snippet_lines
                )
            print(f"       Snippet   :")
            print(snippet_preview)
        print()

    # ── Save JSON output ─────────────────────────────────────────────────
    if output_path:
        out_dir = os.path.dirname(output_path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(result.to_json(indent=2))
        print(f"[*] Full audit report saved to: {output_path}")

    print(f"[*] Scan completed: {datetime.now().isoformat()}")

    return result


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI entry point
# ═══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    """Parse CLI arguments and run the audit pipeline."""
    parser = argparse.ArgumentParser(
        description=(
            "Cloud Storage Security Auditor & IAM Policy Analyzer — "
            "Group 17 B.Tech PBL"
        ),
        epilog="Example: python main.py --input-dir input/Group_17_Cloud_IAM/",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        help="Path to the directory containing input files.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Path to write the JSON audit report (optional).",
    )

    args = parser.parse_args()

    try:
        result = run_audit(args.input_dir, args.output)

        # Exit codes:  0 = clean,  1 = findings,  2 = critical findings
        if result.findings_by_severity.get("Critical", 0) > 0:
            sys.exit(2)
        elif result.total_findings > 0:
            sys.exit(1)
        else:
            sys.exit(0)

    except (FileNotFoundError, ValueError) as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()
