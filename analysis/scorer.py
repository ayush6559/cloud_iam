"""
Risk scoring engine for the Cloud Storage Security Auditor.

Computes a **Security Posture Score** (0–100) from audit findings using a
transparent, deterministic, severity-weighted deduction formula.

Formula
-------
    score = max(0, 100 − Σ weight(finding.severity))

Weights
-------
    Critical  → −25 points
    High      → −15 points
    Medium    → −10 points
    Low       → − 5 points

Interpretation thresholds
-------------------------
    90–100  Excellent    │  70–89  Good    │  50–69  Fair
    25–49   Poor         │   0–24  Critical
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from models.findings import Finding


# ── Severity weights ─────────────────────────────────────────────────────────

SEVERITY_WEIGHTS: Dict[str, int] = {
    "Critical": 25,
    "High":     15,
    "Medium":   10,
    "Low":       5,
}


# ── Score interpretation thresholds ──────────────────────────────────────────

_THRESHOLDS: List[Tuple[float, str]] = [
    (90, "Excellent — Minimal risk; minor improvements recommended."),
    (70, "Good — Some findings need attention; no critical issues."),
    (50, "Fair — Multiple significant findings; remediation needed."),
    (25, "Poor — Serious security gaps; immediate action required."),
    ( 0, "Critical — Severe security posture; environment is at high "
         "risk of breach."),
]


def compute_security_score(
    findings: List[Finding],
) -> Tuple[float, str, Dict[str, int]]:
    """
    Compute the overall security posture score.

    Args:
        findings: All findings produced by the audit pipeline.

    Returns:
        A 3-tuple of:
          - ``score``           (float, 0–100)
          - ``interpretation``  (str, human-readable label)
          - ``severity_counts`` (dict mapping severity → count)
    """
    severity_counts: Dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    total_deduction = 0

    for finding in findings:
        weight = SEVERITY_WEIGHTS.get(finding.severity, 5)
        total_deduction += weight
        severity_counts[finding.severity] = (
            severity_counts.get(finding.severity, 0) + 1
        )

    score = max(0.0, 100.0 - total_deduction)

    # Determine interpretation band
    interpretation = _THRESHOLDS[-1][1]  # default: worst
    for threshold, label in _THRESHOLDS:
        if score >= threshold:
            interpretation = label
            break

    return score, interpretation, severity_counts


def get_score_formula_description() -> str:
    """Return a human-readable description of the scoring formula."""
    return (
        "Score = max(0, 100 - Σ severity_weights)\n"
        "Weights: Critical = -25, High = -15, Medium = -10, Low = -5\n"
        "Range: 0 (worst) to 100 (perfect)\n"
        "Thresholds: >=90 Excellent | >=70 Good | >=50 Fair "
        "| >=25 Poor | <25 Critical"
    )
