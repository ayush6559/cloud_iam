"""
Data models for the Cloud Storage Security Auditor.

Defines the core data structures used throughout the pipeline:
- PolicyStatement / PolicyDocument  — parsed AWS policy representations
- BucketRecord                     — a row from the storage inventory CSV
- Finding                          — a single security audit finding
- AuditResult                      — the complete audit output container
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


# ═══════════════════════════════════════════════════════════════════════════════
#  Policy Models
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class PolicyStatement:
    """A single Statement block within an AWS IAM or S3 bucket policy."""

    sid: str
    effect: str                         # "Allow" or "Deny"
    actions: list[str]                  # Normalised to list (even if source is a string)
    resources: list[str]                # Normalised to list
    principal: Optional[Any] = None     # str | list | dict | None
    conditions: Optional[dict] = None   # Condition block, if present

    # ── Helper predicates ────────────────────────────────────────────────────

    def has_wildcard_actions(self) -> bool:
        """Return True if any action is the wildcard '*'."""
        return "*" in self.actions

    def has_wildcard_resources(self) -> bool:
        """Return True if any resource is the wildcard '*'."""
        return "*" in self.resources

    def has_wildcard_principal(self) -> bool:
        """Return True if the principal is or contains '*'."""
        if self.principal is None:
            return False
        if isinstance(self.principal, str):
            return self.principal == "*"
        if isinstance(self.principal, list):
            return "*" in self.principal
        if isinstance(self.principal, dict):
            # e.g. {"AWS": "*"} or {"AWS": ["*", ...]}
            for value in self.principal.values():
                targets = value if isinstance(value, list) else [value]
                if "*" in targets:
                    return True
        return False


@dataclass
class PolicyDocument:
    """A fully parsed AWS policy document (bucket policy or IAM policy)."""

    file_path: str
    file_name: str
    version: str
    statements: list[PolicyStatement]
    policy_type: str                    # "bucket_policy" | "iam_policy"

    def get_referenced_bucket_names(self) -> list[str]:
        """
        Extract S3 bucket names from Resource ARNs.

        Example ARN: arn:aws:s3:::my-bucket/*  →  'my-bucket'
        """
        buckets: list[str] = []
        for stmt in self.statements:
            for resource in stmt.resources:
                if resource.startswith("arn:aws:s3:::"):
                    bucket_part = resource[len("arn:aws:s3:::"):]
                    bucket_name = bucket_part.split("/")[0]
                    if bucket_name and bucket_name != "*":
                        buckets.append(bucket_name)
        return buckets


# ═══════════════════════════════════════════════════════════════════════════════
#  Storage Inventory Model
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class BucketRecord:
    """A single row from the storage inventory CSV."""

    resource: str           # Bucket name
    type: str               # e.g. "object-storage"
    public_access: str      # e.g. "public-read", "private"
    owner: str              # e.g. "training-admin"
    comment: str            # e.g. "synthetic"


# ═══════════════════════════════════════════════════════════════════════════════
#  Finding Model
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Finding:
    """
    A single security finding produced by the rule engine or correlator.

    Every field is populated by deterministic logic against parsed input —
    no hardcoded/mock data.
    """

    finding_id: str             # e.g. "IAM-WILDCARD-ACTIONS"
    title: str                  # Human-readable one-liner
    description: str            # Full explanation with cited evidence
    source_file: str            # Originating file name
    source_reference: str       # Exact key path, row, or field reference
    severity: str               # "Critical" | "High" | "Medium" | "Low"
    confidence: str             # "Confirmed" | "Needs Context"
    cis_benchmark: str          # CIS control string
    remediation: str            # Human-readable remediation guidance
    remediation_snippet: Optional[dict] = None  # Copy-pasteable JSON policy snippet

    def to_dict(self) -> dict:
        """Serialise to a JSON-compatible dictionary."""
        return asdict(self)


# ═══════════════════════════════════════════════════════════════════════════════
#  Audit Result Container
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class AuditResult:
    """Top-level container for the complete audit output."""

    input_directory: str
    files_analyzed: list[str]
    total_findings: int
    findings_by_severity: dict[str, int]
    security_posture_score: float
    score_interpretation: str
    score_formula: str
    findings: list[dict]
    buckets_analyzed: int
    policies_analyzed: int

    def to_dict(self) -> dict:
        """Serialise the entire result for JSON export."""
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """Return a pretty-printed JSON string."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
