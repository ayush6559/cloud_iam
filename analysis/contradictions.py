"""
Contradiction detector — highlights mismatches between CSV inventory
access flags and the actual permissions granted by JSON policies.

Detects:
  • Public buckets with no corresponding public-granting policy
  • Private buckets exposed by a wildcard-principal policy
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from models.findings import Finding, PolicyDocument, BucketRecord, PolicyStatement


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _extract_bucket_names_from_statement(stmt: PolicyStatement) -> List[str]:
    """
    Extract S3 bucket names from a statement's Resource ARN list.

    Example: ``arn:aws:s3:::my-bucket/*`` → ``'my-bucket'``
    """
    buckets: List[str] = []
    for resource in stmt.resources:
        if resource.startswith("arn:aws:s3:::"):
            bucket_part = resource[len("arn:aws:s3:::"):]
            bucket_name = bucket_part.split("/")[0]
            if bucket_name and bucket_name != "*":
                buckets.append(bucket_name)
    return buckets


def _build_bucket_policy_map(
    policies: List[PolicyDocument],
) -> Dict[str, List[Tuple[str, str, bool]]]:
    """
    Build a mapping from bucket name → list of
    ``(policy_file, stmt_sid, has_public_principal)`` tuples.
    """
    result: Dict[str, List[Tuple[str, str, bool]]] = {}

    for policy in policies:
        for stmt in policy.statements:
            is_public = (
                stmt.has_wildcard_principal() and stmt.effect == "Allow"
            )
            for bucket_name in _extract_bucket_names_from_statement(stmt):
                result.setdefault(bucket_name, []).append(
                    (policy.file_name, stmt.sid, is_public)
                )

    return result


# ═══════════════════════════════════════════════════════════════════════════════
#  Main check
# ═══════════════════════════════════════════════════════════════════════════════

def detect_access_contradictions(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """
    Compare the ``public_access`` flag in the CSV inventory against the
    actual permissions declared in the JSON policies and flag contradictions.
    """
    bucket_policy_map = _build_bucket_policy_map(policies)
    findings: List[Finding] = []

    for bucket in buckets:
        is_public_in_csv = bucket.public_access.lower() != "private"
        policy_entries = bucket_policy_map.get(bucket.resource, [])

        if not policy_entries:
            # ── Bucket has NO matching policy at all ─────────────────────
            if is_public_in_csv:
                findings.append(Finding(
                    finding_id="CROSS-ACCESS-CONTRADICTION",
                    title=(
                        f"Public Bucket '{bucket.resource}' Has No "
                        f"Corresponding Policy"
                    ),
                    description=(
                        f"Bucket '{bucket.resource}' is marked as "
                        f"'{bucket.public_access}' in the CSV inventory, "
                        f"but no bucket policy in the dataset targets this "
                        f"bucket.  Public access may be enforced via ACL "
                        f"(not captured in JSON policies) or the inventory "
                        f"flag may be stale."
                    ),
                    source_file="storage_inventory.csv vs. policy files",
                    source_reference=(
                        f"CSV: resource='{bucket.resource}', "
                        f"public_access='{bucket.public_access}'; "
                        f"No matching policy found"
                    ),
                    severity="High",
                    confidence="Confirmed",
                    cis_benchmark=(
                        "AWS Best Practice — Access flags should be backed "
                        "by explicit policies"
                    ),
                    remediation=(
                        f"Investigate how public access is granted to "
                        f"'{bucket.resource}'.  If via ACL, migrate to a "
                        f"bucket policy for auditability.  If the flag is "
                        f"stale, update it to 'private'."
                    ),
                    remediation_snippet=None,
                ))
        else:
            # ── Bucket HAS matching policy entries ───────────────────────
            has_public_policy = any(pub for _, _, pub in policy_entries)

            if not is_public_in_csv and has_public_policy:
                # Private bucket exposed by a public policy
                exposing = [
                    f"{pf}::{sid}"
                    for pf, sid, pub in policy_entries if pub
                ]
                findings.append(Finding(
                    finding_id="CROSS-ACCESS-CONTRADICTION",
                    title=(
                        f"Private Bucket '{bucket.resource}' Exposed "
                        f"by Policy"
                    ),
                    description=(
                        f"Bucket '{bucket.resource}' is marked 'private' "
                        f"in the CSV, but a bucket policy grants public "
                        f"(Principal: \"*\") access via: "
                        f"{', '.join(exposing)}.  The policy overrides "
                        f"the intended private status."
                    ),
                    source_file="storage_inventory.csv vs. policy files",
                    source_reference=(
                        f"CSV: public_access='private'; "
                        f"Policy grants Principal: \"*\" access"
                    ),
                    severity="Critical",
                    confidence="Confirmed",
                    cis_benchmark=(
                        "CIS 2.1.2 — Ensure bucket policy does not grant "
                        "public access"
                    ),
                    remediation=(
                        f"Remove or restrict the Principal: \"*\" in the "
                        f"bucket policy for '{bucket.resource}'.  Enable "
                        f"S3 Block Public Access at the account level."
                    ),
                    remediation_snippet=None,
                ))

    return findings


def run_contradiction_checks(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """Execute all contradiction-detection checks."""
    return detect_access_contradictions(buckets, policies)
