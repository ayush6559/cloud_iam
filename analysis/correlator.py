"""
Cross-reference correlator between storage inventory and policy files.

Detects:
  • Orphaned buckets  — in inventory but not referenced by any policy ARN
  • Phantom references — in a policy ARN but not in the inventory
"""

from __future__ import annotations

from typing import List

from models.findings import Finding, PolicyDocument, BucketRecord


def detect_orphaned_buckets(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """
    Detect inventory buckets that no policy references.

    An orphaned bucket has no explicit policy governance — access control
    relies entirely on ACLs or account-level defaults.
    """
    # Collect every bucket name that appears in any policy Resource ARN
    policy_bucket_names: set[str] = set()
    for policy in policies:
        policy_bucket_names.update(policy.get_referenced_bucket_names())

    findings: List[Finding] = []

    for bucket in buckets:
        if bucket.resource not in policy_bucket_names:
            referenced = sorted(policy_bucket_names) if policy_bucket_names else ["(none)"]
            findings.append(Finding(
                finding_id="CROSS-ORPHANED-BUCKET",
                title=(
                    f"Orphaned Bucket: '{bucket.resource}' Has No "
                    f"Governing Policy"
                ),
                description=(
                    f"Bucket '{bucket.resource}' exists in "
                    f"storage_inventory.csv but is not referenced in any "
                    f"policy file's Resource ARN.  Policy ARNs reference: "
                    f"{referenced}.  This bucket lacks explicit policy-level "
                    f"access control."
                ),
                source_file="storage_inventory.csv vs. policy files",
                source_reference=(
                    f"Bucket '{bucket.resource}' absent from all policy "
                    f"Resource ARNs"
                ),
                severity="High",
                confidence="Confirmed",
                cis_benchmark=(
                    "AWS Best Practice — Every bucket should have an "
                    "explicit bucket policy"
                ),
                remediation=(
                    f"Create a bucket policy for '{bucket.resource}' that "
                    f"explicitly defines permitted principals, actions, and "
                    f"conditions.  At minimum attach a Deny-public-access "
                    f"policy."
                ),
                remediation_snippet={
                    "Statement": [{
                        "Sid": (
                            f"DenyPublicAccess_"
                            f"{bucket.resource.replace('-', '_')}"
                        ),
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": [
                            f"arn:aws:s3:::{bucket.resource}",
                            f"arn:aws:s3:::{bucket.resource}/*",
                        ],
                        "Condition": {
                            "Bool": {"aws:SecureTransport": "false"}
                        },
                    }],
                },
            ))

    return findings


def detect_phantom_references(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """
    Detect bucket names referenced in policy ARNs that do not appear in
    the storage inventory.

    A phantom reference may indicate a deleted bucket, a typo in the ARN,
    or a cross-account resource.
    """
    inventory_names: set[str] = {b.resource for b in buckets}

    findings: List[Finding] = []
    seen: set[str] = set()          # avoid duplicate findings per bucket name

    for policy in policies:
        for bucket_name in policy.get_referenced_bucket_names():
            if bucket_name not in inventory_names and bucket_name not in seen:
                seen.add(bucket_name)
                findings.append(Finding(
                    finding_id="CROSS-PHANTOM-REFERENCE",
                    title=(
                        f"Phantom Bucket Reference: '{bucket_name}' "
                        f"Not in Inventory"
                    ),
                    description=(
                        f"Policy '{policy.file_name}' references bucket "
                        f"'{bucket_name}' in a Resource ARN, but this "
                        f"bucket does not exist in storage_inventory.csv.  "
                        f"Known inventory buckets: {sorted(inventory_names)}.  "
                        f"This may be a deleted resource, a typo, or a "
                        f"cross-account reference."
                    ),
                    source_file=policy.file_name,
                    source_reference=(
                        f"Resource ARN contains '{bucket_name}', absent "
                        f"from storage_inventory.csv"
                    ),
                    severity="Medium",
                    confidence="Confirmed",
                    cis_benchmark=(
                        "AWS Best Practice — Policies should reference "
                        "existing resources"
                    ),
                    remediation=(
                        f"Verify whether bucket '{bucket_name}' exists.  "
                        f"If deleted, remove the stale policy.  If a typo, "
                        f"correct the Resource ARN.  If cross-account, "
                        f"document it explicitly."
                    ),
                    remediation_snippet=None,
                ))

    return findings


def run_correlator(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """Execute all cross-file correlation checks."""
    findings: List[Finding] = []
    findings.extend(detect_orphaned_buckets(buckets, policies))
    findings.extend(detect_phantom_references(buckets, policies))
    return findings
