"""
Security rules for AWS S3 bucket policies and storage inventory data.

Checks implemented:
  • Wildcard Principal (Principal: "*")             → CIS 2.1.2
  • Public-access inventory flags                   → CIS 2.1.1
  • Missing encryption config                      → CIS 2.1.3
  • Missing logging / versioning metadata           → CIS 2.1.4
"""

from __future__ import annotations

from typing import List

from models.findings import Finding, PolicyDocument, BucketRecord


# ═══════════════════════════════════════════════════════════════════════════════
#  Individual rule checks
# ═══════════════════════════════════════════════════════════════════════════════

def check_wildcard_principal(policy: PolicyDocument) -> List[Finding]:
    """
    Flag bucket-policy statements where ``Principal: "*"`` grants
    anonymous / world-wide access.

    CIS 2.1.2 — Ensure S3 Bucket Policy does not grant public access.
    """
    findings: List[Finding] = []

    for stmt in policy.statements:
        if stmt.effect == "Allow" and stmt.has_wildcard_principal():
            actions_str = ", ".join(stmt.actions)
            resources_str = ", ".join(stmt.resources)

            findings.append(Finding(
                finding_id="BUCKET-WILDCARD-PRINCIPAL",
                title="Wildcard Principal Grants Public Access",
                description=(
                    f"Statement '{stmt.sid}' in {policy.file_name} sets "
                    f"Principal: \"*\", allowing any unauthenticated or "
                    f"authenticated entity to perform [{actions_str}] on "
                    f"[{resources_str}]."
                ),
                source_file=policy.file_name,
                source_reference=(
                    f"Statement['{stmt.sid}'].Principal = \"*\""
                ),
                severity="Critical",
                confidence="Confirmed",
                cis_benchmark=(
                    "CIS 2.1.2 — Ensure S3 Bucket Policy does not grant "
                    "public access"
                ),
                remediation=(
                    "Replace Principal: \"*\" with specific AWS account "
                    "ARNs or IAM roles.  Add a Condition block to restrict "
                    "by VPC endpoint, source IP, or AWS Organization ID."
                ),
                remediation_snippet={
                    "Statement": [{
                        "Sid": stmt.sid,
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "arn:aws:iam::123456789012:role/AuthorizedRole"
                        },
                        "Action": stmt.actions,
                        "Resource": stmt.resources,
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalOrgID": "o-your-org-id"
                            }
                        },
                    }],
                },
            ))

    return findings


def check_public_access_flags(buckets: List[BucketRecord]) -> List[Finding]:
    """
    Flag buckets whose ``public_access`` CSV field is anything other
    than ``'private'``.

    CIS 2.1.1 — Ensure S3 Bucket is not publicly accessible.
    """
    findings: List[Finding] = []

    for bucket in buckets:
        if bucket.public_access.lower() != "private":
            findings.append(Finding(
                finding_id="BUCKET-PUBLIC-ACCESS",
                title=f"Public Access Enabled on '{bucket.resource}'",
                description=(
                    f"Bucket '{bucket.resource}' has public_access = "
                    f"'{bucket.public_access}' in the storage inventory.  "
                    f"Public buckets risk exposing sensitive data to the "
                    f"internet."
                ),
                source_file="storage_inventory.csv",
                source_reference=(
                    f"Row: resource='{bucket.resource}', "
                    f"public_access='{bucket.public_access}'"
                ),
                severity="High",
                confidence="Confirmed",
                cis_benchmark=(
                    "CIS 2.1.1 — Ensure S3 Bucket is not publicly accessible"
                ),
                remediation=(
                    f"Set public_access to 'private' for '{bucket.resource}'.  "
                    f"Enable S3 Block Public Access at both the account and "
                    f"bucket level."
                ),
                remediation_snippet={
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                },
            ))

    return findings


def check_missing_encryption(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """
    Flag the absence of encryption configuration across the entire dataset.

    CIS 2.1.3 — Ensure S3 bucket has server-side encryption enabled.
    """
    # Check whether any policy Condition references encryption keys
    encryption_enforced = False
    for policy in policies:
        for stmt in policy.statements:
            if stmt.conditions is not None:
                cond_str = str(stmt.conditions).lower()
                if ("s3:x-amz-server-side-encryption" in cond_str
                        or "aws:securetransport" in cond_str):
                    encryption_enforced = True
                    break
        if encryption_enforced:
            break

    if encryption_enforced:
        return []

    return [Finding(
        finding_id="BUCKET-NO-ENCRYPTION",
        title="No Encryption Configuration Detected",
        description=(
            "Neither the storage inventory CSV nor any policy file "
            "references encryption settings (SSE-S3, SSE-KMS, or "
            "aws:SecureTransport conditions).  Data at rest and in "
            "transit may be unprotected."
        ),
        source_file="All files (absence)",
        source_reference=(
            "No encryption-related fields or Condition keys found "
            "in any input file"
        ),
        severity="High",
        confidence="Needs Context",
        cis_benchmark=(
            "CIS 2.1.3 — Ensure S3 bucket has server-side encryption enabled"
        ),
        remediation=(
            "Enable server-side encryption (SSE-S3 or SSE-KMS) on every "
            "bucket.  Add a bucket-policy Condition requiring "
            "s3:x-amz-server-side-encryption for PutObject calls and "
            "aws:SecureTransport = true for all calls."
        ),
        remediation_snippet={
            "Statement": [{
                "Sid": "DenyUnencryptedUploads",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": "arn:aws:s3:::your-bucket/*",
                "Condition": {
                    "StringNotEquals": {
                        "s3:x-amz-server-side-encryption": "AES256"
                    }
                },
            }],
        },
    )]


def check_missing_logging_versioning(
    buckets: List[BucketRecord],
) -> List[Finding]:
    """
    Flag the absence of ``logging_enabled`` and ``versioning_enabled``
    columns in the inventory schema.

    CIS 2.1.4 — Ensure S3 bucket access logging is enabled.
    """
    # Inspect the BucketRecord fields to see if these columns exist
    existing_fields = {f for f in BucketRecord.__dataclass_fields__}
    missing_cols: List[str] = []

    if "logging_enabled" not in existing_fields:
        missing_cols.append("logging_enabled")
    if "versioning_enabled" not in existing_fields:
        missing_cols.append("versioning_enabled")

    if not missing_cols:
        return []

    return [Finding(
        finding_id="BUCKET-NO-LOGGING-VERSIONING",
        title="No Logging or Versioning Metadata in Inventory",
        description=(
            f"The storage inventory CSV schema is missing columns: "
            f"{', '.join(missing_cols)}.  Without this metadata it is "
            f"impossible to verify whether access logging and object "
            f"versioning are enabled on the {len(buckets)} inventoried "
            f"bucket(s)."
        ),
        source_file="storage_inventory.csv",
        source_reference=f"CSV header — missing columns: {', '.join(missing_cols)}",
        severity="Medium",
        confidence="Needs Context",
        cis_benchmark=(
            "CIS 2.1.4 — Ensure S3 bucket access logging is enabled"
        ),
        remediation=(
            "Add 'logging_enabled' and 'versioning_enabled' boolean "
            "columns to the storage inventory CSV.  Enable access "
            "logging and object versioning on all production buckets."
        ),
        remediation_snippet=None,
    )]


# ═══════════════════════════════════════════════════════════════════════════════
#  Composite runner
# ═══════════════════════════════════════════════════════════════════════════════

def run_bucket_rules(
    buckets: List[BucketRecord],
    policies: List[PolicyDocument],
) -> List[Finding]:
    """Execute all bucket-related security rules and return findings."""
    findings: List[Finding] = []

    # Policy-level checks — only on bucket policies
    for policy in policies:
        if policy.policy_type == "bucket_policy":
            findings.extend(check_wildcard_principal(policy))

    # Inventory-level checks
    findings.extend(check_public_access_flags(buckets))
    findings.extend(check_missing_encryption(buckets, policies))
    findings.extend(check_missing_logging_versioning(buckets))

    return findings
