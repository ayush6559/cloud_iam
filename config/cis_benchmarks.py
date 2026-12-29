"""
CIS AWS Foundations Benchmark reference mappings.

Maps internal finding IDs to their corresponding CIS Benchmark controls,
descriptions, and documentation URLs for audit report labelling.

Reference: CIS Amazon Web Services Foundations Benchmark v3.0.0
"""

from typing import NamedTuple


class CISControl(NamedTuple):
    """A single CIS Benchmark control reference."""
    control_id: str
    title: str
    section: str
    url: str


# ── Mapping: finding_id  →  CISControl ──────────────────────────────────────

CIS_BENCHMARK_MAP: dict[str, CISControl] = {

    # ── IAM Findings ─────────────────────────────────────────────────────────
    "IAM-WILDCARD-ACTIONS": CISControl(
        control_id="CIS 1.16",
        title="Ensure IAM policies that allow full \"*:*\" administrative "
              "privileges are not attached",
        section="1 Identity and Access Management",
        url="https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "iam-controls.html#iam-1",
    ),
    "IAM-WILDCARD-RESOURCES": CISControl(
        control_id="CIS 1.16",
        title="Scope IAM policy resources to specific ARNs",
        section="1 Identity and Access Management",
        url="https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "iam-controls.html#iam-1",
    ),
    "IAM-NO-DENY": CISControl(
        control_id="AWS Best Practice",
        title="Use explicit Deny statements for defense-in-depth",
        section="1 Identity and Access Management",
        url="https://docs.aws.amazon.com/IAM/latest/UserGuide/"
            "best-practices.html",
    ),
    "IAM-NO-CONDITIONS": CISControl(
        control_id="CIS 1.14",
        title="Ensure MFA / conditional access is enforced on privileged actions",
        section="1 Identity and Access Management",
        url="https://docs.aws.amazon.com/IAM/latest/UserGuide/"
            "best-practices.html#use-policy-conditions",
    ),

    # ── Bucket / S3 Findings ─────────────────────────────────────────────────
    "BUCKET-WILDCARD-PRINCIPAL": CISControl(
        control_id="CIS 2.1.2",
        title="Ensure S3 Bucket Policy does not grant public access",
        section="2 Storage",
        url="https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "s3-controls.html#s3-2",
    ),
    "BUCKET-PUBLIC-ACCESS": CISControl(
        control_id="CIS 2.1.1",
        title="Ensure S3 Bucket is not publicly accessible",
        section="2 Storage",
        url="https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "s3-controls.html#s3-1",
    ),
    "BUCKET-NO-ENCRYPTION": CISControl(
        control_id="CIS 2.1.3",
        title="Ensure S3 bucket has server-side encryption enabled",
        section="2 Storage",
        url="https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "s3-controls.html#s3-4",
    ),
    "BUCKET-NO-LOGGING-VERSIONING": CISControl(
        control_id="CIS 2.1.4",
        title="Ensure S3 bucket access logging is enabled",
        section="2 Storage",
        url="https://docs.aws.amazon.com/securityhub/latest/userguide/"
            "s3-controls.html#s3-9",
    ),

    # ── Cross-File Findings ──────────────────────────────────────────────────
    "CROSS-ORPHANED-BUCKET": CISControl(
        control_id="AWS Best Practice",
        title="Every bucket should have an explicit bucket policy",
        section="2 Storage",
        url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/"
            "bucket-policies.html",
    ),
    "CROSS-PHANTOM-REFERENCE": CISControl(
        control_id="AWS Best Practice",
        title="Policies should reference existing resources",
        section="2 Storage",
        url="https://docs.aws.amazon.com/IAM/latest/UserGuide/"
            "access_policies.html",
    ),
    "CROSS-ACCESS-CONTRADICTION": CISControl(
        control_id="CIS 2.1.2",
        title="Access flags must be consistent with governing policies",
        section="2 Storage",
        url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/"
            "access-control-block-public-access.html",
    ),
}


def get_cis_control(finding_id: str) -> CISControl | None:
    """Look up the CIS control for a given finding ID."""
    return CIS_BENCHMARK_MAP.get(finding_id)
