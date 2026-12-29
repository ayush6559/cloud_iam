"""
Security rules for AWS IAM identity-based policies.

Each check function inspects parsed PolicyDocument objects and returns
a list of Finding instances.  Rules are deterministic — every finding
is triggered by verifiable logic against parsed input, never hardcoded.

Checks implemented:
  • Wildcard actions   (Action: "*")           → CIS 1.16
  • Wildcard resources (Resource: "*")         → CIS 1.16
  • Missing Deny statements                   → AWS best practice
  • Missing Condition constraints             → CIS 1.14 / best practice
"""

from __future__ import annotations

from typing import List

from models.findings import Finding, PolicyDocument


# ═══════════════════════════════════════════════════════════════════════════════
#  Individual rule checks
# ═══════════════════════════════════════════════════════════════════════════════

def check_wildcard_actions(policy: PolicyDocument) -> List[Finding]:
    """
    Flag Allow statements that grant ``Action: "*"`` (all API actions).

    CIS 1.16 — Ensure IAM policies that allow full ``"*:*"`` administrative
    privileges are not attached.
    """
    findings: List[Finding] = []

    for stmt in policy.statements:
        if stmt.effect == "Allow" and stmt.has_wildcard_actions():
            # Build the combined finding for wildcard actions + resources
            also_wildcard_res = stmt.has_wildcard_resources()
            desc_suffix = (
                " Combined with Resource: \"*\", this grants unrestricted "
                "administrator access to every AWS service and resource."
                if also_wildcard_res
                else ""
            )

            findings.append(Finding(
                finding_id="IAM-WILDCARD-ACTIONS",
                title="Unrestricted IAM Actions (Action: \"*\")",
                description=(
                    f"Statement '{stmt.sid}' in {policy.file_name} grants "
                    f"Action: \"*\", permitting every AWS API call.{desc_suffix}"
                ),
                source_file=policy.file_name,
                source_reference=f"Statement['{stmt.sid}'].Action = \"*\"",
                severity="Critical",
                confidence="Confirmed",
                cis_benchmark=(
                    "CIS 1.16 — Ensure IAM policies with full \"*:*\" "
                    "admin privileges are not attached"
                ),
                remediation=(
                    "Replace Action: \"*\" with the minimum set of actions "
                    "required by the workload (e.g., \"s3:GetObject\", "
                    "\"s3:PutObject\").  Apply the principle of least privilege."
                ),
                remediation_snippet={
                    "Statement": [{
                        "Sid": stmt.sid,
                        "Effect": "Allow",
                        "Action": [
                            "s3:GetObject",
                            "s3:PutObject",
                            "s3:ListBucket"
                        ],
                        "Resource": (
                            ["arn:aws:s3:::your-bucket",
                             "arn:aws:s3:::your-bucket/*"]
                            if also_wildcard_res else stmt.resources
                        ),
                    }],
                },
            ))

    return findings


def check_wildcard_resources(policy: PolicyDocument) -> List[Finding]:
    """
    Flag Allow statements that grant ``Resource: "*"`` but do NOT also have
    ``Action: "*"`` (the combined case is already covered by
    ``check_wildcard_actions``).
    """
    findings: List[Finding] = []

    for stmt in policy.statements:
        if (
            stmt.effect == "Allow"
            and stmt.has_wildcard_resources()
            and not stmt.has_wildcard_actions()
        ):
            actions_str = ", ".join(stmt.actions)
            findings.append(Finding(
                finding_id="IAM-WILDCARD-RESOURCES",
                title="Unrestricted IAM Resources (Resource: \"*\")",
                description=(
                    f"Statement '{stmt.sid}' in {policy.file_name} allows "
                    f"actions [{actions_str}] on Resource: \"*\" — every "
                    f"resource in the AWS account."
                ),
                source_file=policy.file_name,
                source_reference=f"Statement['{stmt.sid}'].Resource = \"*\"",
                severity="High",
                confidence="Confirmed",
                cis_benchmark="CIS 1.16 — Scope resources to specific ARNs",
                remediation=(
                    "Replace Resource: \"*\" with explicit ARNs for the "
                    "buckets or resources this policy should govern."
                ),
                remediation_snippet={
                    "Statement": [{
                        "Sid": stmt.sid,
                        "Effect": "Allow",
                        "Action": stmt.actions,
                        "Resource": [
                            "arn:aws:s3:::your-specific-bucket",
                            "arn:aws:s3:::your-specific-bucket/*",
                        ],
                    }],
                },
            ))

    return findings


def check_no_deny_statements(policy: PolicyDocument) -> List[Finding]:
    """
    Flag policies that contain Allow statements but no explicit Deny
    guardrails.  Explicit Deny provides defense-in-depth.
    """
    has_deny = any(s.effect == "Deny" for s in policy.statements)
    has_allow = any(s.effect == "Allow" for s in policy.statements)

    if has_allow and not has_deny:
        return [Finding(
            finding_id="IAM-NO-DENY",
            title="No Explicit Deny Statements in Policy",
            description=(
                f"Policy '{policy.file_name}' contains only Allow "
                f"statement(s) with no explicit Deny guardrails.  "
                f"An explicit Deny on destructive actions provides "
                f"defense-in-depth even if an Allow is too broad."
            ),
            source_file=policy.file_name,
            source_reference="All Statements — absence of Effect: \"Deny\"",
            severity="Medium",
            confidence="Confirmed",
            cis_benchmark=(
                "AWS Best Practice — Defense-in-depth with explicit Deny"
            ),
            remediation=(
                "Add explicit Deny statements for high-impact actions "
                "such as s3:DeleteBucket, s3:PutBucketPolicy, "
                "iam:CreateUser, and iam:DeleteUser — ideally requiring "
                "MFA for override."
            ),
            remediation_snippet={
                "Statement": [{
                    "Sid": "DenyDestructiveActions",
                    "Effect": "Deny",
                    "Action": [
                        "s3:DeleteBucket",
                        "s3:PutBucketPolicy",
                        "iam:CreateUser",
                        "iam:DeleteUser",
                    ],
                    "Resource": "*",
                    "Condition": {
                        "BoolIfExists": {
                            "aws:MultiFactorAuthPresent": "false"
                        }
                    },
                }],
            },
        )]

    return []


def check_no_conditions(policy: PolicyDocument) -> List[Finding]:
    """
    Flag Allow statements that lack a ``Condition`` block (no MFA, no
    source-IP restriction, no SecureTransport requirement, etc.).
    """
    findings: List[Finding] = []

    for stmt in policy.statements:
        if stmt.effect == "Allow" and stmt.conditions is None:
            findings.append(Finding(
                finding_id="IAM-NO-CONDITIONS",
                title="Allow Statement Without Condition Constraints",
                description=(
                    f"Statement '{stmt.sid}' in {policy.file_name} grants "
                    f"access with no Condition block.  Missing conditions "
                    f"like aws:MultiFactorAuthPresent, aws:SourceIp, or "
                    f"aws:SecureTransport leave the permission unconditionally "
                    f"open."
                ),
                source_file=policy.file_name,
                source_reference=(
                    f"Statement['{stmt.sid}'] — Condition key is absent"
                ),
                severity="Medium",
                confidence="Confirmed",
                cis_benchmark=(
                    "CIS 1.14 — Enforce MFA / conditional access on "
                    "privileged actions"
                ),
                remediation=(
                    "Add a Condition block.  Recommended conditions: "
                    "aws:SecureTransport = true (HTTPS only), "
                    "aws:MultiFactorAuthPresent = true (MFA for sensitive "
                    "ops), aws:SourceIp for IP allow-listing."
                ),
                remediation_snippet={
                    "Condition": {
                        "Bool": {
                            "aws:SecureTransport": "true"
                        },
                        "BoolIfExists": {
                            "aws:MultiFactorAuthPresent": "true"
                        },
                    },
                },
            ))

    return findings


# ═══════════════════════════════════════════════════════════════════════════════
#  Composite runner
# ═══════════════════════════════════════════════════════════════════════════════

def run_iam_rules(policy: PolicyDocument) -> List[Finding]:
    """Execute all IAM security rules against *policy* and return findings."""
    findings: List[Finding] = []
    findings.extend(check_wildcard_actions(policy))
    findings.extend(check_wildcard_resources(policy))
    findings.extend(check_no_deny_statements(policy))
    findings.extend(check_no_conditions(policy))
    return findings
