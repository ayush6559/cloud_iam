"""
JSON policy parser for AWS IAM and S3 bucket policies.

Handles both identity-based (IAM) and resource-based (S3 bucket) policies.
Normalises Action / Resource fields to lists, detects policy type by the
presence of a Principal field, and validates the JSON structure with
descriptive errors.
"""

from __future__ import annotations

import json
import os
from typing import Any, List

from models.findings import PolicyDocument, PolicyStatement


# ═══════════════════════════════════════════════════════════════════════════════
#  Internal helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _normalise_to_list(value: Any) -> List[str]:
    """
    Normalise a value that may be a single string or a list of strings
    into a list of strings.

    >>> _normalise_to_list("s3:GetObject")
    ['s3:GetObject']
    >>> _normalise_to_list(["s3:GetObject", "s3:PutObject"])
    ['s3:GetObject', 's3:PutObject']
    """
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _detect_policy_type(data: dict) -> str:
    """
    Determine whether a policy is a *bucket* policy or an *IAM* policy.

    Heuristic: if any Statement contains a "Principal" key, the policy is
    a resource-based (bucket) policy.  Otherwise it is an identity-based
    (IAM) policy.
    """
    statements = data.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if isinstance(stmt, dict) and "Principal" in stmt:
            return "bucket_policy"

    return "iam_policy"


# ═══════════════════════════════════════════════════════════════════════════════
#  Public API
# ═══════════════════════════════════════════════════════════════════════════════

def parse_policy_file(file_path: str) -> PolicyDocument:
    """
    Parse a single AWS policy JSON file into a PolicyDocument.

    Args:
        file_path: Path to the JSON file.

    Returns:
        A validated PolicyDocument instance.

    Raises:
        FileNotFoundError: File does not exist.
        ValueError:        JSON is malformed or required fields are absent.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Policy file not found: {file_path}")

    with open(file_path, "r", encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {file_path}: {exc}") from exc

    # ── Top-level validation ─────────────────────────────────────────────
    if not isinstance(data, dict):
        raise ValueError(
            f"Policy root must be a JSON object, got "
            f"{type(data).__name__}: {file_path}"
        )

    version = data.get("Version", "")
    if not version:
        raise ValueError(f"Policy is missing 'Version' field: {file_path}")

    raw_statements = data.get("Statement")
    if raw_statements is None:
        raise ValueError(f"Policy is missing 'Statement' field: {file_path}")

    # Accept a single Statement object as well as an array
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    elif not isinstance(raw_statements, list):
        raise ValueError(
            f"'Statement' must be a JSON object or array: {file_path}"
        )

    policy_type = _detect_policy_type(data)
    file_name = os.path.basename(file_path)

    # ── Statement-level parsing ──────────────────────────────────────────
    statements: List[PolicyStatement] = []

    for idx, raw in enumerate(raw_statements):
        if not isinstance(raw, dict):
            raise ValueError(
                f"Statement[{idx}] must be a JSON object in {file_path}"
            )

        effect = raw.get("Effect", "")
        if effect not in ("Allow", "Deny"):
            raise ValueError(
                f"Statement[{idx}].Effect must be 'Allow' or 'Deny', "
                f"got '{effect}': {file_path}"
            )

        statements.append(
            PolicyStatement(
                sid=raw.get("Sid", f"Statement_{idx}"),
                effect=effect,
                actions=_normalise_to_list(raw.get("Action", [])),
                resources=_normalise_to_list(raw.get("Resource", [])),
                principal=raw.get("Principal"),
                conditions=raw.get("Condition"),
            )
        )

    return PolicyDocument(
        file_path=file_path,
        file_name=file_name,
        version=version,
        statements=statements,
        policy_type=policy_type,
    )


def load_all_policies(directory: str) -> List[PolicyDocument]:
    """
    Discover and parse every ``*_policy.json`` file in *directory*.

    Args:
        directory: Path to the input folder.

    Returns:
        A sorted list of PolicyDocument objects.

    Raises:
        FileNotFoundError: If the directory does not exist.
    """
    if not os.path.isdir(directory):
        raise FileNotFoundError(f"Input directory not found: {directory}")

    policies: List[PolicyDocument] = []

    for filename in sorted(os.listdir(directory)):
        if filename.endswith("_policy.json"):
            full_path = os.path.join(directory, filename)
            policies.append(parse_policy_file(full_path))

    return policies
