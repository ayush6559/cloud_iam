"""
Edge-case tests: clean/secure environments, malformed inputs, boundary states.
"""

import json
import os
import tempfile
import pytest

from main import run_audit
from models.findings import AuditResult


def test_clean_secure_environment(tmp_path):
    """
    Test a fully hardened, secure dataset.
    Should produce near-zero findings and score 100 / 'Excellent'.
    """
    # 1. Secure inventory: 1 private bucket
    csv_file = tmp_path / "storage_inventory.csv"
    csv_file.write_text(
        "resource,type,public_access,owner,comment\n"
        "secure-production-vault,object-storage,private,sec-team,production\n",
        encoding="utf-8",
    )

    # 2. Hardened Bucket Policy:
    # - Specific principal role (no wildcard *)
    # - Strict conditions (HTTPS SecureTransport + SSE-KMS encryption)
    # - Explicit Deny statement
    # - Matches inventory bucket 'secure-production-vault'
    bucket_policy_data = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowAppRoleRead",
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::123456789012:role/ProductionAppRole"
                },
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::secure-production-vault/*"],
                "Condition": {
                    "Bool": {
                        "aws:SecureTransport": "true"
                    }
                }
            },
            {
                "Sid": "DenyUnencryptedUploads",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": ["arn:aws:s3:::secure-production-vault/*"],
                "Condition": {
                    "StringNotEquals": {
                        "s3:x-amz-server-side-encryption": "AES256"
                    }
                }
            }
        ]
    }
    bkt_policy_file = tmp_path / "sample_bucket_policy.json"
    bkt_policy_file.write_text(json.dumps(bucket_policy_data), encoding="utf-8")

    # Run audit on this clean fixture
    result = run_audit(str(tmp_path))

    # Assertions
    assert isinstance(result, AuditResult)
    assert result.buckets_analyzed == 1
    assert result.policies_analyzed == 1
    # Check that critical/high findings are 0
    assert result.findings_by_severity.get("Critical", 0) == 0
    assert result.findings_by_severity.get("High", 0) == 0
    # Score should be high (only the context warning for logging_enabled CSV column might deduct 10 pts)
    assert result.security_posture_score >= 90.0
    assert "Excellent" in result.score_interpretation


def test_empty_statement_policy(tmp_path):
    """Test policy with empty Statement list."""
    csv_file = tmp_path / "storage_inventory.csv"
    csv_file.write_text(
        "resource,type,public_access,owner,comment\n"
        "test-bucket,object-storage,private,admin,test\n",
        encoding="utf-8",
    )
    policy_file = tmp_path / "sample_iam_policy.json"
    policy_file.write_text(
        json.dumps({"Version": "2012-10-17", "Statement": []}),
        encoding="utf-8",
    )

    result = run_audit(str(tmp_path))
    assert result.policies_analyzed == 1
    assert result.total_findings > 0  # orphaned bucket warning will trigger


def test_corrupted_json_handled_gracefully(tmp_path):
    """Verify that malformed JSON raises descriptive error."""
    csv_file = tmp_path / "storage_inventory.csv"
    csv_file.write_text(
        "resource,type,public_access,owner,comment\n"
        "test-bucket,object-storage,private,admin,test\n",
        encoding="utf-8",
    )
    bad_json = tmp_path / "sample_iam_policy.json"
    bad_json.write_text("{ unquoted_key: 123 ", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        run_audit(str(tmp_path))


def test_missing_inventory_csv_handled_gracefully(tmp_path):
    """Verify missing storage_inventory.csv raises FileNotFoundError."""
    with pytest.raises(FileNotFoundError, match="Storage inventory file not found"):
        run_audit(str(tmp_path))
