"""
Unit tests for IAM and Bucket security rule engines.
"""

import pytest

from models.findings import PolicyDocument, PolicyStatement, BucketRecord
from rules.iam_rules import (
    check_wildcard_actions,
    check_wildcard_resources,
    check_no_deny_statements,
    check_no_conditions,
    run_iam_rules,
)
from rules.bucket_rules import (
    check_wildcard_principal,
    check_public_access_flags,
    check_missing_encryption,
    check_missing_logging_versioning,
    run_bucket_rules,
)


class TestIAMRules:
    """Tests for IAM policy rules."""

    def test_wildcard_actions_detected(self):
        stmt = PolicyStatement(
            sid="WildcardStmt",
            effect="Allow",
            actions=["*"],
            resources=["arn:aws:s3:::my-bucket/*"],
        )
        doc = PolicyDocument(
            file_path="mock.json",
            file_name="mock.json",
            version="2012-10-17",
            statements=[stmt],
            policy_type="iam_policy",
        )
        findings = check_wildcard_actions(doc)
        assert len(findings) == 1
        assert findings[0].finding_id == "IAM-WILDCARD-ACTIONS"
        assert findings[0].severity == "Critical"
        assert findings[0].confidence == "Confirmed"
        assert "CIS 1.16" in findings[0].cis_benchmark

    def test_wildcard_resources_detected(self):
        stmt = PolicyStatement(
            sid="WildcardResourceStmt",
            effect="Allow",
            actions=["s3:GetObject"],
            resources=["*"],
        )
        doc = PolicyDocument(
            file_path="mock.json",
            file_name="mock.json",
            version="2012-10-17",
            statements=[stmt],
            policy_type="iam_policy",
        )
        findings = check_wildcard_resources(doc)
        assert len(findings) == 1
        assert findings[0].finding_id == "IAM-WILDCARD-RESOURCES"
        assert findings[0].severity == "High"

    def test_no_deny_statement_detected(self):
        stmt = PolicyStatement(
            sid="OnlyAllow",
            effect="Allow",
            actions=["s3:GetObject"],
            resources=["arn:aws:s3:::secure-bkt/*"],
        )
        doc = PolicyDocument(
            file_path="mock.json",
            file_name="mock.json",
            version="2012-10-17",
            statements=[stmt],
            policy_type="iam_policy",
        )
        findings = check_no_deny_statements(doc)
        assert len(findings) == 1
        assert findings[0].finding_id == "IAM-NO-DENY"
        assert findings[0].severity == "Medium"

    def test_has_deny_statement_passes(self):
        allow_stmt = PolicyStatement(
            sid="AllowStmt", effect="Allow", actions=["s3:GetObject"], resources=["arn:aws:s3:::bkt/*"]
        )
        deny_stmt = PolicyStatement(
            sid="DenyStmt", effect="Deny", actions=["s3:DeleteBucket"], resources=["*"]
        )
        doc = PolicyDocument(
            file_path="mock.json",
            file_name="mock.json",
            version="2012-10-17",
            statements=[allow_stmt, deny_stmt],
            policy_type="iam_policy",
        )
        findings = check_no_deny_statements(doc)
        assert len(findings) == 0

    def test_missing_conditions_detected(self):
        stmt = PolicyStatement(
            sid="NoCond",
            effect="Allow",
            actions=["s3:GetObject"],
            resources=["arn:aws:s3:::bkt/*"],
            conditions=None,
        )
        doc = PolicyDocument(
            file_path="mock.json",
            file_name="mock.json",
            version="2012-10-17",
            statements=[stmt],
            policy_type="iam_policy",
        )
        findings = check_no_conditions(doc)
        assert len(findings) == 1
        assert findings[0].finding_id == "IAM-NO-CONDITIONS"


class TestBucketRules:
    """Tests for Bucket policy and inventory rules."""

    def test_wildcard_principal_detected(self):
        stmt = PolicyStatement(
            sid="PublicBucket",
            effect="Allow",
            actions=["s3:GetObject"],
            resources=["arn:aws:s3:::my-bkt/*"],
            principal="*",
        )
        doc = PolicyDocument(
            file_path="sample_bucket_policy.json",
            file_name="sample_bucket_policy.json",
            version="2012-10-17",
            statements=[stmt],
            policy_type="bucket_policy",
        )
        findings = check_wildcard_principal(doc)
        assert len(findings) == 1
        assert findings[0].finding_id == "BUCKET-WILDCARD-PRINCIPAL"
        assert findings[0].severity == "Critical"
        assert "CIS 2.1.2" in findings[0].cis_benchmark

    def test_public_access_flag_detected(self):
        buckets = [
            BucketRecord("bkt-1", "object-storage", "public-read", "admin", "test"),
            BucketRecord("bkt-2", "object-storage", "private", "admin", "test"),
        ]
        findings = check_public_access_flags(buckets)
        assert len(findings) == 1
        assert findings[0].finding_id == "BUCKET-PUBLIC-ACCESS"
        assert "bkt-1" in findings[0].title
        assert findings[0].severity == "High"

    def test_missing_encryption_detected_and_cleared_with_condition(self):
        buckets = [BucketRecord("bkt-1", "object-storage", "private", "admin", "test")]
        # Without encryption
        doc_insecure = PolicyDocument(
            "p.json", "p.json", "2012-10-17",
            [PolicyStatement("1", "Allow", ["s3:GetObject"], ["*"])],
            "iam_policy",
        )
        findings = check_missing_encryption(buckets, [doc_insecure])
        assert len(findings) == 1
        assert findings[0].finding_id == "BUCKET-NO-ENCRYPTION"

        # With encryption condition
        doc_secure = PolicyDocument(
            "p.json", "p.json", "2012-10-17",
            [PolicyStatement(
                "1", "Deny", ["s3:PutObject"], ["*"],
                conditions={"StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}}
            )],
            "bucket_policy",
        )
        findings_secure = check_missing_encryption(buckets, [doc_secure])
        assert len(findings_secure) == 0
