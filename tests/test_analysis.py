"""
Unit tests for Correlator, Contradictions, and Risk Scorer.
"""

import pytest

from models.findings import BucketRecord, PolicyDocument, PolicyStatement, Finding
from analysis.correlator import detect_orphaned_buckets, detect_phantom_references
from analysis.contradictions import detect_access_contradictions
from analysis.scorer import compute_security_score, SEVERITY_WEIGHTS


class TestCorrelator:
    """Tests for cross-file correlation logic."""

    def test_detect_orphaned_buckets(self):
        buckets = [
            BucketRecord("bkt-1", "object-storage", "private", "admin", "test"),
            BucketRecord("bkt-2", "object-storage", "private", "admin", "test"),
        ]
        # Policy only mentions bkt-1
        doc = PolicyDocument(
            "p.json", "p.json", "2012-10-17",
            [PolicyStatement("1", "Allow", ["s3:GetObject"], ["arn:aws:s3:::bkt-1/*"])],
            "bucket_policy",
        )
        findings = detect_orphaned_buckets(buckets, [doc])
        assert len(findings) == 1
        assert findings[0].finding_id == "CROSS-ORPHANED-BUCKET"
        assert "bkt-2" in findings[0].title

    def test_detect_phantom_references(self):
        buckets = [
            BucketRecord("bkt-1", "object-storage", "private", "admin", "test"),
        ]
        # Policy references bkt-phantom
        doc = PolicyDocument(
            "p.json", "p.json", "2012-10-17",
            [PolicyStatement("1", "Allow", ["s3:GetObject"], ["arn:aws:s3:::bkt-phantom/*"])],
            "bucket_policy",
        )
        findings = detect_phantom_references(buckets, [doc])
        assert len(findings) == 1
        assert findings[0].finding_id == "CROSS-PHANTOM-REFERENCE"
        assert "bkt-phantom" in findings[0].title


class TestContradictions:
    """Tests for inventory access flag vs. policy permission contradictions."""

    def test_public_bucket_with_no_policy(self):
        buckets = [
            BucketRecord("pub-bkt", "object-storage", "public-read", "admin", "test"),
        ]
        findings = detect_access_contradictions(buckets, [])
        assert len(findings) == 1
        assert findings[0].finding_id == "CROSS-ACCESS-CONTRADICTION"
        assert "pub-bkt" in findings[0].title
        assert findings[0].severity == "High"

    def test_private_bucket_exposed_by_policy(self):
        buckets = [
            BucketRecord("secret-bkt", "object-storage", "private", "admin", "test"),
        ]
        doc = PolicyDocument(
            "p.json", "p.json", "2012-10-17",
            [PolicyStatement("1", "Allow", ["s3:GetObject"], ["arn:aws:s3:::secret-bkt/*"], principal="*")],
            "bucket_policy",
        )
        findings = detect_access_contradictions(buckets, [doc])
        assert len(findings) == 1
        assert findings[0].finding_id == "CROSS-ACCESS-CONTRADICTION"
        assert "secret-bkt" in findings[0].title
        assert findings[0].severity == "Critical"


class TestScorer:
    """Tests for risk scoring formula and thresholds."""

    def test_clean_state_scores_100(self):
        score, label, counts = compute_security_score([])
        assert score == 100.0
        assert "Excellent" in label
        assert counts["Critical"] == 0

    def test_deductions_are_exact(self):
        findings = [
            Finding("1", "Crit", "d", "f", "r", "Critical", "Confirmed", "c", "m"),
            Finding("2", "High", "d", "f", "r", "High", "Confirmed", "c", "m"),
            Finding("3", "Med", "d", "f", "r", "Medium", "Confirmed", "c", "m"),
            Finding("4", "Low", "d", "f", "r", "Low", "Confirmed", "c", "m"),
        ]
        # 100 - (25 + 15 + 10 + 5) = 45 -> Poor
        score, label, counts = compute_security_score(findings)
        assert score == 45.0
        assert "Poor" in label
        assert counts["Critical"] == 1
        assert counts["High"] == 1
        assert counts["Medium"] == 1
        assert counts["Low"] == 1

    def test_score_floors_at_zero(self):
        findings = [
            Finding(str(i), f"Crit {i}", "d", "f", "r", "Critical", "Confirmed", "c", "m")
            for i in range(10)
        ]
        score, label, counts = compute_security_score(findings)
        assert score == 0.0
        assert "Critical" in label
