"""
Unit tests for CSV and JSON policy parsers.
"""

import json
import os
import tempfile
import pytest

from parsers.csv_parser import parse_storage_inventory, REQUIRED_COLUMNS
from parsers.policy_parser import parse_policy_file, load_all_policies, _detect_policy_type
from models.findings import BucketRecord, PolicyDocument


class TestCSVParser:
    """Tests for storage_inventory.csv parser."""

    def test_parse_valid_csv(self, tmp_path):
        csv_file = tmp_path / "valid_inventory.csv"
        csv_file.write_text(
            "resource,type,public_access,owner,comment\n"
            "bucket-alpha,object-storage,private,admin,test\n"
            "bucket-beta,object-storage,public-read,sec-team,prod\n",
            encoding="utf-8",
        )
        records = parse_storage_inventory(str(csv_file))
        assert len(records) == 2
        assert isinstance(records[0], BucketRecord)
        assert records[0].resource == "bucket-alpha"
        assert records[0].public_access == "private"
        assert records[1].resource == "bucket-beta"
        assert records[1].public_access == "public-read"

    def test_missing_file_raises_error(self):
        with pytest.raises(FileNotFoundError):
            parse_storage_inventory("non_existent_inventory.csv")

    def test_missing_required_column_raises_error(self, tmp_path):
        csv_file = tmp_path / "invalid_columns.csv"
        csv_file.write_text(
            "resource,type,owner,comment\n"  # missing 'public_access'
            "bucket-alpha,object-storage,admin,test\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="missing required column"):
            parse_storage_inventory(str(csv_file))

    def test_empty_field_raises_error(self, tmp_path):
        csv_file = tmp_path / "empty_cell.csv"
        csv_file.write_text(
            "resource,type,public_access,owner,comment\n"
            "bucket-alpha,,private,admin,test\n",  # empty 'type'
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="column 'type' is empty"):
            parse_storage_inventory(str(csv_file))

    def test_empty_csv_raises_error(self, tmp_path):
        csv_file = tmp_path / "empty.csv"
        csv_file.write_text("", encoding="utf-8")
        with pytest.raises(ValueError, match="empty or has no header"):
            parse_storage_inventory(str(csv_file))

    def test_header_only_csv_raises_error(self, tmp_path):
        csv_file = tmp_path / "header_only.csv"
        csv_file.write_text("resource,type,public_access,owner,comment\n", encoding="utf-8")
        with pytest.raises(ValueError, match="no data rows"):
            parse_storage_inventory(str(csv_file))


class TestPolicyParser:
    """Tests for AWS JSON policy parser."""

    def test_parse_valid_bucket_policy(self, tmp_path):
        policy_data = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowGet",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*",
                }
            ],
        }
        policy_file = tmp_path / "sample_bucket_policy.json"
        policy_file.write_text(json.dumps(policy_data), encoding="utf-8")

        doc = parse_policy_file(str(policy_file))
        assert doc.policy_type == "bucket_policy"
        assert len(doc.statements) == 1
        stmt = doc.statements[0]
        assert stmt.sid == "AllowGet"
        assert stmt.actions == ["s3:GetObject"]  # normalised to list
        assert stmt.resources == ["arn:aws:s3:::my-bucket/*"]
        assert stmt.has_wildcard_principal() is True
        assert doc.get_referenced_bucket_names() == ["my-bucket"]

    def test_parse_valid_iam_policy(self, tmp_path):
        policy_data = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllAccess",
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                }
            ],
        }
        policy_file = tmp_path / "sample_iam_policy.json"
        policy_file.write_text(json.dumps(policy_data), encoding="utf-8")

        doc = parse_policy_file(str(policy_file))
        assert doc.policy_type == "iam_policy"
        assert len(doc.statements) == 1
        stmt = doc.statements[0]
        assert stmt.has_wildcard_actions() is True
        assert stmt.has_wildcard_resources() is True

    def test_malformed_json_raises_error(self, tmp_path):
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("{ Version: '2012-10-17', Statement: [ }", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid JSON"):
            parse_policy_file(str(bad_file))

    def test_missing_version_raises_error(self, tmp_path):
        no_ver = tmp_path / "no_ver.json"
        no_ver.write_text(json.dumps({"Statement": []}), encoding="utf-8")
        with pytest.raises(ValueError, match="missing 'Version'"):
            parse_policy_file(str(no_ver))

    def test_invalid_effect_raises_error(self, tmp_path):
        bad_effect = tmp_path / "bad_effect.json"
        bad_effect.write_text(
            json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Sid": "1", "Effect": "Permit", "Action": "s3:ListBucket"}],
            }),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="must be 'Allow' or 'Deny'"):
            parse_policy_file(str(bad_effect))

    def test_load_all_policies_discovers_files(self, tmp_path):
        for name in ["sample_bucket_policy.json", "sample_iam_policy.json", "ignore_me.txt"]:
            f = tmp_path / name
            if name.endswith(".json"):
                f.write_text(json.dumps({"Version": "2012-10-17", "Statement": []}))
            else:
                f.write_text("random")

        policies = load_all_policies(str(tmp_path))
        assert len(policies) == 2
        file_names = [p.file_name for p in policies]
        assert "sample_bucket_policy.json" in file_names
        assert "sample_iam_policy.json" in file_names
