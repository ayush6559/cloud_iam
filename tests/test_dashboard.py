"""
Integration tests for the Flask dashboard application and endpoints.
"""

import io
import json
import os
import pytest

from app import app, SAMPLE_DIR


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_dashboard_index(client):
    """Verify that the dashboard main page renders successfully."""
    response = client.get("/")
    assert response.status_code == 200
    assert b"Cloud Security Auditor" in response.data
    assert b"Load Sample Dataset" in response.data


def test_analyze_sample_dataset(client):
    """Verify the one-click sample analysis API."""
    response = client.get("/api/analyze/sample")
    assert response.status_code == 200
    data = response.get_json()
    assert data["total_findings"] == 13
    assert data["security_posture_score"] == 0.0
    assert data["findings_by_severity"]["Critical"] == 2
    assert data["findings_by_severity"]["High"] == 5
    assert data["findings_by_severity"]["Medium"] == 6


def test_export_endpoints_after_analysis(client):
    """Verify JSON and HTML exports function properly."""
    # Run analysis first
    client.get("/api/analyze/sample")

    # Test JSON export
    res_json = client.get("/api/export/json")
    assert res_json.status_code == 200
    assert "attachment; filename=audit_report.json" in res_json.headers["Content-Disposition"]
    json_data = json.loads(res_json.data)
    assert json_data["total_findings"] == 13

    # Test HTML export
    res_html = client.get("/api/export/html")
    assert res_html.status_code == 200
    assert "attachment; filename=audit_report.html" in res_html.headers["Content-Disposition"]
    assert b"Cloud Storage Security Audit Report" in res_html.data
    assert b"Group 17" in res_html.data


def test_upload_analysis(client):
    """Verify custom upload analysis route."""
    csv_path = os.path.join(SAMPLE_DIR, "storage_inventory.csv")
    json_path = os.path.join(SAMPLE_DIR, "sample_iam_policy.json")

    with open(csv_path, "rb") as f_csv, open(json_path, "rb") as f_json:
        data = {
            "files": [
                (io.BytesIO(f_csv.read()), "storage_inventory.csv"),
                (io.BytesIO(f_json.read()), "sample_iam_policy.json"),
            ]
        }
        res = client.post("/api/analyze/upload", data=data, content_type="multipart/form-data")
        assert res.status_code == 200
        res_data = res.get_json()
        assert res_data["buckets_analyzed"] == 2
        assert res_data["policies_analyzed"] == 1
