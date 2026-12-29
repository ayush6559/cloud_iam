"""
Cloud Storage Security Auditor — Web Dashboard
================================================
Group 17 · B.Tech PBL

Flask application serving the interactive audit dashboard.
All analysis runs locally via the Phase 2 engine — no cloud calls.

Launch:
    python app.py
    → open http://127.0.0.1:5000
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from datetime import datetime

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
)

# Ensure project root is on sys.path so our packages are importable
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from main import run_audit                       # noqa: E402
from models.findings import AuditResult          # noqa: E402

app = Flask(__name__)

# ── Paths ────────────────────────────────────────────────────────────────────
SAMPLE_DIR = os.path.join(_PROJECT_ROOT, "input", "Group_17_Cloud_IAM")

# In-memory cache of the latest audit result (for export endpoints)
_last_result: AuditResult | None = None


# ═══════════════════════════════════════════════════════════════════════════════
#  Pages
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def dashboard():
    """Serve the main single-page dashboard."""
    return render_template("dashboard.html")


# ═══════════════════════════════════════════════════════════════════════════════
#  API — Analysis
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/analyze/sample", methods=["GET"])
def analyze_sample():
    """Run the full audit pipeline on the bundled sample dataset."""
    global _last_result
    try:
        result = run_audit(SAMPLE_DIR)
        _last_result = result
        return jsonify(result.to_dict())
    except (FileNotFoundError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/analyze/upload", methods=["POST"])
def analyze_upload():
    """
    Run the audit pipeline on user-uploaded files.

    Expects a ``multipart/form-data`` POST with one or more files:
      • ``storage_inventory.csv``
      • ``*_policy.json`` files

    Files are saved to a temporary directory, analysed, then cleaned up.
    """
    global _last_result

    files = request.files.getlist("files")
    if not files or all(f.filename == "" for f in files):
        return jsonify({"error": "No files were uploaded."}), 400

    tmp_dir = tempfile.mkdtemp(prefix="cloud_audit_")
    try:
        for f in files:
            if f.filename:
                safe_name = os.path.basename(f.filename)
                f.save(os.path.join(tmp_dir, safe_name))

        result = run_audit(tmp_dir)
        _last_result = result
        return jsonify(result.to_dict())

    except (FileNotFoundError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ═══════════════════════════════════════════════════════════════════════════════
#  API — Export
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/export/json")
def export_json():
    """Download the last audit result as a JSON file."""
    if _last_result is None:
        return jsonify({"error": "Run an audit first."}), 400

    return Response(
        _last_result.to_json(indent=2),
        mimetype="application/json",
        headers={
            "Content-Disposition": "attachment; filename=audit_report.json",
        },
    )


@app.route("/api/export/html")
def export_html():
    """Download a standalone, print-ready HTML audit report."""
    if _last_result is None:
        return jsonify({"error": "Run an audit first."}), 400

    html = render_template(
        "export_report.html",
        data=_last_result.to_dict(),
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )
    return Response(
        html,
        mimetype="text/html",
        headers={
            "Content-Disposition": "attachment; filename=audit_report.html",
        },
    )


# ═══════════════════════════════════════════════════════════════════════════════
#  Main
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print()
    print("=" * 60)
    print("  Cloud Security Auditor — Dashboard")
    print("  http://127.0.0.1:5000")
    print("=" * 60)
    print()
    app.run(debug=True, host="127.0.0.1", port=5000)
