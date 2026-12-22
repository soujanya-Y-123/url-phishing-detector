"""Flask backend API for URL Phishing Detector."""
from __future__ import annotations

import csv
import io
import json
import time
from typing import Any, Dict

from flask import Flask, Response, jsonify, render_template, request

from config import DEBUG, HOST, METRICS_PATH, PORT, SECRET_KEY
from database import DatabaseManager
from url_model import URLPhishingModel, is_valid_url_input

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY

# Load ML model & initialize database (MySQL with automatic SQLite fallback)
model = URLPhishingModel()
db = DatabaseManager()

# Load genuine evaluation metrics produced by train_model.py
with open(METRICS_PATH, "r", encoding="utf-8") as _f:
    MODEL_METRICS: Dict[str, Any] = json.load(_f)

# Seed initial sample scans so the dashboard looks rich on first launch
SAMPLE_RECORDS = [
    ("https://www.google.com", "Safe", 4.5, 95.5, "Low Risk", 6.2),
    ("https://en.wikipedia.org/wiki/North_Dakota", "Safe", 7.8, 92.2, "Low Risk", 8.4),
    ("http://login-verify-payment-security.com", "Phishing", 86.4, 86.4, "High Risk", 92.1),
    ("http://secure-update-bank-info.net", "Phishing", 89.2, 89.2, "High Risk", 91.5),
    ("https://example.com", "Safe", 5.1, 94.9, "Low Risk", 7.0),
    ("http://gooogle.com", "Phishing", 78.0, 78.0, "High Risk", 54.0),
]
db.seed_if_empty(SAMPLE_RECORDS)


@app.route("/")
def index():
    """Render main web application."""
    return render_template("index.html", db_engine="MySQL" if db.engine == "mysql" else "SQLite (MySQL-ready)")


def _handle_predict_request():
    t0 = time.perf_counter()
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()

    valid, error_msg = is_valid_url_input(url)
    if not valid:
        return jsonify({"error": error_msg}), 400

    result = model.predict_url_detailed(url)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    result["response_time_ms"] = elapsed_ms

    # Persist into url_data table
    record_id = db.insert_record(
        url=result["url"],
        result=result["prediction"],
        risk_score=result["risk_score"],
        confidence=result["confidence"],
        risk_level=result["risk_level"],
        ml_probability=result["ml_probability"],
        source="url",
    )
    result["id"] = record_id
    return jsonify(result), 200


@app.route("/api/predict", methods=["POST"])
def api_predict():
    """Primary prediction endpoint (matches PDF Chapter 6)."""
    return _handle_predict_request()


@app.route("/predict", methods=["POST"])
def predict_alias():
    """Compatibility alias matching PDF Chapter 7.4 Postman testing."""
    return _handle_predict_request()


@app.route("/api/predict-uci", methods=["POST"])
def api_predict_uci():
    """Run the full 30-feature Random Forest model trained on PhishingData.csv."""
    t0 = time.perf_counter()
    data = request.get_json(silent=True) or {}
    features = data.get("features")
    if not isinstance(features, dict) or not features:
        return jsonify({"error": "Provide a non-empty 'features' object with UCI values (-1, 0, 1)."}), 400

    result = model.predict_uci_features(features)
    result["response_time_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return jsonify(result), 200


@app.route("/api/history", methods=["GET"])
def api_history():
    """Retrieve stored detection logs from url_data."""
    try:
        limit = max(1, min(500, int(request.args.get("limit", 50))))
    except ValueError:
        limit = 50
    search = request.args.get("search", "").strip()
    result_filter = request.args.get("result", "").strip()
    records = db.get_history(limit=limit, search=search, result_filter=result_filter)
    return jsonify({"records": records, "count": len(records)}), 200


@app.route("/api/history/<int:record_id>", methods=["DELETE"])
def api_delete_history(record_id: int):
    """Delete a single record by ID."""
    deleted = db.delete_record(record_id)
    if not deleted:
        return jsonify({"error": "Record not found."}), 404
    return jsonify({"deleted": True, "id": record_id}), 200


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    """Clear all scan records."""
    count = db.clear_history()
    return jsonify({"cleared": True, "deleted_count": count}), 200


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Summary dashboard statistics."""
    return jsonify(db.get_stats()), 200


@app.route("/api/metrics", methods=["GET"])
def api_metrics():
    """Return real ML evaluation metrics computed from PhishingData.csv."""
    return jsonify(MODEL_METRICS), 200


@app.route("/api/export", methods=["GET"])
def api_export_csv():
    """Export stored url_data history as a downloadable CSV report."""
    records = db.get_history(limit=500)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "URL", "Result", "Risk Score", "Confidence (%)", "Risk Level", "ML Probability (%)", "Source", "Timestamp"])
    for r in records:
        writer.writerow([
            r["id"],
            r["url"],
            r["result"],
            r["risk_score"],
            r["confidence"],
            r["risk_level"],
            r["ml_probability"],
            r["source"],
            r["timestamp"],
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=url_phishing_scan_history.csv"},
    )


@app.route("/api/health", methods=["GET"])
def api_health():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "db_engine": db.engine,
        "models_loaded": model.url_model is not None and model.full_model is not None,
    }), 200


if __name__ == "__main__":
    print(f"Starting URL Phishing Detector at http://{HOST}:{PORT} (DB: {db.engine})")
    app.run(host=HOST, port=PORT, debug=DEBUG)
