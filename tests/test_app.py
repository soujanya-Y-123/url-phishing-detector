"""Automated test suite matching Project Report Chapter 7 (TC01-TC07, API, DB, ML)."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure project root is importable
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Use an isolated temporary SQLite database during automated tests
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["DB_BACKEND"] = "sqlite"
os.environ["SQLITE_PATH"] = _tmp_db.name

import app as app_module  # noqa: E402


class TestURLPhishingDetector(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()

    # --- Chapter 7.3 Test Cases ---
    def test_tc01_google_safe(self):
        resp = self.client.post("/api/predict", json={"url": "https://www.google.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["prediction"], "Safe")

    def test_tc02_login_verify_phishing(self):
        resp = self.client.post("/api/predict", json={"url": "http://login-verify-payment-security.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["prediction"], "Phishing")

    def test_tc03_example_safe(self):
        resp = self.client.post("/api/predict", json={"url": "https://example.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["prediction"], "Safe")

    def test_tc04_secure_update_bank_phishing(self):
        resp = self.client.post("/api/predict", json={"url": "http://secure-update-bank-info.net"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["prediction"], "Phishing")

    def test_tc05_empty_url_error(self):
        resp = self.client.post("/api/predict", json={"url": ""})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid URL", resp.get_json()["error"])

    def test_tc06_special_characters_url(self):
        resp = self.client.post(
            "/api/predict",
            json={"url": "http://fake-bank.xyz/login?user=test@mail.com&verify=1&id=999"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["prediction"], "Phishing")
        self.assertGreater(data["features"]["num_special_chars"], 0)

    def test_tc07_very_long_url(self):
        long_url = "https://example.com/" + ("a" * 300)
        resp = self.client.post("/api/predict", json={"url": long_url})
        self.assertEqual(resp.status_code, 200)
        self.assertIn(resp.get_json()["prediction"], ("Safe", "Phishing"))

    # --- Extra scenarios from Fig 4 & Fig 5 in PDF ---
    def test_typosquat_gooogle(self):
        resp = self.client.post("/api/predict", json={"url": "http://gooogle.com"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["prediction"], "Phishing")

    def test_ip_address_phishing(self):
        resp = self.client.post("/api/predict", json={"url": "http://192.168.1.10/webscr/login.php?account=verify"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["prediction"], "Phishing")

    def test_wikipedia_safe(self):
        resp = self.client.post("/api/predict", json={"url": "https://en.wikipedia.org/wiki/North_Dakota"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["prediction"], "Safe")

    def test_trusted_domain_login_not_false_positive(self):
        resp = self.client.post("/api/predict", json={"url": "https://www.paypal.com/signin"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["prediction"], "Safe")

    # --- Chapter 7.4 Alias Endpoint /predict ---
    def test_predict_alias_endpoint(self):
        resp = self.client.post("/predict", json={"url": "https://example.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["url"], "https://example.com")
        self.assertEqual(data["prediction"], "Safe")

    # --- Full 30-Feature UCI Model ---
    def test_uci_30_feature_endpoint(self):
        metrics = self.client.get("/api/metrics").get_json()
        safe_sample = metrics["samples"]["safe"]
        phish_sample = metrics["samples"]["phishing"]

        r_safe = self.client.post("/api/predict-uci", json={"features": safe_sample})
        self.assertEqual(r_safe.status_code, 200)
        self.assertEqual(r_safe.get_json()["prediction"], "Safe")

        r_phish = self.client.post("/api/predict-uci", json={"features": phish_sample})
        self.assertEqual(r_phish.status_code, 200)
        self.assertEqual(r_phish.get_json()["prediction"], "Phishing")

    # --- Database Operations (INSERT, SELECT, DELETE, STATS, EXPORT) ---
    def test_database_history_and_stats(self):
        self.client.post("/api/predict", json={"url": "https://python.org"})
        hist = self.client.get("/api/history?search=python.org").get_json()
        self.assertGreaterEqual(hist["count"], 1)
        rec_id = hist["records"][0]["id"]

        stats = self.client.get("/api/stats").get_json()
        self.assertGreater(stats["total"], 0)

        exp = self.client.get("/api/export")
        self.assertEqual(exp.status_code, 200)
        self.assertIn("text/csv", exp.content_type)

        del_resp = self.client.delete(f"/api/history/{rec_id}")
        self.assertEqual(del_resp.status_code, 200)

    # --- Frontend HTML Render & Health ---
    def test_index_and_health(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        health = self.client.get("/api/health").get_json()
        self.assertEqual(health["status"], "ok")
        self.assertTrue(health["models_loaded"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
