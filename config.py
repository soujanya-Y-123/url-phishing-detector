"""Configuration for URL Phishing Detector."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"

DATASET_PATH = DATA_DIR / "PhishingData.csv"
UCI_FULL_MODEL_PATH = MODELS_DIR / "rf_uci_full.pkl"
UCI_URL_MODEL_PATH = MODELS_DIR / "rf_uci_url.pkl"
DEFAULT_MODEL_PATH = MODELS_DIR / "rf_model.pkl"
METRICS_PATH = MODELS_DIR / "metrics.json"

# Database configuration
# Set DB_BACKEND=mysql to connect to MySQL; falls back gracefully to SQLite if unreachable.
DB_BACKEND = os.getenv("DB_BACKEND", "auto").lower()  # "auto", "mysql", or "sqlite"
SQLITE_PATH = Path(os.getenv("SQLITE_PATH", str(BASE_DIR / "data" / "phishing_detector.db")))

MYSQL_CONFIG = {
    "host": os.getenv("MYSQL_HOST", "localhost"),
    "port": int(os.getenv("MYSQL_PORT", "3306")),
    "user": os.getenv("MYSQL_USER", "root"),
    "password": os.getenv("MYSQL_PASSWORD", ""),
    "database": os.getenv("MYSQL_DATABASE", "phishing_detector"),
}

SECRET_KEY = os.getenv("SECRET_KEY", "url-phishing-detector-dev-key")
HOST = os.getenv("FLASK_HOST", "127.0.0.1")
PORT = int(os.getenv("FLASK_PORT", "5000"))
DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"
