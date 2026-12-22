# URL Phishing Detector

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-Random%20Forest-F7931E?logo=scikit-learn&logoColor=white)
![Database](https://img.shields.io/badge/Database-MySQL%20%7C%20SQLite-4479A1?logo=mysql&logoColor=white)

A full-stack Machine Learning web application that detects phishing URLs in real time using a **Random Forest Classifier** trained on the **UCI Phishing Websites Dataset (`PhishingData.csv`)** combined with **lexical and structural URL analysis**.

Designed for clarity, speed, and usability — suitable for everyday users as well as technical reviewers (`22CSE58 - Mini Project II`, Dept. of CSE, NHCE).

---

## Features

- **Real-Time URL Phishing Scanner**
  - Paste or type any URL and get an instant **Safe / Phishing** verdict, **0–100 Risk Score gauge**, confidence percentage, and scan time in milliseconds.
  - Combines the trained **Random Forest ML probability** with lexical signals (URL length, special characters, HTTPS usage, raw IP detection, suspicious keywords, rare TLDs, subdomain depth, `https` in domain, brand typosquatting such as `gooogle.com`, and domain randomness/entropy).
  - Explains **why** each URL was flagged or marked safe in plain language.
- **Persistent Scan History (`url_data`)**
  - Logs analyzed URLs, verdicts, risk scores, confidence, and timestamps.
  - Supports live search, verdict filtering (`All` / `Safe` / `Phishing`), one-click re-scan, deletion, and **CSV export**.
- **Interactive Model Lab**
  - Displays real held-out test-set metrics computed from `PhishingData.csv` (11,055 rows, 30 features).
  - Compares **Random Forest (30 features)**, **Logistic Regression (30 features)**, and **Random Forest (10 URL-only features)**.
  - Includes a **Confusion Matrix**, **Top 12 Feature Importances** chart, and an **Interactive 30-Feature Predictor** with real safe/phishing samples from the dataset.
- **Clean, Responsive UI**
  - Modern single-page interface with **Light / Dark mode** toggle and mobile-friendly layout.
- **Dual Database Support**
  - Works out of the box with **SQLite** (zero configuration).
  - Connects seamlessly to **MySQL** using `schema.sql` and environment variables (`.env.example`).

---

## System Architecture

```mermaid
flowchart LR
    UI["Web UI (HTML / CSS / JS)"] --> API["Flask REST API (app.py)"]
    API --> FE["Feature Extractor (url_model.py)"]
    FE --> ML["Random Forest Models (Scikit-learn)"]
    API --> DB["Database (MySQL / SQLite)"]
    ML --> API
```

---

## Model Performance (`PhishingData.csv`)

Evaluated on a stratified 80/20 train-test split (**8,844 train / 2,211 test samples**; positive class: Phishing):

| Model | Accuracy | Precision | Recall | F1 Score |
| :--- | :---: | :---: | :---: | :---: |
| **Random Forest (30 features)** | **97.42%** | **97.82%** | **96.33%** | **97.07%** |
| Logistic Regression (30 features) | 92.90% | 93.54% | 90.20% | 91.84% |
| Random Forest (10 URL-only features) | 91.00% | 90.47% | 89.08% | 89.77% |

*(Binary `.pkl` model files are excluded via `.gitignore` and regenerated locally in ~1.2 seconds using `train_model.py`.)*

---

## Tech Stack

- **Backend:** Python 3, Flask
- **Machine Learning:** Scikit-learn (`RandomForestClassifier`, `LogisticRegression`), Pandas, NumPy
- **Frontend:** HTML5, CSS3 (Light/Dark theme), Vanilla JavaScript
- **Database:** MySQL (primary schema in `schema.sql`) with automatic SQLite fallback
- **Testing:** Python `unittest`

---

## Project Structure

```text
url-phishing-detector/
├── app.py                   # Flask server and REST API endpoints
├── config.py                # Environment-driven app & database configuration
├── database.py              # Unified MySQL / SQLite database manager
├── schema.sql               # MySQL DDL script for the url_data table
├── url_model.py             # Lexical & UCI feature extraction + ML inference
├── train_model.py           # Trains RF & LR models and generates metrics.json
├── data/
│   └── PhishingData.csv     # UCI Phishing Websites Dataset (11,055 rows, 30 features)
├── models/
│   └── metrics.json         # Evaluation metrics, confusion matrix & sample rows
├── templates/
│   └── index.html           # Main responsive web interface
├── static/
│   ├── css/style.css        # Modern light/dark UI styles
│   └── js/app.js            # Interactive scanner, history & model lab logic
├── tests/
│   └── test_app.py          # Automated test suite (TC01–TC07, API, DB, ML)
├── .env.example             # Sample environment variables (MySQL / Flask)
├── .gitignore               # Excludes secrets, caches, local DB & model binaries
├── requirements.txt         # Python dependencies
└── start.bat                # One-click Windows launcher
```

---

## Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/soujanya-Y-123/url-phishing-detector.git
cd url-phishing-detector
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Train the ML models
```bash
python train_model.py
```
This trains the Random Forest and Logistic Regression models on `data/PhishingData.csv` and saves them into `models/`.

### 4. Run the application
```bash
python app.py
```
Open **http://127.0.0.1:5000** in your browser.

> **Windows shortcut:** Double-click `start.bat` — it automatically trains the models if missing, opens the browser, and starts the server.

---

## Optional: MySQL Setup

1. Install the MySQL connector:
   ```bash
   pip install mysql-connector-python
   ```
2. Run `schema.sql` in MySQL (or let `database.py` create the database and table automatically).
3. Configure environment variables (see `.env.example`):
   ```powershell
   $env:DB_BACKEND="mysql"
   $env:MYSQL_HOST="localhost"
   $env:MYSQL_USER="root"
   $env:MYSQL_PASSWORD="your_password"
   $env:MYSQL_DATABASE="phishing_detector"
   python app.py
   ```

---

## REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/predict` | Analyze a URL (`{"url": "..."}`), log to `url_data`, return verdict, risk score, reasons & features |
| `POST` | `/predict` | Compatibility alias for direct API testing |
| `POST` | `/api/predict-uci` | Run the full 30-feature Random Forest model (`{"features": {...}}`) |
| `GET` | `/api/history` | Retrieve stored records (supports `?search=`, `?result=`, `?limit=`) |
| `DELETE` | `/api/history/<id>` | Delete a scan record by ID |
| `DELETE` | `/api/history` | Clear all scan history |
| `GET` | `/api/stats` | Dashboard KPI summary |
| `GET` | `/api/metrics` | Real evaluation metrics, confusion matrix & feature importances |
| `GET` | `/api/export` | Export scan history as CSV |
| `GET` | `/api/health` | Service health check |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Covers test cases `TC01–TC07`, `/predict` alias, brand typosquatting detection, IP-based phishing URLs, trusted domain auth paths, the 30-feature UCI endpoint, and database/CSV operations.
