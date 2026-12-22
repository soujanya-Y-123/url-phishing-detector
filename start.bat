@echo off
title URL Phishing Detector
cd /d "%~dp0"
echo ============================================
echo    URL Phishing Detector - Starting Server
echo ============================================
if exist "C:\Users\ADMIN\anaconda3\python.exe" (
    set PY=C:\Users\ADMIN\anaconda3\python.exe
) else (
    set PY=python
)
if not exist "models\rf_uci_full.pkl" (
    echo Training Random Forest models from PhishingData.csv...
    "%PY%" train_model.py
)
echo Starting Flask app at http://127.0.0.1:5000 ...
start "" http://127.0.0.1:5000
"%PY%" app.py
pause
