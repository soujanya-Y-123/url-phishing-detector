"""Training script for URL Phishing Detector using the uploaded PhishingData.csv dataset.

Trains and evaluates:
1. Full 30-feature RandomForestClassifier (matches PDF Chapter 7 ~96-98% accuracy).
2. Full 30-feature LogisticRegression (comparison model mentioned in Review 1 methodology).
3. 10-feature URL-only RandomForestClassifier (for real-time raw URL inference).

Saves:
- models/rf_uci_full.pkl
- models/rf_uci_url.pkl
- models/rf_model.pkl (compatibility alias matching Chapter 6)
- models/metrics.json (authentic evaluation metrics + dataset samples)
"""
from __future__ import annotations

import json
import pickle
import time

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from config import (
    DATASET_PATH,
    DEFAULT_MODEL_PATH,
    METRICS_PATH,
    MODELS_DIR,
    UCI_FULL_MODEL_PATH,
    UCI_URL_MODEL_PATH,
)
from url_model import UCI_URL_FEATURES


def train_and_evaluate() -> dict:
    start = time.time()
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Load & clean PhishingData.csv
    df = pd.read_csv(DATASET_PATH)
    df.columns = [c.strip() for c in df.columns]
    if "index" in df.columns:
        df = df.drop(columns=["index"])

    target_col = "Result"
    feature_cols = [c for c in df.columns if c != target_col]
    X_full = df[feature_cols]
    y = df[target_col].astype(int)

    # Positive class for security metrics = Phishing (-1)
    X_train, X_test, y_train, y_test = train_test_split(
        X_full, y, test_size=0.2, random_state=42, stratify=y
    )

    # 2. Full 30-feature Random Forest
    rf_full = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=-1,
    )
    rf_full.fit(X_train.to_numpy(), y_train.to_numpy())
    rf_pred = rf_full.predict(X_test.to_numpy())

    rf_metrics = {
        "name": "Random Forest (30 Features)",
        "accuracy": round(accuracy_score(y_test, rf_pred) * 100, 2),
        "precision": round(precision_score(y_test, rf_pred, pos_label=-1) * 100, 2),
        "recall": round(recall_score(y_test, rf_pred, pos_label=-1) * 100, 2),
        "f1_score": round(f1_score(y_test, rf_pred, pos_label=-1) * 100, 2),
        "confusion_matrix": confusion_matrix(y_test, rf_pred, labels=[-1, 1]).tolist(),
    }

    # 3. Comparison Logistic Regression (30 features)
    lr_full = LogisticRegression(max_iter=1000, random_state=42)
    lr_full.fit(X_train.to_numpy(), y_train.to_numpy())
    lr_pred = lr_full.predict(X_test.to_numpy())

    lr_metrics = {
        "name": "Logistic Regression (30 Features)",
        "accuracy": round(accuracy_score(y_test, lr_pred) * 100, 2),
        "precision": round(precision_score(y_test, lr_pred, pos_label=-1) * 100, 2),
        "recall": round(recall_score(y_test, lr_pred, pos_label=-1) * 100, 2),
        "f1_score": round(f1_score(y_test, lr_pred, pos_label=-1) * 100, 2),
        "confusion_matrix": confusion_matrix(y_test, lr_pred, labels=[-1, 1]).tolist(),
    }

    # 4. 10-feature URL-only Random Forest (real-time raw URL prediction)
    X_url_train = X_train[UCI_URL_FEATURES]
    X_url_test = X_test[UCI_URL_FEATURES]
    rf_url = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    rf_url.fit(X_url_train.to_numpy(), y_train.to_numpy())
    rf_url_pred = rf_url.predict(X_url_test.to_numpy())

    rf_url_metrics = {
        "name": "Random Forest (10 URL-Only Features)",
        "accuracy": round(accuracy_score(y_test, rf_url_pred) * 100, 2),
        "precision": round(precision_score(y_test, rf_url_pred, pos_label=-1) * 100, 2),
        "recall": round(recall_score(y_test, rf_url_pred, pos_label=-1) * 100, 2),
        "f1_score": round(f1_score(y_test, rf_url_pred, pos_label=-1) * 100, 2),
    }

    # 5. Feature importances (top 12)
    importances = sorted(
        [
            {"feature": col, "importance": round(float(imp) * 100, 2)}
            for col, imp in zip(feature_cols, rf_full.feature_importances_)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    # 6. Pick two real sample rows (1 phishing, 1 safe) for the Dataset Lab UI
    phish_sample = df[df[target_col] == -1].iloc[0][feature_cols].astype(int).to_dict()
    safe_sample = df[df[target_col] == 1].iloc[0][feature_cols].astype(int).to_dict()

    # 7. Save model bundles
    full_bundle = {
        "model": rf_full,
        "feature_names": feature_cols,
        "classes": [-1, 1],
    }
    url_bundle = {
        "model": rf_url,
        "feature_names": UCI_URL_FEATURES,
        "classes": [-1, 1],
    }

    with open(UCI_FULL_MODEL_PATH, "wb") as f:
        pickle.dump(full_bundle, f)
    with open(UCI_URL_MODEL_PATH, "wb") as f:
        pickle.dump(url_bundle, f)
    with open(DEFAULT_MODEL_PATH, "wb") as f:
        pickle.dump(full_bundle, f)

    elapsed = round(time.time() - start, 2)
    metrics_payload = {
        "dataset": {
            "name": "PhishingData.csv (UCI Phishing Websites Dataset)",
            "total_rows": int(len(df)),
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "feature_count": int(len(feature_cols)),
            "url_feature_count": int(len(UCI_URL_FEATURES)),
            "safe_count": int((y == 1).sum()),
            "phishing_count": int((y == -1).sum()),
        },
        "models": {
            "rf_full": rf_metrics,
            "lr_full": lr_metrics,
            "rf_url": rf_url_metrics,
        },
        "feature_names": feature_cols,
        "url_feature_names": UCI_URL_FEATURES,
        "feature_importances": importances[:12],
        "samples": {
            "phishing": phish_sample,
            "safe": safe_sample,
        },
        "training_seconds": elapsed,
    }

    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    print("=== Training Complete ===")
    print(f"Dataset: {len(df)} rows | {len(feature_cols)} features")
    print(f"RF (30 features)  -> Acc: {rf_metrics['accuracy']}% | Prec: {rf_metrics['precision']}% | Rec: {rf_metrics['recall']}% | F1: {rf_metrics['f1_score']}%")
    print(f"LR (30 features)  -> Acc: {lr_metrics['accuracy']}% | Prec: {lr_metrics['precision']}% | Rec: {lr_metrics['recall']}% | F1: {lr_metrics['f1_score']}%")
    print(f"RF (10 URL feats) -> Acc: {rf_url_metrics['accuracy']}% | Prec: {rf_url_metrics['precision']}% | Rec: {rf_url_metrics['recall']}% | F1: {rf_url_metrics['f1_score']}%")
    print(f"Saved models & metrics in {elapsed}s -> {MODELS_DIR}")
    return metrics_payload


if __name__ == "__main__":
    train_and_evaluate()
