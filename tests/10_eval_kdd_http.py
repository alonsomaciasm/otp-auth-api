"""
Evaluación de Isolation Forest sobre el dataset público KDD Cup 99 (subconjunto HTTP).
Mide ROC-AUC, FPR, FNR y tiempo de inferencia por petición.
Uso:
  .venv/bin/python tests/10_eval_kdd_http.py
"""

import json
import time
import numpy as np
from sklearn.datasets import fetch_kddcup99
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, confusion_matrix
from sklearn.model_selection import train_test_split


def main():
    data = fetch_kddcup99(subset="http", percent10=True, random_state=42)
    X = data.data.astype(float)
    y = (data.target != b"normal.").astype(int)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
    X_train_norm = X_train[y_train == 0]

    clf = IsolationForest(contamination=0.05, random_state=42, n_jobs=-1)
    clf.fit(X_train_norm)

    t0 = time.perf_counter()
    preds = clf.predict(X_test)
    scores = -clf.decision_function(X_test)
    inf_ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

    y_pred = (preds == -1).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    print(json.dumps({
        "dataset": "kddcup99_http_10pct",
        "samples_test": int(len(X_test)),
        "roc_auc": round(float(roc_auc_score(y_test, scores)), 4),
        "fpr": round(float(fp / (fp + tn)), 4),
        "fnr": round(float(fn / (fn + tp)), 4),
        "inference_ms_per_req": round(inf_ms, 4),
    }, indent=2))


if __name__ == "__main__":
    main()
