"""
Evaluación del modelo Isolation Forest (Capa 2 RBA):
Mide ROC-AUC, FPR, FNR y tiempo de inferencia por petición.
"""

import json
import time
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, confusion_matrix


def run_eval(n_normal: int = 1000, n_anom: int = 200) -> dict:
    rng = np.random.default_rng(42)
    X_train = rng.normal(loc=0.0, scale=1.0, size=(n_normal, 7))
    clf = IsolationForest(contamination=0.05, random_state=42)
    clf.fit(X_train)

    X_test_norm = rng.normal(loc=0.0, scale=1.0, size=(n_normal, 7))
    X_test_anom = rng.normal(loc=3.5, scale=1.5, size=(n_anom, 7))
    X_test = np.vstack([X_test_norm, X_test_anom])
    y_true = np.array([0] * n_normal + [1] * n_anom)

    t0 = time.perf_counter()
    preds = clf.predict(X_test)  # 1 = normal, -1 = anomaly
    scores = -clf.decision_function(X_test)
    elapsed_ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

    y_pred = (preds == -1).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
        "fpr": round(float(fp / (fp + tn)), 4),
        "fnr": round(float(fn / (fn + tp)), 4),
        "inference_ms_per_req": round(elapsed_ms, 4),
    }


if __name__ == "__main__":
    res = run_eval()
    print(json.dumps(res, indent=2))
