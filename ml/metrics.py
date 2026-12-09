"""Binary classification metrics with explicit N/A handling.

Undefined metrics (zero denominator or single-class ground truth) are returned
as {"value": None, "reason": "..."} instead of silently falling back to 0.
"""

from __future__ import annotations

import math

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


def na(reason: str) -> dict:
    return {"value": None, "reason": reason}


def val(x: float) -> dict:
    return {"value": round(float(x), 6), "reason": None}


def confusion(y_true, y_pred) -> dict[str, int]:
    y_true, y_pred = np.asarray(y_true).astype(int), np.asarray(y_pred).astype(int)
    return {
        "tp": int(((y_true == 1) & (y_pred == 1)).sum()),
        "fp": int(((y_true == 0) & (y_pred == 1)).sum()),
        "tn": int(((y_true == 0) & (y_pred == 0)).sum()),
        "fn": int(((y_true == 1) & (y_pred == 0)).sum()),
    }


def _ratio(num: int, den: int, why: str) -> dict:
    return na(why) if den == 0 else val(num / den)


def binary_metrics(y_true, y_pred, scores=None) -> dict:
    c = confusion(y_true, y_pred)
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    n = tp + fp + tn + fn
    precision = _ratio(tp, tp + fp, "no positive predictions (TP + FP = 0)")
    recall = _ratio(tp, tp + fn, "no phishing records (TP + FN = 0)")
    if precision["value"] is None or recall["value"] is None:
        f1 = na("precision or recall undefined")
    elif precision["value"] + recall["value"] == 0:
        f1 = val(0.0)
    else:
        f1 = val(2 * tp / (2 * tp + fp + fn))
    den = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = na("a confusion-matrix row or column sums to zero") if den == 0 else \
        val((tp * tn - fp * fn) / math.sqrt(den))
    out = {
        "n": n,
        "confusion": c,
        "accuracy": _ratio(tp + tn, n, "no records"),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "mcc": mcc,
        "fpr": _ratio(fp, fp + tn, "no benign records (FP + TN = 0)"),
    }
    if scores is not None:
        y = np.asarray(y_true).astype(int)
        s = np.asarray(scores, dtype=float)
        single = len(np.unique(y)) < 2
        out["roc_auc"] = na("only one class present") if single else val(roc_auc_score(y, s))
        out["average_precision"] = na("no phishing records") if y.sum() == 0 else val(average_precision_score(y, s))
    return out
