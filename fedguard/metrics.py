from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score, f1_score, precision_recall_fscore_support

from .schema import CLASSES


def summarise(out: dict, energy_thr: float | None = None, unseen_class: int | None = None) -> dict:
    y, p = out["y"], out["pred"]
    present = sorted(set(np.unique(y).tolist()))
    known = [c for c in present if c != unseen_class]
    mask_known = np.isin(y, known)
    m = {}
    m["macro_f1"] = float(f1_score(y[mask_known], p[mask_known], labels=known, average="macro", zero_division=0))
    yb, pb = (y > 0).astype(int), (p > 0).astype(int)
    m["binary_f1"] = float(f1_score(yb, pb, zero_division=0))
    m["fpr"] = float(((pb == 1) & (yb == 0)).sum() / max(1, (yb == 0).sum()))
    m["detection_rate"] = float(((pb == 1) & (yb == 1)).sum() / max(1, (yb == 1).sum()))
    score = 1 - out["prob"][:, 0]
    m["pr_auc"] = float(average_precision_score(yb, score)) if yb.any() and (1 - yb).any() else float("nan")
    _, rec, _, sup = precision_recall_fscore_support(y, p, labels=list(range(len(CLASSES))), zero_division=0)
    m["per_class_recall"] = {CLASSES[i]: float(rec[i]) for i in range(len(CLASSES)) if sup[i] > 0}
    m["per_cloud_macro_f1"] = {}
    for c in np.unique(out["cloud"]):
        k = (out["cloud"] == c) & mask_known
        labs = sorted(set(np.unique(y[k]).tolist()))
        m["per_cloud_macro_f1"][str(c)] = float(f1_score(y[k], p[k], labels=labs, average="macro", zero_division=0))
    if energy_thr is not None:
        flagged = (p > 0) | (out["energy"] > energy_thr)
        m["open_set_fpr"] = float((flagged & (yb == 0)).sum() / max(1, (yb == 0).sum()))
        if unseen_class is not None and (y == unseen_class).any():
            u = y == unseen_class
            m["zero_day_recall_classifier_only"] = float((p[u] > 0).mean())
            m["zero_day_recall"] = float(flagged[u].mean())
    return m


def energy_threshold(val_out: dict, tpr: float = 0.95) -> float:
    """Threshold such that `tpr` of known *benign* validation flows stay below it."""
    e = val_out["energy"][val_out["y"] == 0]
    return float(np.quantile(e, tpr)) if len(e) else float("inf")
