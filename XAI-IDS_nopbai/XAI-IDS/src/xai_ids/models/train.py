"""FR-2: train Random Forest (baseline) and XGBoost (main), evaluate on test, save artifacts.

Usage:
  python -m xai_ids.models.train                      # E01 + E02 (offline)
  python -m xai_ids.models.train --only xgb --drop-dst-port --tag nodport   # shortcut check (D4)
  python -m xai_ids.models.train --only xgb --drop-dst-port --drop-env --extra data/lab/lab_train.parquet --tag B  # model B
  python -m xai_ids.models.train --only xgb --drop-dst-port --drop-env --extra data/lab/lab_unseen_train.parquet --tag C  # model C
"""
import argparse
import json
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from xai_ids.config import ARTIFACTS, CLASSES, PROCESSED, REPORTS
from xai_ids.data.features import load_features, save_features


# Values the victim's / client's TCP stack picks, not the attack: they identify the lab machines.
ENV_FEATURES = ["FWD Init Win Bytes", "Bwd Init Win Bytes", "Fwd Seg Size Min"]


def load_split(name: str, extra: str | None = None) -> pd.DataFrame:
    df = pd.read_parquet(PROCESSED / f"{name}.parquet")
    if extra:
        df = pd.concat([df, pd.read_parquet(extra)], ignore_index=True)
    return df


def weights(y: np.ndarray) -> np.ndarray:
    # sqrt of "balanced": lifts rare classes (WebAttack ~100 rows) without flooding BENIGN with false alarms.
    return np.sqrt(compute_sample_weight("balanced", y))


def f1_ci(y_true, y_pred, labels: list, n: int = 200, seed: int = 0) -> dict:
    """95% bootstrap interval of per-class F1: a class with a dozen test rows swings a lot."""
    k = len(labels)
    enc = {c: i for i, c in enumerate(labels)}
    t = np.array([enc[v] for v in y_true])
    p = np.array([enc.get(v, k) for v in y_pred])   # predictions outside `labels` count as misses
    rng = np.random.default_rng(seed)
    runs = []
    for _ in range(n):
        i = rng.integers(0, len(t), len(t))
        cm = np.bincount(t[i] * (k + 1) + p[i], minlength=(k + 1) ** 2).reshape(k + 1, k + 1)[:k]
        den = cm.sum(1) + cm[:, :k].sum(0)
        runs.append(np.divide(2 * np.diag(cm[:, :k]), den, out=np.zeros(k), where=den > 0))
    lo, hi = np.percentile(runs, [2.5, 97.5], axis=0)
    return {str(c): [round(float(a), 4), round(float(b), 4)] for c, a, b in zip(labels, lo, hi)}


def evaluate(name: str, y_true, y_pred, extra: dict) -> dict:
    labels = list(range(len(CLASSES)))
    rep = classification_report(y_true, y_pred, labels=labels, target_names=CLASSES, output_dict=True, zero_division=0)
    ci = f1_ci(y_true, y_pred, labels)
    out = {"model": name, "accuracy": accuracy_score(y_true, y_pred),
           "macro_f1": f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0),
           "per_class": {c: rep[c] for c in CLASSES},
           "f1_ci95": {c: ci[str(i)] for i, c in enumerate(CLASSES)},
           "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(), **extra}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"metrics_{name}.json").write_text(json.dumps(out, indent=1))
    print(f"[{name}] accuracy={out['accuracy']:.4f} macro_f1={out['macro_f1']:.4f}")
    return out


def train_xgb(xtr, ytr, xva, yva, device: str, sw: np.ndarray) -> tuple[XGBClassifier, dict]:
    best, best_f1, tried = None, -1.0, []
    for depth in (6, 10):  # small grid, chosen by val macro-F1
        m = XGBClassifier(n_estimators=800, max_depth=depth, learning_rate=0.1, subsample=0.9,
                          colsample_bytree=0.8, tree_method="hist", device=device,
                          objective="multi:softprob", eval_metric="mlogloss", early_stopping_rounds=40)
        m.fit(xtr, ytr, sample_weight=sw, eval_set=[(xva, yva)], verbose=False)
        f1 = f1_score(yva, m.predict(xva), average="macro")
        tried.append({"max_depth": depth, "best_iteration": int(m.best_iteration), "val_macro_f1": f1})
        print(f"  xgb depth={depth} iters={m.best_iteration} val_macro_f1={f1:.4f}")
        if f1 > best_f1:
            best, best_f1 = m, f1
    return best, {"grid": tried}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["rf", "xgb"])
    ap.add_argument("--drop-dst-port", action="store_true")
    ap.add_argument("--drop-env", action="store_true",
                    help="also drop features set by the host's TCP stack (initial windows, min segment size)")
    ap.add_argument("--extra", help="extra labeled parquet appended to train (lab-train)")
    ap.add_argument("--tag", default="")
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--lab-weight", type=float, default=1.0,
                    help="multiply sample weight of --extra (lab) rows, to adapt to the lab domain")
    a = ap.parse_args()

    feats = load_features()
    if a.drop_dst_port:
        feats = [f for f in feats if f != "Dst Port"]
    if a.drop_env:
        feats = [f for f in feats if f not in ENV_FEATURES]
    sfx = f"_{a.tag}" if a.tag else ""
    save_features(feats, f"features{sfx}.json")

    enc = {c: i for i, c in enumerate(CLASSES)}
    base = load_split("train")
    tr = load_split("train", a.extra)
    is_lab = np.zeros(len(tr), dtype=bool)
    is_lab[len(base):] = True  # load_split appends extra after the base train rows
    va, te = load_split("val"), load_split("test")
    xtr, ytr = tr[feats], tr["y"].map(enc).to_numpy()
    xva, yva = va[feats], va["y"].map(enc).to_numpy()
    xte, yte = te[feats], te["y"].map(enc).to_numpy()
    sw = weights(ytr)
    if a.extra and a.lab_weight != 1.0:
        sw = sw.copy(); sw[is_lab] *= a.lab_weight
    info = {"n_train": len(tr), "n_lab": int(is_lab.sum()), "lab_weight": a.lab_weight,
            "n_features": len(feats), "extra": a.extra, "drop_dst_port": a.drop_dst_port, "drop_env": a.drop_env}

    if a.only in (None, "rf"):
        t = time.time()
        rf = RandomForestClassifier(n_estimators=150, n_jobs=-1, class_weight="balanced_subsample",
                                    min_samples_leaf=2, random_state=42)
        rf.fit(xtr, ytr, sample_weight=sw)
        evaluate(f"rf{sfx}", yte, rf.predict(xte), {**info, "train_seconds": time.time() - t})
        joblib.dump(rf, ARTIFACTS / f"rf{sfx}.joblib", compress=3)

    if a.only in (None, "xgb"):
        t = time.time()
        xgb, extra = train_xgb(xtr, ytr, xva, yva, a.device, sw)
        secs = time.time() - t
        xgb.set_params(device="cpu")  # inference + SHAP run on CPU in the live service
        t = time.time()
        pred = xgb.predict(xte)
        ms_per_flow = (time.time() - t) * 1000 / len(xte)
        evaluate(f"xgb{sfx}", yte, pred, {**info, **extra, "train_seconds": secs, "predict_ms_per_flow": ms_per_flow})
        joblib.dump(xgb, ARTIFACTS / f"xgb{sfx}.joblib")
        # background sample for LIME / SHAP plots (per-class, index-based: groupby.apply drops keys on pandas 3)
        idx = tr.groupby("y", sort=False).indices
        pick = np.concatenate([np.random.default_rng(0).choice(v, min(len(v), 400), replace=False) for v in idx.values()])
        tr.iloc[pick][feats + ["y"]].to_parquet(ARTIFACTS / f"background{sfx}.parquet", index=False)


if __name__ == "__main__":
    main()
