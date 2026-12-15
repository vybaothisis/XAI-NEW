"""Plan §6.2: lab metrics. Model A (CICIDS2017 only) vs model B (+ lab-train) on lab-test,
model C (+ lab-train without the HOLDOUT variants) on lab_unseen_test (attack tools it never saw),
plus detection latency per run and throughput from the live service logs.

Usage: python -m xai_ids.evaluation.lab_eval --tags "" B --unseen-tags C
"""
import argparse
import json

import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, f1_score

from xai_ids.alerting.store import connect
from xai_ids.config import CLASSES, LAB, LAB_ATTACKER_IP, REPORTS
from xai_ids.models.predict import Detector
from xai_ids.models.train import f1_ci


def _scores(y, pred, present):
    rep = classification_report(y, pred, labels=present, target_names=present, output_dict=True, zero_division=0)
    benign = pd.Series(y) == "BENIGN"
    fpr = float((pd.Series(pred)[benign.to_numpy()] != "BENIGN").mean()) if benign.any() else None
    return (f1_score(y, pred, labels=present, average="macro", zero_division=0), fpr,
            {c: round(rep[c]["f1-score"], 4) for c in present})


def _apply_tau(det, idx, proba, tau):
    # threshold tau: a flow predicted as attack with confidence < tau is reported BENIGN instead
    benign_i = CLASSES.index("BENIGN")
    p = idx.copy()
    p[(p != benign_i) & (proba.max(axis=1) < tau)] = benign_i
    return det.names(p)


def offline_scores(tag: str, test: pd.DataFrame, val: pd.DataFrame, sweep=(0.0, 0.5, 0.7, 0.9, 0.95)) -> dict:
    """tau is chosen on lab-val (best macro-F1 among those with FPR <= 2%), then applied once to test."""
    det = Detector(tag)
    vy = val["y"].tolist()
    v_present = [c for c in CLASSES if c in set(vy)]
    v_idx, v_proba = det.predict(val[det.features])
    sweeps, best = [], None
    for tau in sweep:
        mf1, fpr, per = _scores(vy, _apply_tau(det, v_idx, v_proba, tau), v_present)
        sweeps.append({"tau": tau, "macro_f1": round(mf1, 4), "fpr_benign": None if fpr is None else round(fpr, 4),
                       "per_class_f1": per})
        key = (fpr is not None and fpr <= 0.02, mf1)
        if best is None or key > best[0]:
            best = (key, tau)
    tau = best[1]
    y = test["y"].tolist()
    present = [c for c in CLASSES if c in set(y)]
    idx, proba = det.predict(test[det.features])
    pred = _apply_tau(det, idx, proba, tau)
    mf1, fpr, per = _scores(y, pred, present)
    per_run = (pd.DataFrame({"run": test["run_id"], "y": y, "pred": pred})
               .query("y != 'BENIGN'").assign(ok=lambda d: d.y == d.pred)
               .groupby("run").agg(label=("y", "first"), flows=("ok", "size"), detected=("ok", "mean")))
    return {"model": tag or "A", "n_flows": len(test), "best_tau": tau, "tau_chosen_on": "lab-val",
            "macro_f1": round(mf1, 4), "fpr_benign": None if fpr is None else round(fpr, 4),
            "per_class_f1": per, "f1_ci95": f1_ci(y, pred, present), "classes": present,
            "val_threshold_sweep": sweeps, "confusion_matrix": confusion_matrix(y, pred, labels=present).tolist(),
            "per_run_detection": per_run.reset_index().to_dict(orient="records")}


def live_latency(runs: pd.DataFrame) -> list[dict]:
    alerts = pd.read_sql("SELECT timestamp, src_ip, dst_ip, predicted_class FROM alerts WHERE source='live'", connect())
    alerts["timestamp"] = pd.to_datetime(alerts["timestamp"], utc=True)
    rows = []
    for r in runs[runs["label"] != "BENIGN"].itertuples():
        start, end = pd.Timestamp(r.start_utc), pd.Timestamp(r.end_utc)
        a = alerts[((alerts.src_ip == LAB_ATTACKER_IP) | (alerts.dst_ip == LAB_ATTACKER_IP))
                   & (alerts.timestamp >= start) & (alerts.timestamp <= end + pd.Timedelta(minutes=3))]
        ok = a[a.predicted_class == r.label]
        rows.append({"run_id": r.run_id, "label": r.label, "alerts": len(a), "correct_alerts": len(ok),
                     "latency_s": (ok.timestamp.min() - start).total_seconds() if len(ok) else None})
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tags", nargs="+", default=["", "B"])
    ap.add_argument("--unseen-tags", nargs="*", default=[],
                    help="models trained on lab_unseen_train, scored on lab_unseen_test")
    a = ap.parse_args()
    test, val = pd.read_parquet(LAB / "lab_test.parquet"), pd.read_parquet(LAB / "lab_val.parquet")
    runs = pd.read_csv(LAB / "runs.csv")
    out = {"models": [offline_scores(t, test, val) for t in a.tags], "live_latency": live_latency(runs)}
    if a.unseen_tags:
        u_test, u_val = pd.read_parquet(LAB / "lab_unseen_test.parquet"), pd.read_parquet(LAB / "lab_unseen_val.parquet")
        out["unseen"] = [offline_scores(t, u_test, u_val) for t in a.unseen_tags]
    lat = REPORTS / "latency.csv"
    if lat.exists():
        d = pd.read_csv(lat)
        d = d[~d["origin"].astype(str).str.startswith("replay")]
        if len(d):
            out["throughput_flows_per_s"] = float(d["n_flows"].sum() / (d["ms_per_flow"] * d["n_flows"]).sum() * 1000)
            out["ms_per_flow_mean"] = float((d["ms_per_flow"] * d["n_flows"]).sum() / d["n_flows"].sum())
    (REPORTS / "lab_eval.json").write_text(json.dumps(out, indent=1, default=str))
    for m in out["models"] + out.get("unseen", []):
        print(f"model {m['model']}: macro_f1={m['macro_f1']:.4f} fpr={m['fpr_benign']} per_class={m['per_class_f1']}")


if __name__ == "__main__":
    main()
