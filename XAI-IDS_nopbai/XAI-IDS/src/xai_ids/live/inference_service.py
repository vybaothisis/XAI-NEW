"""FR-6: near-real-time inference. Reads flow CSVs as the sensor finishes them (or replays the
test split), predicts, explains every non-BENIGN flow with SHAP and writes alerts to SQLite.

Usage:
  python -m xai_ids.live.inference_service --mode live --flows data/lab/flows
  python -m xai_ids.live.inference_service --mode replay --rate 200
  python -m xai_ids.live.inference_service --mode replay-lab --tag B   # recorded lab flows, one pass
"""
import argparse
import csv
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from xai_ids.alerting.store import connect, insert, make_alert
from xai_ids.config import CLASSES, LAB, META_COLS, PROCESSED, REPORTS
from xai_ids.data.features import normalize_columns
from xai_ids.explain.shap_explainer import explain_batch
from xai_ids.models.predict import Detector

BENIGN = CLASSES.index("BENIGN")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Service:
    def __init__(self, tag: str, source: str, predictions_csv: Path, min_conf: float = 0.0):
        self.det = Detector(tag)
        self.source = source
        self.min_conf = min_conf
        self.con = connect()
        self.pred_csv = predictions_csv
        self.lat_csv = REPORTS / "latency.csv"
        REPORTS.mkdir(parents=True, exist_ok=True)
        self.pred_csv.parent.mkdir(parents=True, exist_ok=True)

    def process(self, flows: pd.DataFrame, origin: str) -> int:
        if flows.empty:
            return 0
        t0 = time.perf_counter()
        x = self.det.matrix(flows)
        t1 = time.perf_counter()
        pred, proba = self.det.predict(x)
        t2 = time.perf_counter()
        hit = (pred != BENIGN) & (proba.max(axis=1) >= self.min_conf)
        expl = explain_batch(self.det.model, x[hit], pred[hit]) if hit.any() else []
        t3 = time.perf_counter()

        stamp = now()
        meta = flows.reindex(columns=META_COLS)
        alerts = [make_alert(meta.iloc[i].to_dict(), CLASSES[pred[i]], proba[i, pred[i]], e,
                             x.iloc[i].to_dict(), self.source, self.det.tag or "A", stamp)
                  for i, e in zip(hit.nonzero()[0], expl)]
        insert(self.con, alerts)

        out = meta.copy()
        out["pred"] = [CLASSES[p] for p in pred]
        out["confidence"] = proba.max(axis=1).round(4)
        out["origin"], out["processed_at"] = origin, stamp
        out.to_csv(self.pred_csv, mode="a", header=not self.pred_csv.exists(), index=False)

        n = len(flows)
        row = {"processed_at": stamp, "origin": origin, "n_flows": n, "n_alerts": int(hit.sum()),
               "preprocess_ms": (t1 - t0) * 1000, "predict_ms": (t2 - t1) * 1000, "shap_ms": (t3 - t2) * 1000,
               "ms_per_flow": (t3 - t0) * 1000 / n,
               "shap_ms_per_alert": (t3 - t2) * 1000 / max(int(hit.sum()), 1)}
        new = not self.lat_csv.exists()
        with self.lat_csv.open("a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(row))
            if new:
                w.writeheader()
            w.writerow(row)
        print(f"{stamp} {origin}: {n} flows, {int(hit.sum())} alerts, {row['ms_per_flow']:.2f} ms/flow", flush=True)
        return n


def run_live(svc: Service, flows_dir: Path, poll: float, once: bool = False) -> None:
    done: set[str] = set()
    flows_dir.mkdir(parents=True, exist_ok=True)
    while True:
        for f in sorted(flows_dir.glob("*.csv")):  # sensor writes *.tmp then renames, so *.csv is complete
            if f.name not in done:
                done.add(f.name)
                try:
                    # "replay" prefix keeps recorded flows out of the live throughput in lab_eval
                    svc.process(normalize_columns(pd.read_csv(f, low_memory=False)),
                                f"replay-lab:{f.name}" if once else f.name)
                except (pd.errors.EmptyDataError, ValueError) as e:
                    print(f"skip {f.name}: {e}", flush=True)
        if once:
            return
        time.sleep(poll)


def run_replay(svc: Service, rate: int, limit: int) -> None:
    te = pd.read_parquet(PROCESSED / "test.parquet").sample(frac=1, random_state=1).head(limit)
    # meta_* columns that are also features (Dst Port, Protocol, Flow Duration) are dropped to avoid duplicates
    keep = [c for c in te.columns if not (c.startswith("meta_") and c.removeprefix("meta_") in te.columns)]
    flows = te[keep].rename(columns=lambda c: c.removeprefix("meta_"))
    for start in range(0, len(flows), rate):
        svc.process(flows.iloc[start:start + rate], f"replay:{start}")
        time.sleep(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["live", "replay", "replay-lab"], default="live")
    ap.add_argument("--flows", default=str(LAB / "flows"))
    ap.add_argument("--tag", default="")
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--rate", type=int, default=200, help="replay: flows per second")
    ap.add_argument("--limit", type=int, default=20000, help="replay: total flows")
    ap.add_argument("--min-confidence", type=float, default=0.0, help="only alert when max proba >= this")
    a = ap.parse_args()
    svc = Service(a.tag, a.mode, LAB / f"predictions_{a.mode}.csv", a.min_confidence)
    if a.mode in ("live", "replay-lab"):
        run_live(svc, Path(a.flows), a.poll, once=a.mode == "replay-lab")
    else:
        run_replay(svc, a.rate, a.limit)


if __name__ == "__main__":
    main()
