"""Label lab flows from runs.csv (plan §4.3) and build the lab splits, always by run, never by flow.

A flow belongs to the run whose [start, end + grace] window holds its start time. It takes the
run's class if the attacker IP is one of its endpoints, otherwise BENIGN. Flows outside every
window (setup noise) are dropped. Earlier batches whose raw flow CSVs are gone are kept as
archive_*.parquet and merged in.

Outputs (data/lab/):
  lab_train / lab_val / lab_test   every 3rd lab-train run of each attack variant becomes lab-val (so every
                                   variant keeps 2+ train runs); lab-val picks the alert threshold, so
                                   lab-test is never used for a choice
  lab_unseen_train / _val / _test  the same minus the HOLDOUT variants; their runs (any split) plus the
                                   lab-test BENIGN flows form lab_unseen_test: attack tools never seen
Every split is capped at MAX_PER_RUN rows per (run, class), so one long flood cannot fill a class
and each attack variant weighs about the same in the scores.

Usage: python -m xai_ids.data.label_lab
"""
import json

import numpy as np
import pandas as pd

from xai_ids.config import LAB, LAB_ATTACKER_IP, META_COLS, REPORTS
from xai_ids.data.features import load_features, normalize_columns, to_matrix

GRACE_S = 10
MAX_PER_RUN = 3000
VAL_EVERY = 3
# (scenario, variant) held out of every training set: nmap -sV, slow POST body, all SSH, all sqlmap
HOLDOUT = {("S1", 1), ("S2", 3), ("S3", 1), ("S3", 3), ("S4", 1), ("S4", 3), ("S4", 4)}


def load_flows(flows_dir=LAB / "flows") -> pd.DataFrame:
    frames = [normalize_columns(pd.read_csv(f, low_memory=False)).assign(origin=f.name)
              for f in sorted(flows_dir.glob("*.csv"))]
    frames = [f for f in frames if not f.empty]
    return pd.concat(frames, ignore_index=True)


def label(flows: pd.DataFrame, runs: pd.DataFrame) -> pd.DataFrame:
    ts = pd.to_datetime(flows["Timestamp"], utc=True, format="mixed")
    flows = flows.assign(run_id=None, y=None, split=None)
    attacker = (flows["Src IP"] == LAB_ATTACKER_IP) | (flows["Dst IP"] == LAB_ATTACKER_IP)
    for r in runs.itertuples():
        start = pd.Timestamp(r.start_utc)
        end = pd.Timestamp(r.end_utc) + pd.Timedelta(seconds=GRACE_S)
        m = (ts >= start) & (ts <= end) & flows["run_id"].isna()
        flows.loc[m, "run_id"] = r.run_id
        flows.loc[m, "split"] = r.split
        flows.loc[m, "y"] = "BENIGN"
        flows.loc[m & attacker, "y"] = r.label
    return flows[flows["run_id"].notna()].reset_index(drop=True)


def cap_per_run(d: pd.DataFrame) -> pd.DataFrame:
    rng = np.random.default_rng(0)
    keep = [rng.choice(v, min(len(v), MAX_PER_RUN), replace=False) for v in d.groupby(["run_id", "y"]).indices.values()]
    return d.iloc[np.sort(np.concatenate(keep))] if keep else d


def build_splits(lab: pd.DataFrame, runs: pd.DataFrame) -> dict[str, pd.DataFrame]:
    r = runs.set_index("run_id")
    train_runs = runs[runs["split"] == "lab-train"]
    nth = train_runs.groupby(["scenario", "variant"]).cumcount()
    val_ids = set(train_runs[nth % VAL_EVERY == VAL_EVERY - 1]["run_id"])
    split = lab["split"].where(~lab["run_id"].isin(val_ids), "lab-val")
    held = pd.Series([(s, int(v)) in HOLDOUT for s, v in zip(lab["run_id"].map(r["scenario"]),
                                                              lab["run_id"].map(r["variant"]))], index=lab.index)
    test_benign = (split == "lab-test") & (lab["y"] == "BENIGN")
    return {
        "lab_train": cap_per_run(lab[split == "lab-train"]),
        "lab_val": cap_per_run(lab[split == "lab-val"]),
        "lab_test": cap_per_run(lab[split == "lab-test"]),
        "lab_unseen_train": cap_per_run(lab[(split == "lab-train") & ~held]),
        "lab_unseen_val": cap_per_run(lab[(split == "lab-val") & ~held]),
        "lab_unseen_test": cap_per_run(lab[(held & (lab["y"] != "BENIGN")) | test_benign]),
    }


def main() -> None:
    runs = pd.read_csv(LAB / "runs.csv")
    parts = []
    for p in sorted(LAB.glob("archive_*.parquet")):   # older batches: raw flows gone, rebuild from meta_* columns
        a = pd.read_parquet(p)
        parts.append(a)
    if any((LAB / "flows").glob("*.csv")):
        flows = label(load_flows(), runs)
        x = to_matrix(flows, load_features())
        parts.append(pd.concat([x, flows[META_COLS].rename(columns=lambda c: f"meta_{c}"),
                                flows[["y", "run_id", "split", "origin"]]], axis=1))
    lab = pd.concat(parts, ignore_index=True)
    lab.to_parquet(LAB / "lab_labeled.parquet", index=False)
    splits = build_splits(lab, runs)
    for name, d in splits.items():
        d.to_parquet(LAB / f"{name}.parquet", index=False)
    summary = {n: d["y"].value_counts().to_dict() for n, d in splits.items()}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "lab_label_summary.json").write_text(json.dumps(
        {"splits": summary, "holdout": sorted(map(list, HOLDOUT)), "max_per_run": MAX_PER_RUN,
         "by_run": lab.groupby(["run_id", "y"]).size().unstack(fill_value=0).to_dict()}, indent=1, default=int))
    print(pd.DataFrame(summary).fillna(0).astype(int))


if __name__ == "__main__":
    main()
