"""Plan GĐ1: EDA of the processed CICIDS2017 splits and the lab-vs-CICIDS feature consistency check.

Consistency: same feature columns in both sources, and for each feature whether the lab BENIGN median
falls inside the CICIDS2017 BENIGN 1st-99th percentile range (a feature far outside it is where the
domain shift sits).

Usage: python -m xai_ids.evaluation.data_report
"""
import json

import numpy as np
import pandas as pd

from xai_ids.config import CLASSES, LAB, PROCESSED, REPORTS
from xai_ids.data.features import load_features


def main() -> None:
    feats = load_features()
    train = pd.read_parquet(PROCESSED / "train.parquet", columns=feats + ["y"])
    splits = {"train": train, **{n: pd.read_parquet(PROCESSED / f"{n}.parquet", columns=["y"]) for n in ("val", "test")}}
    corr = train[feats].sample(min(len(train), 50_000), random_state=0).corr().abs()
    top = corr.where(np.triu(np.ones(corr.shape, dtype=bool), 1)).stack().sort_values(ascending=False).head(15)
    eda = {"class_counts": {n: d["y"].value_counts().reindex(CLASSES, fill_value=0).to_dict() for n, d in splits.items()},
           "top_correlated_pairs": [[a, b, round(float(v), 4)] for (a, b), v in top.items()]}

    lab = pd.read_parquet(LAB / "lab_labeled.parquet")
    cic_b, lab_b = train.loc[train["y"] == "BENIGN", feats], lab.loc[lab["y"] == "BENIGN", feats]
    lo, hi, med = cic_b.quantile(0.01), cic_b.quantile(0.99), lab_b.median()
    outside = [{"feature": f, "lab_median": float(med[f]), "cicids_p01": float(lo[f]), "cicids_p99": float(hi[f])}
               for f in feats if not lo[f] <= med[f] <= hi[f]]
    consistency = {"same_columns": sorted(set(feats) - set(lab.columns)) == [], "n_features": len(feats),
                   "lab_benign_median_outside_cicids_p01_p99": outside}

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "eda.json").write_text(json.dumps(eda, indent=1, default=int))
    (REPORTS / "consistency_lab_vs_cicids.json").write_text(json.dumps(consistency, indent=1))
    print(json.dumps({"class_counts": eda["class_counts"], "same_columns": consistency["same_columns"],
                      "features_out_of_range": [o["feature"] for o in outside]}, indent=1, default=int))


if __name__ == "__main__":
    main()
