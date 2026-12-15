"""FR-4: global and per-class feature importance = mean |SHAP| on a stratified test sample.

Usage: python -m xai_ids.explain.global_importance [--tag B]
"""
import argparse
import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap

from xai_ids.config import CLASSES, PROCESSED, REPORTS
from xai_ids.explain.shap_explainer import shap_values
from xai_ids.models.predict import Detector


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="")
    ap.add_argument("--per-class", type=int, default=2000)
    a = ap.parse_args()
    sfx = f"_{a.tag}" if a.tag else ""

    det = Detector(a.tag)
    te = pd.read_parquet(PROCESSED / "test.parquet")
    idx = te.groupby("y", sort=False).indices
    pick = np.concatenate([np.random.default_rng(0).choice(v, min(len(v), a.per_class), replace=False) for v in idx.values()])
    sample = te.iloc[pick]
    x = sample[det.features]
    sv = shap_values(det.model, x)[:, :, :-1]  # drop bias
    y = sample["y"].map({c: i for i, c in enumerate(CLASSES)}).to_numpy()

    table = pd.DataFrame(index=det.features)
    table["global"] = np.abs(sv[np.arange(len(y)), y, :]).mean(axis=0)  # contribution toward the true class
    for ci, c in enumerate(CLASSES):
        if (y == ci).any():
            table[c] = np.abs(sv[y == ci, ci, :]).mean(axis=0)
    table = table.sort_values("global", ascending=False)
    REPORTS.mkdir(parents=True, exist_ok=True)
    table.to_csv(REPORTS / f"global_importance{sfx}.csv")

    fig, axes = plt.subplots(2, 3, figsize=(18, 10))
    for ax, col in zip(axes.flat, ["global"] + CLASSES):
        if col in table:
            table[col].sort_values().tail(12).plot.barh(ax=ax, color="#3b6ea5")
            ax.set_title(f"mean |SHAP|: {col}")
    fig.tight_layout()
    fig.savefig(REPORTS / f"global_importance{sfx}.png", dpi=110, metadata={"Software": None})
    plt.close(fig)

    for ci, c in enumerate(CLASSES):
        m = y == ci
        if m.sum() > 10 and c != "BENIGN":
            shap.summary_plot(sv[m, ci, :], x[m], max_display=12, show=False)
            plt.title(f"SHAP summary: {c}")
            plt.savefig(REPORTS / f"shap_summary_{c}{sfx}.png", dpi=110, bbox_inches="tight", metadata={"Software": None})
            plt.close("all")

    top = table.head(10)
    share = float(table["global"].iloc[0] / table["global"].sum())
    out = {"top10_global": top["global"].round(4).to_dict(), "top1_share": share,
           "dst_port_rank": int(list(table.index).index("Dst Port")) + 1 if "Dst Port" in table.index else None}
    (REPORTS / f"global_importance{sfx}.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
