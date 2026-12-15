"""Plan §6.3 / T17: SHAP vs LIME agreement, LIME stability, faithfulness, cost.

Usage: python -m xai_ids.evaluation.explanation_eval [--source test|lab] [--n 25] [--tag ""]
"""
import argparse
import json
import time

import numpy as np
import pandas as pd
from scipy.stats import spearmanr

from xai_ids.config import ARTIFACTS, CLASSES, LAB, PROCESSED, REPORTS
from xai_ids.explain.lime_explainer import LimeExplainer
from xai_ids.explain.shap_explainer import explain_batch, shap_values
from xai_ids.models.predict import Detector

K = 5


def jaccard(a, b) -> float:
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if a | b else 1.0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["test", "lab"], default="test")
    ap.add_argument("--n", type=int, default=25, help="flows per attack class")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    sfx = f"_{a.tag}" if a.tag else ""

    det = Detector(a.tag)
    df = pd.read_parquet(PROCESSED / "test.parquet" if a.source == "test" else LAB / "lab_test.parquet")
    x_all = df[det.features]
    pred, proba = det.predict(x_all)
    df = df.assign(pred=pred)
    rows = df[(df["pred"] != 0) & (df["y"] == [CLASSES[p] for p in df["pred"]])]  # correctly detected attacks
    gi = rows.reset_index(drop=True).groupby("pred", sort=False).indices
    pk = np.concatenate([np.random.default_rng(0).choice(v, min(len(v), a.n), replace=False) for v in gi.values()])
    sample = rows.reset_index(drop=True).iloc[pk]
    x = sample[det.features]
    p = sample["pred"].to_numpy()

    bg = pd.read_parquet(ARTIFACTS / f"background{sfx}.parquet")
    lime = LimeExplainer(det.model, bg[det.features], seed=0)
    benign_median = bg[bg["y"] == "BENIGN"][det.features].median()

    t = time.perf_counter()
    shap_exp = explain_batch(det.model, x, p, K)
    shap_ms = (time.perf_counter() - t) * 1000 / len(x)
    sv = shap_values(det.model, x)

    recs = []
    rng = np.random.default_rng(0)
    for i in range(len(x)):
        row, c = x.iloc[i], int(p[i])
        t = time.perf_counter()
        le = lime.explain(row, c, K)
        lime_ms = (time.perf_counter() - t) * 1000
        s_top = [f["feature"] for f in shap_exp[i]["top_features"]]
        l_top = [f["feature"] for f in le["top_features"]]

        reruns = [[f["feature"] for f in LimeExplainer(det.model, bg[det.features], seed=s).explain(row, c, K)["top_features"]]
                  for s in (1, 2)]
        stability = float(np.mean([jaccard(l_top, r) for r in reruns]))

        lime_w = dict((f["feature"], f["contribution"]) for f in le["top_features"])
        union = sorted(set(s_top) | set(l_top))
        sv_row = dict(zip(det.features, sv[i, c, :-1]))
        rho = spearmanr([sv_row[f] for f in union], [lime_w.get(f, 0.0) for f in union]).statistic if len(union) > 2 else np.nan

        base = proba_of(det, row, c)
        drop_shap = base - proba_of(det, replace(row, s_top, benign_median), c)
        rand = list(rng.choice(det.features, K, replace=False))
        drop_rand = base - proba_of(det, replace(row, rand, benign_median), c)
        recs.append({"class": CLASSES[c], "jaccard_shap_lime": jaccard(s_top, l_top), "spearman": rho,
                     "lime_stability": stability, "faith_drop_shap_topk": drop_shap,
                     "faith_drop_random_k": drop_rand, "lime_ms": lime_ms})

    r = pd.DataFrame(recs)
    out = {"source": a.source, "model": a.tag or "A", "n_flows": len(r), "k": K, "shap_ms_per_flow": shap_ms,
           "overall": r.drop(columns="class").mean().to_dict(),
           "per_class": r.groupby("class").mean().to_dict(orient="index"),
           "examples": [{"class": CLASSES[int(p[i])], **shap_exp[i]} for i in
                        sample.reset_index(drop=True).groupby("pred").head(1).index]}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"explanation_eval_{a.source}{sfx}.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False, default=float), encoding="utf-8")
    print(json.dumps(out["overall"], indent=1))


def replace(row: pd.Series, feats, ref: pd.Series) -> pd.Series:
    r = row.copy()
    r[feats] = ref[feats]
    return r


def proba_of(det: Detector, row: pd.Series, c: int) -> float:
    return float(det.model.predict_proba(row.to_frame().T.astype("float32"))[0, c])


if __name__ == "__main__":
    main()
