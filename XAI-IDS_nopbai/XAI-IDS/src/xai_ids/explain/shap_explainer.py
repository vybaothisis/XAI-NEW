"""FR-3 (SHAP): exact TreeSHAP values from XGBoost's built-in implementation (Lundberg's algorithm).

XGBoost's pred_contribs is the same TreeSHAP as shap.TreeExplainer but avoids its version
coupling with XGBoost 3.x, and runs on GPU when the booster does.
"""
import numpy as np
import pandas as pd
import xgboost as xgb

from xai_ids.config import CLASSES


def shap_values(model, x: pd.DataFrame) -> np.ndarray:
    """(n_flows, n_classes, n_features + 1); last column is the bias (expected value)."""
    booster = model.get_booster()
    rng = (0, model.best_iteration + 1) if getattr(model, "best_iteration", None) is not None else (0, 0)
    c = booster.predict(xgb.DMatrix(x, feature_names=list(x.columns)), pred_contribs=True, iteration_range=rng)
    return c if c.ndim == 3 else c[:, None, :]


def top_features(names, values, contrib, k: int = 5) -> list[dict]:
    order = np.argsort(-np.abs(contrib))[:k]
    return [{"feature": names[i], "value": float(values[i]), "contribution": round(float(contrib[i]), 4)} for i in order]


def summarize(cls: str, top: list[dict]) -> str:
    pushes = [t for t in top if t["contribution"] > 0][:3]
    if not pushes:
        return f"{cls}: không có đặc trưng nào đẩy mạnh về lớp này"
    parts = ", ".join(f"{t['feature']}={t['value']:g}" for t in pushes)
    return f"{cls} chủ yếu do {parts}"


def explain_batch(model, x: pd.DataFrame, pred_idx: np.ndarray, k: int = 5) -> list[dict]:
    sv = shap_values(model, x)
    names, vals = list(x.columns), x.to_numpy()
    out = []
    for i, c in enumerate(pred_idx):
        top = top_features(names, vals[i], sv[i, c, :-1], k)
        out.append({"method": "shap", "top_features": top, "summary": summarize(CLASSES[c], top)})
    return out
