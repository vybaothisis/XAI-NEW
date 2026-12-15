"""One place that turns any CICFlowMeter CSV (dataset or live lab) into the model's feature matrix."""
import json

import numpy as np
import pandas as pd

from xai_ids.config import ARTIFACTS, NON_FEATURE_COLS


def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df.columns = [c.strip() for c in df.columns]
    return df


def candidate_features(df: pd.DataFrame, drop_dst_port: bool = False) -> list[str]:
    cols = [c for c in df.columns if c not in NON_FEATURE_COLS]
    return [c for c in cols if not (drop_dst_port and c == "Dst Port")]


def to_matrix(df: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    """Same transform for training and live flows: fixed column order, float32, inf/NaN -> -1."""
    df = normalize_columns(df)
    missing = [c for c in features if c not in df.columns]
    if missing:
        raise ValueError(f"flow CSV lacks model features: {missing[:5]}… ({len(missing)} total)")
    x = df[features].apply(pd.to_numeric, errors="coerce").astype("float32")
    return x.replace([np.inf, -np.inf], np.nan).fillna(-1.0)


def save_features(features: list[str], name: str = "features.json") -> None:
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    (ARTIFACTS / name).write_text(json.dumps(features, indent=1))


def load_features(name: str = "features.json") -> list[str]:
    return json.loads((ARTIFACTS / name).read_text())
