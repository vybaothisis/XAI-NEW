"""Load the deployed model and score a batch of flows."""
import joblib
import numpy as np
import pandas as pd

from xai_ids.config import ARTIFACTS, CLASSES
from xai_ids.data.features import load_features, to_matrix


class Detector:
    def __init__(self, tag: str = ""):
        sfx = f"_{tag}" if tag else ""
        self.tag = tag
        self.model = joblib.load(ARTIFACTS / f"xgb{sfx}.joblib")
        self.model.set_params(device="cpu")
        self.features = load_features(f"features{sfx}.json")

    def matrix(self, flows: pd.DataFrame) -> pd.DataFrame:
        return to_matrix(flows.copy(), self.features)

    def predict(self, x: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Returns (class index per flow, probability matrix)."""
        proba = self.model.predict_proba(x)
        return proba.argmax(axis=1), proba

    @staticmethod
    def names(idx: np.ndarray) -> list[str]:
        return [CLASSES[i] for i in idx]
