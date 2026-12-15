"""FR-3 (LIME): on-demand local surrogate explanation, same output shape as SHAP."""
import numpy as np
import pandas as pd
from lime.lime_tabular import LimeTabularExplainer

from xai_ids.config import CLASSES
from xai_ids.explain.shap_explainer import summarize


class LimeExplainer:
    def __init__(self, model, background: pd.DataFrame, seed: int = 0):
        self.model = model
        self.features = list(background.columns)
        self.explainer = LimeTabularExplainer(background.to_numpy(), feature_names=self.features,
                                              class_names=CLASSES, discretize_continuous=True,
                                              random_state=seed)

    def _proba(self, a: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(pd.DataFrame(a, columns=self.features))

    def explain(self, row: pd.Series, label_idx: int, k: int = 5, num_samples: int = 2000) -> dict:
        values = row[self.features].to_numpy(dtype=float)
        exp = self.explainer.explain_instance(values, self._proba, labels=[label_idx],
                                              num_features=k, num_samples=num_samples)
        top = [{"feature": self.features[i], "value": float(values[i]), "contribution": round(float(w), 4)}
               for i, w in exp.as_map()[label_idx]]
        return {"method": "lime", "top_features": top, "summary": summarize(CLASSES[label_idx], top)}
