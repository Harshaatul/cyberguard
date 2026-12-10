"""
Explainable AI with SHAP (report section 3.2.5: "SHAP/LIME support, feature-importance ranking").

SHAP (SHapley Additive exPlanations) splits one prediction into a contribution per feature:

    model output for this request = average output + contribution(feature 1) + ... + contribution(feature n)

A positive contribution pushed the prediction towards the class, a negative one pushed it away.
The idea comes from game theory (Shapley values): each feature is a "player" and gets a fair share
of the result, averaged over every order in which features could be added.

TreeExplainer computes exact SHAP values for tree models quickly, so it explains the Random Forest
inside the ensemble (the uncalibrated forest: calibration only rescales its output). The neural
networks are explained by the evidence sentences and by each model's vote instead; exact SHAP
for them would take seconds per request.

LIME (the report's alternative) fits a small local model around one prediction. CyberGuard uses
SHAP because it is exact for trees and consistent between requests.
"""

import threading

import numpy as np

from app.ml.features import LABELS

_lock = threading.Lock()
_explainers: dict[int, object] = {}


def _explainer(forest):
    import shap
    with _lock:
        key = id(forest)
        if key not in _explainers:
            _explainers.clear()  # only the active model is ever explained
            _explainers[key] = shap.TreeExplainer(forest)
        return _explainers[key]


def _per_class(values, n_classes: int) -> np.ndarray:
    """SHAP returns (rows, features, classes) or a list per class, depending on the version."""
    if isinstance(values, list):
        return np.stack(values, axis=-1)
    values = np.asarray(values)
    return values if values.ndim == 3 else values[..., np.newaxis].repeat(n_classes, axis=-1)


def global_shap(forest, X: np.ndarray, features: list[str], classes: list[str], log=print, rows: int = 200) -> dict:
    """Mean |SHAP| per feature over a sample of test rows: how much each feature moves predictions."""
    rng = np.random.default_rng(42)
    sample = X[rng.choice(len(X), size=min(rows, len(X)), replace=False)]
    values = _per_class(_explainer(forest).shap_values(sample), len(classes))
    mean_abs = np.abs(values).mean(axis=(0, 2))
    per_class = {c: {f: round(float(np.abs(values[:, i, k]).mean()), 5) for i, f in enumerate(features)}
                 for k, c in enumerate(classes)}
    ranking = sorted(({"feature": f, "label": LABELS[f], "mean_abs_shap": round(float(v), 5)}
                      for f, v in zip(features, mean_abs)), key=lambda item: -item["mean_abs_shap"])
    log(f"  SHAP: top features {[item['feature'] for item in ranking[:3]]} ({len(sample)} test rows)")
    return {"method": "TreeExplainer on the Random Forest", "rows": int(len(sample)), "ranking": ranking,
            "per_class": per_class}


def local_shap(bundle: dict, x_used: np.ndarray, label: str, top: int = 5) -> dict | None:
    """SHAP contributions towards `label` for one request (features in bundle['info']['features'])."""
    forest = bundle.get("forest")
    if forest is None:
        return None
    classes = list(forest.classes_)
    target = "normal" if label == "unknown" else label
    if target not in classes:
        return None
    explainer = _explainer(forest)
    values = _per_class(explainer.shap_values(x_used.reshape(1, -1)), len(classes))[0, :, classes.index(target)]
    base = np.asarray(explainer.expected_value).reshape(-1)
    features = bundle["info"]["features"]
    order = np.argsort(-np.abs(values))[:top]
    return {
        "class": target,
        "base_value": round(float(base[classes.index(target)] if base.size > 1 else base[0]), 4),
        "contributions": [{"feature": features[i], "label": LABELS[features[i]], "value": round(float(x_used[i]), 4),
                           "shap": round(float(values[i]), 4)} for i in order],
    }
