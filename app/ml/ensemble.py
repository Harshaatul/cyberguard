"""
The ensemble (report section 3.2.4: "combine model outputs through ensemble prediction").

Four classifiers each give a probability for the five classes:
    Random Forest       trees on the 19 numeric features (sklearn)
    Gradient Boosting   boosted trees on the same features (sklearn HistGradientBoosting)
    LSTM                characters of the request + behaviour (Keras)
    Transformer         characters of the request + behaviour, self-attention (Keras)

    P_ensemble(class) = w_rf * P_rf + w_gb * P_gb + w_lstm * P_lstm + w_tr * P_tr     (weights sum to 1)

The weights are chosen on a validation set the models did not train on: every combination in
steps of 0.1 is tried and the one with the lowest log loss wins.

The autoencoder adds the sixth answer from report section 4.2, "Other / Unknown": when the
ensemble says Normal but the autoencoder's reconstruction error is above its threshold tau,
the request is unlike anything normal the model has seen, so it is reported as an unknown anomaly
instead of being let through silently.

A saved ensemble is a folder, ml_models/vN/:
    ensemble.joblib     the two tree models, scalers, weights and the training report (info)
    lstm.keras, transformer.keras, autoencoder.keras
    info.json           the same training report, readable in any text editor
"""

import itertools
from pathlib import Path

import numpy as np

from app.ml import deep
from app.ml.features import FEATURES, extract

COMPONENTS = ("rf", "gb", "lstm", "transformer")
COMPONENT_NAMES = {"rf": "Random Forest", "gb": "Gradient Boosting", "lstm": "LSTM",
                   "transformer": "Transformer", "autoencoder": "Autoencoder", "ensemble": "Ensemble"}


def is_ensemble(bundle: dict) -> bool:
    return bundle.get("kind") == "ensemble"


def inputs(bundle: dict, observations: list[dict]) -> dict:
    X = np.array([extract(o) for o in observations], dtype=float)
    used = [FEATURES.index(f) for f in bundle["info"]["features"]]
    out = {"X": X, "X_used": X[:, used]}
    if is_ensemble(bundle):
        out["text"] = deep.encode_text([o.get("payload", "") for o in observations])
        out["behaviour"] = deep.Scaler.from_dict(bundle["beh_scaler"]).transform(deep.behaviour_matrix(X))
        out["ae"] = deep.Scaler.from_dict(bundle["ae_scaler"]).transform(X)
    return out


def component_probas(bundle: dict, data: dict) -> dict[str, np.ndarray]:
    """Each model's probabilities, columns in bundle['info']['classes'] order (alphabetical)."""
    if not is_ensemble(bundle):
        return {"rf": bundle["model"].predict_proba(data["X_used"])}
    out = {"rf": bundle["rf"].predict_proba(data["X_used"]), "gb": bundle["gb"].predict_proba(data["X_used"])}
    for name in ("lstm", "transformer"):
        out[name] = deep.predict_proba(bundle["deep"][name], data["text"], data["behaviour"])
    return out


def combine(weights: dict, probas: dict[str, np.ndarray]) -> np.ndarray:
    total = sum(weights[name] * probas[name] for name in probas if weights.get(name, 0) > 0)
    return total / max(sum(weights.get(name, 0) for name in probas), 1e-9)


def anomaly_scores(bundle: dict, data: dict) -> np.ndarray:
    """Reconstruction error divided by tau: above 1.0 means anomalous."""
    if not is_ensemble(bundle):
        return np.zeros(len(data["X"]))
    errors = deep.reconstruction_error(bundle["deep"]["autoencoder"], data["ae"])
    return errors / bundle["info"]["autoencoder"]["tau"]


def decide(classes: list[str], proba: np.ndarray, anomaly: np.ndarray) -> list[str]:
    """Final labels: the most likely class, or 'unknown' for a 'Normal' that the autoencoder rejects."""
    labels = [classes[i] for i in proba.argmax(axis=1)]
    return ["unknown" if label == "normal" and score > 1.0 else label for label, score in zip(labels, anomaly)]


def choose_weights(y_true: np.ndarray, probas: dict[str, np.ndarray], classes: list[str], step: float = 0.1) -> dict:
    """Try every weight combination (steps of 0.1, summing to 1) and keep the lowest log loss."""
    index = np.array([classes.index(label) for label in y_true])
    names = list(probas)
    steps = int(round(1 / step))
    best, best_loss = None, float("inf")
    for combo in itertools.product(range(steps + 1), repeat=len(names)):
        if sum(combo) != steps:
            continue
        weights = {name: c * step for name, c in zip(names, combo)}
        p = combine(weights, probas)
        loss = float(-np.mean(np.log(np.clip(p[np.arange(len(index)), index], 1e-9, 1))))
        if loss < best_loss:
            best, best_loss = weights, loss
    return {"weights": {k: round(v, 2) for k, v in best.items()}, "validation_log_loss": round(best_loss, 5)}


def save(folder: Path, bundle: dict) -> None:
    import json

    import joblib
    folder.mkdir(parents=True, exist_ok=True)
    for name, model in bundle["deep"].items():
        model.save(folder / f"{name}.keras")
    joblib.dump({k: v for k, v in bundle.items() if k != "deep"}, folder / "ensemble.joblib", compress=3)
    (folder / "info.json").write_text(json.dumps(bundle["info"], indent=2, default=str), encoding="utf-8")


def load(folder: Path) -> dict:
    import joblib
    bundle = joblib.load(folder / "ensemble.joblib")
    bundle["deep"] = {name: deep.load_model(folder / f"{name}.keras")
                      for name in ("lstm", "transformer", "autoencoder")}
    return bundle


def folder_sha256(folder: Path) -> str:
    """One fingerprint for the whole model folder (each file's SHA-256, in name order)."""
    import hashlib
    digest = hashlib.sha256()
    for path in sorted(p for p in folder.iterdir() if p.is_file()):
        digest.update(path.name.encode())
        digest.update(hashlib.sha256(path.read_bytes()).hexdigest().encode())
    return digest.hexdigest()
