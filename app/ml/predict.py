"""
Using the trained model: load the active version once, predict, and explain.

Every prediction comes with:
- the class and the model's confidence (calibrated, or labelled "tree vote share" if calibration
  did not help during training),
- evidence: the 3 features that are most unusual compared with normal traffic, among those that
  matter for the predicted class, written as plain sentences with the normal range,
- a risk score from 0 to 100 with its band (Critical/High/Medium/Low) and the recommended actions,
- the disclaimer that these are signals, not proof.
"""

import threading
from pathlib import Path

import numpy as np

from app.config import BASE_DIR
from app.ml.features import FAMILY, FEATURES, LABELS, extract

DISCLAIMER = ("These are the signals the model reacted to. They match the attack pattern, "
              "but they do not prove intent or cause.")
CLASS_NAMES = {"normal": "Normal", "sqli": "SQL Injection", "xss": "Cross-Site Scripting",
               "brute_force": "Brute Force", "ddos": "DDoS", "unknown": "Other / Unknown anomaly"}
ACTIONS = {
    "normal": ["No action needed."],
    "sqli": ["Block the request and review the endpoint's queries: use parameterised queries.",
             "Check the database logs for data read by this source.", "Rate-limit or block the source IP."],
    "xss": ["Escape the input when it is displayed, and keep a Content Security Policy.",
            "Remove any stored copy of this input (comments, profiles).", "Set HttpOnly on session cookies."],
    "brute_force": ["Rate-limit logins and lock the targeted accounts temporarily.",
                    "Enable MFA for the targeted accounts.", "Block or challenge the source IP."],
    "ddos": ["Turn on rate limiting and your DDoS protection or CDN.",
             "Serve cached pages and drop requests that bypass the cache.", "Contact your hosting provider if it continues."],
    "unknown": ["Review this request by hand: it matches no known attack, but it is unlike normal traffic.",
                "Check the source IP's other requests around the same time.",
                "If it is harmless, note it so the next model version can learn it."],
}
# Which feature families can be evidence for which class (behaviour classes are about behaviour).
RELEVANT = {"sqli": {"payload", "source"}, "xss": {"payload", "source"}, "brute_force": {"source"},
            "unknown": {"payload", "source", "target"},
            "ddos": {"target", "source"}, "normal": {"payload", "source", "target"}}


class ModelNotReady(Exception):
    pass


_lock = threading.Lock()
_cache: dict = {"path": None, "bundle": None}


def load(path: Path) -> dict:
    """Load a model version once and keep it: a folder (ensemble, v2+) or a .joblib file (Phase 5 forest)."""
    import joblib  # imported here so the web app starts even before ML packages are installed
    with _lock:
        if _cache["path"] != path:
            if path.is_dir():
                from app.ml import ensemble
                _cache["bundle"] = ensemble.load(path)
            else:
                _cache["bundle"] = joblib.load(path)
            _cache["path"] = path
        return _cache["bundle"]


def clear_cache() -> None:
    with _lock:
        _cache.update(path=None, bundle=None)


def _fmt(value: float) -> str:
    return f"{value:.0f}" if abs(value - round(value)) < 1e-9 or abs(value) >= 100 else f"{value:.2f}"


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _normal(r: dict) -> str:
    lo, hi = _fmt(r["p5"]), _fmt(r["p95"])
    return f"normally {lo}" if lo == hi else f"normal range: {lo} to {hi}"


def evidence(values: dict, label: str, info: dict, limit: int = 3) -> list[dict]:
    """The features that are furthest outside the normal range, weighted by how much they matter."""
    ranges, importance = info["normal_ranges"], {i["feature"]: max(i["importance"], 0.0) for i in info["importance"]}
    scored = []
    for name in info["features"]:
        if FAMILY[name] not in RELEVANT[label]:
            continue
        r = ranges[name]
        value = values[name]
        spread = max(r["p95"] - r["p5"], 1e-6)
        if value > r["p95"]:
            unusual = (value - r["p95"]) / spread
        elif value < r["p5"]:
            unusual = (r["p5"] - value) / spread
        else:
            continue
        scored.append((unusual * (0.05 + importance.get(name, 0.0)), name, value, r))
    scored.sort(reverse=True)
    items = []
    for _score, name, value, r in scored[:limit]:
        items.append({"feature": name, "value": round(value, 3),
                      "normal_range": [r["p5"], r["p95"]],
                      "text": f"{_sentence(LABELS[name])}: {_fmt(value)} ({_normal(r)})"})
    return items


# Report section 4.2: D(X) = {c, p, r}; c = class, p = confidence, r = risk score on 0-100.
# How harmful each attack class is if it succeeds (0-1): data theft and takeover score highest.
SEVERITY = {"normal": 0.0, "sqli": 0.95, "xss": 0.80, "brute_force": 0.85, "ddos": 0.90}
RISK_BANDS = ((80, "Critical"), (60, "High"), (40, "Medium"), (0, "Low"))


def risk_level(score: int) -> str:
    """Report FR 3.2.6 severity bands: Critical >= 80, High 60-79, Medium 40-59, Low < 40."""
    return next(name for floor, name in RISK_BANDS if score >= floor)


def risk_score(label: str, p_attack: float, values: dict, info: dict) -> int:
    """Risk r in 0-100.

        r = 100 x P(attack) x severity(class) x intensity

    P(attack) = 1 - P(Normal), the model's belief that this is an attack of any kind.
    severity  = SEVERITY[class]; for Normal the class severity of the most likely attack is halved.
    intensity = 1.0, raised to 1.15 when behaviour is far beyond normal (over 100 failed logins
                from one IP, or site load above 3x the normal 95th percentile).
    """
    if label == "normal":
        return max(0, min(39, round(100 * p_attack * 0.5)))
    intensity = 1.0
    if label == "brute_force" and values["src_failed_logins"] > 100:
        intensity = 1.15
    if label == "ddos" and values["tgt_rps"] > 3 * info["normal_ranges"]["tgt_rps"]["p95"]:
        intensity = 1.15
    return max(0, min(100, round(100 * p_attack * SEVERITY[label] * intensity)))


def predict_many(bundle: dict, observations: list[dict]) -> list[dict]:
    """Classify several requests at once (the Attack Lab sends batches). Same result as predict()."""
    from app.ml import ensemble
    info = bundle["info"]
    data = ensemble.inputs(bundle, observations)
    probas = ensemble.component_probas(bundle, data)
    classes = list(info.get("classes") or bundle["model"].classes_)
    if ensemble.is_ensemble(bundle):
        proba = ensemble.combine(bundle["weights"], probas)
        anomaly = ensemble.anomaly_scores(bundle, data)
    else:
        proba, anomaly = probas["rf"], np.zeros(len(observations))
    labels = ensemble.decide(classes, proba, anomaly)
    results = []
    for i, label in enumerate(labels):
        values = dict(zip(FEATURES, data["X"][i]))
        row = dict(zip(classes, proba[i]))
        p_attack = 1 - float(row.get("normal", 0.0))
        if label == "unknown":
            # Unknown anomaly: the classifiers saw nothing known, the autoencoder disagrees.
            score = max(40, min(59, round(40 + 10 * (float(anomaly[i]) - 1))))
        else:
            score = risk_score(label, p_attack, values, info)
        top = classes.index(label) if label in classes else classes.index("normal")
        results.append({
            "label": label, "name": CLASS_NAMES[label],
            "confidence": round(float(proba[i][top]), 4),
            "confidence_kind": _confidence_kind(bundle),
            "scores": {c: round(float(p), 4) for c, p in sorted(row.items(), key=lambda item: -item[1])},
            "risk_score": score, "risk": risk_level(score),
            "votes": {name: {"label": classes[int(np.argmax(p[i]))], "confidence": round(float(np.max(p[i])), 4),
                             "weight": bundle.get("weights", {"rf": 1.0}).get(name, 0.0)}
                      for name, p in probas.items()},
            "anomaly": ({"score": round(float(anomaly[i]), 3), "is_anomaly": bool(anomaly[i] > 1.0),
                         "tau": info["autoencoder"]["tau"]} if ensemble.is_ensemble(bundle) else None),
            "evidence": evidence(values, "normal" if label == "unknown" else label, info),
            "evidence_title": ("Unusual details the model weighed, but not enough to flag" if label == "normal"
                               else "Why the model flagged it"),
            "actions": ACTIONS[label],
            "disclaimer": DISCLAIMER,
            "model_version": info["version"],
            "features": {f: round(float(values[f]), 4) for f in FEATURES},
            "_x_used": data["X_used"][i],
        })
    return results


def _confidence_kind(bundle: dict) -> str:
    from app.ml import ensemble
    if ensemble.is_ensemble(bundle):
        return "Ensemble probability (weighted average of 4 models)"
    return "Model confidence (calibrated)" if bundle["info"]["calibration"]["used"] else "Tree vote share"


def predict(bundle: dict, observation: dict, explain_shap: bool = True) -> dict:
    """One request: class, confidence, risk 0-100, each model's vote, anomaly score, evidence, SHAP."""
    result = predict_many(bundle, [observation])[0]
    x_used = result.pop("_x_used")
    result["shap"] = None
    if explain_shap:
        try:
            from app.ml.explain import local_shap
            result["shap"] = local_shap(bundle, x_used, result["label"])
        except ImportError:  # shap not installed: the evidence sentences still explain the result
            result["shap"] = None
    return result


def models_dir() -> Path:
    return BASE_DIR / "ml_models"
