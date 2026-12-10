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
               "brute_force": "Brute Force", "ddos": "DDoS"}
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
}
# Which feature families can be evidence for which class (behaviour classes are about behaviour).
RELEVANT = {"sqli": {"payload", "source"}, "xss": {"payload", "source"}, "brute_force": {"source"},
            "ddos": {"target", "source"}, "normal": {"payload", "source", "target"}}


class ModelNotReady(Exception):
    pass


_lock = threading.Lock()
_cache: dict = {"path": None, "bundle": None}


def load(path: Path) -> dict:
    import joblib  # imported here so the web app starts even before ML packages are installed
    with _lock:
        if _cache["path"] != path:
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


def predict(bundle: dict, observation: dict) -> dict:
    model, info = bundle["model"], bundle["info"]
    row = extract(observation)
    values = dict(zip(FEATURES, row))
    X = np.array([[values[f] for f in info["features"]]])
    proba = model.predict_proba(X)[0]
    classes = list(model.classes_)
    best = int(np.argmax(proba))
    label = classes[best]
    return {
        "label": label, "name": CLASS_NAMES[label],
        "confidence": round(float(proba[best]), 4),
        "confidence_kind": "Model confidence (calibrated)" if info["calibration"]["used"] else "Tree vote share",
        "scores": {c: round(float(p), 4) for c, p in sorted(zip(classes, proba), key=lambda item: -item[1])},
        "risk_score": (score := risk_score(label, 1 - float(dict(zip(classes, proba)).get("normal", 0.0)),
                                           values, info)),
        "risk": risk_level(score),
        "evidence": evidence(values, label, info),
        "evidence_title": ("Unusual details the model weighed, but not enough to flag" if label == "normal"
                           else "Why the model flagged it"),
        "actions": ACTIONS[label],
        "disclaimer": DISCLAIMER,
        "model_version": info["version"],
        "features": {f: round(values[f], 4) for f in FEATURES},
    }


def models_dir() -> Path:
    return BASE_DIR / "ml_models"
