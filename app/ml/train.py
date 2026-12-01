"""
Train, evaluate and save the Random Forest.

    python scripts/train_model.py      (or train-model.bat)

Steps (blueprint section 8):
  Preprocess   features.extract() on every row. Random Forests need no scaling, so nothing is ever
               fitted on the test set.
  Tune         max_depth and min_samples_leaf, chosen by 5-fold cross-validation on the TRAINING set
               only. Folds are grouped: copies of one payload never sit on both sides of a fold.
  Select       permutation importance on each validation fold; features that never help are dropped
               (the list and the reason are saved).
  Calibrate    the forest's vote share is not a probability. We compare the Brier score of plain vote
               shares and of a sigmoid-calibrated forest on out-of-fold predictions, and keep the better.
  Evaluate     the test set is used ONCE, at the end, together with the hard set and two baselines
               (the hand-written rules and a dummy that always guesses the most common class).
  Persist      joblib saves the model with its feature names, classes, scikit-learn version, metrics
               and the "normal range" of every feature (used to explain predictions).
"""

import platform
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold, cross_val_predict

from app.config import BASE_DIR
from app.ml import rules
from app.ml.dataset import group_key, read_manifest, read_split, row_to_observation, sha256_bytes
from app.ml.features import FEATURES, QUIET_VISITOR, extract
from app.simulations.traffic import CLASSES

MODELS_DIR = BASE_DIR / "ml_models"
SEED = 42
GRID = {"max_depth": [None, 16], "min_samples_leaf": [1, 3]}
MIN_IMPORTANCE = 0.0005  # a feature must improve macro F1 by at least this much in some fold to stay


def _matrix(rows: list[dict]) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    observations = [row_to_observation(r) for r in rows]
    X = np.array([extract(o) for o in observations], dtype=float)
    y = np.array([r["label"] for r in rows])
    return X, y, observations


def _groups(rows: list[dict]) -> np.ndarray:
    """Rows built from the same attack payload (or near-copies) form one group."""
    return np.array([f"{r['label']}:{group_key(r['payload'])}" if r["label"] in ("sqli", "xss") else f"row{i}"
                     for i, r in enumerate(rows)])


def brier(y_true: np.ndarray, proba: np.ndarray, classes: list[str]) -> float:
    onehot = np.array([[1.0 if label == c else 0.0 for c in classes] for label in y_true])
    return float(np.mean(np.sum((proba - onehot) ** 2, axis=1)))


def scores(y_true, y_pred) -> dict:
    precision, recall, f1, support = precision_recall_fscore_support(y_true, y_pred, labels=CLASSES, zero_division=0)
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_precision": round(float(np.mean(precision)), 4),
        "macro_recall": round(float(np.mean(recall)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, labels=CLASSES, average="macro", zero_division=0)), 4),
        "per_class": {c: {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f), 4),
                          "support": int(s)} for c, p, r, f, s in zip(CLASSES, precision, recall, f1, support)},
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=CLASSES).tolist(),
    }


def hard_scores(rows: list[dict], y_pred) -> dict:
    """On the hard set: how many attacks were caught, per subset, and how many tricky benign inputs were flagged."""
    out = {}
    for subset in sorted({r["subset"] for r in rows}):
        idx = [i for i, r in enumerate(rows) if r["subset"] == subset]
        right = sum(y_pred[i] == rows[i]["label"] for i in idx)
        out[subset] = {"rows": len(idx), "correct": int(right), "rate": round(right / len(idx), 4)}
    for label in sorted({r["label"] for r in rows}):
        idx = [i for i, r in enumerate(rows) if r["label"] == label]
        right = sum(y_pred[i] == label for i in idx)
        out[f"class:{label}"] = {"rows": len(idx), "correct": int(right), "rate": round(right / len(idx), 4)}
    attacks = [i for i, r in enumerate(rows) if r["label"] != "normal"]
    benign = [i for i, r in enumerate(rows) if r["label"] == "normal"]
    out["attack_detection_rate"] = round(sum(y_pred[i] == rows[i]["label"] for i in attacks) / len(attacks), 4)
    out["any_alert_rate"] = round(sum(y_pred[i] != "normal" for i in attacks) / len(attacks), 4)
    out["false_alarm_rate"] = round(sum(y_pred[i] != "normal" for i in benign) / len(benign), 4)
    out["accuracy"] = round(float(np.mean([y_pred[i] == r["label"] for i, r in enumerate(rows)])), 4)
    return out


def train(log=print, version: int | None = None) -> dict:
    started = time.time()
    manifest = read_manifest()
    train_rows, test_rows, hard_rows = read_split("train"), read_split("test"), read_split("hard")
    X_train, y_train, _ = _matrix(train_rows)
    X_test, y_test, _ = _matrix(test_rows)
    X_hard, y_hard, hard_obs = _matrix(hard_rows)
    groups = _groups(train_rows)
    folds = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(X_train, y_train, groups))
    log(f"  rows: train {len(y_train)}, test {len(y_test)}, hard {len(y_hard)}; {len(FEATURES)} features")

    # --- tune on the training set only
    base = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=SEED, n_jobs=-1)
    search = GridSearchCV(base, GRID, scoring="f1_macro", cv=folds, n_jobs=1)
    search.fit(X_train, y_train)
    params = {**search.best_params_, "n_estimators": 300, "class_weight": "balanced", "random_state": SEED}
    log(f"  best params {search.best_params_} (cross-validated macro F1 {search.best_score_:.4f})")

    # --- feature selection: permutation importance on every validation fold
    fold_importance = []
    for train_idx, val_idx in folds:
        model = RandomForestClassifier(**params, n_jobs=-1).fit(X_train[train_idx], y_train[train_idx])
        result = permutation_importance(model, X_train[val_idx], y_train[val_idx], scoring="f1_macro",
                                        n_repeats=3, random_state=SEED, n_jobs=1)
        fold_importance.append(result.importances_mean)
    fold_importance = np.array(fold_importance)
    keep = [i for i in range(len(FEATURES)) if fold_importance[:, i].max() >= MIN_IMPORTANCE]
    dropped = [{"feature": FEATURES[i], "max_fold_importance": round(float(fold_importance[:, i].max()), 5),
                "reason": "never improved macro F1 by 0.0005 or more in any cross-validation fold"}
               for i in range(len(FEATURES)) if i not in keep]
    used = [FEATURES[i] for i in keep]
    log(f"  kept {len(used)} features, dropped {[d['feature'] for d in dropped] or 'none'}")
    Xtr, Xte, Xha = X_train[:, keep], X_test[:, keep], X_hard[:, keep]

    # --- calibration decision, on out-of-fold predictions (training data only)
    plain = RandomForestClassifier(**params, n_jobs=-1)
    folds_kept = folds
    proba_plain = cross_val_predict(plain, Xtr, y_train, cv=folds_kept, method="predict_proba")
    calibrated = CalibratedClassifierCV(RandomForestClassifier(**params, n_jobs=-1), method="sigmoid", cv=3)
    proba_cal = cross_val_predict(calibrated, Xtr, y_train, cv=folds_kept, method="predict_proba")
    classes_sorted = sorted(CLASSES)
    brier_plain, brier_cal = brier(y_train, proba_plain, classes_sorted), brier(y_train, proba_cal, classes_sorted)
    use_calibration = brier_cal < brier_plain
    log(f"  Brier score (lower is better): vote share {brier_plain:.4f}, calibrated {brier_cal:.4f}"
        f" -> {'calibrated' if use_calibration else 'vote share'}")

    final = (CalibratedClassifierCV(RandomForestClassifier(**params, n_jobs=-1), method="sigmoid", cv=3)
             if use_calibration else RandomForestClassifier(**params, n_jobs=-1))
    final.fit(Xtr, y_train)
    forest = final.calibrated_classifiers_[0].estimator if use_calibration else final

    # --- the test set, used once
    pred_test = final.predict(Xte)
    pred_hard = final.predict(Xha)
    # Text-only check: the same hard-set payloads, sent by a quiet, ordinary visitor. This shows how
    # much the model can tell from the text alone, without help from suspicious behaviour.
    quiet = [{**o, "source": QUIET_VISITOR["source"], "target": QUIET_VISITOR["target"]} for o in hard_obs]
    pred_quiet = final.predict(np.array([extract(o) for o in quiet])[:, keep])
    metrics = scores(y_test, pred_test)
    metrics["brier_test"] = round(brier(y_test, final.predict_proba(Xte), list(final.classes_)), 4)

    rules_test = np.array([rules.predict_one(row_to_observation(r)) for r in test_rows])
    rules_hard = np.array([rules.predict_one(o) for o in hard_obs])
    dummy = DummyClassifier(strategy="most_frequent").fit(Xtr, y_train)
    baselines = {
        "rules": {**{k: v for k, v in scores(y_test, rules_test).items()}, "hard": hard_scores(hard_rows, rules_hard)},
        "dummy": {k: v for k, v in scores(y_test, dummy.predict(Xte)).items() if k != "per_class"},
    }

    importance = permutation_importance(final, Xte, y_test, scoring="f1_macro", n_repeats=5, random_state=SEED, n_jobs=1)
    global_importance = sorted(({"feature": f, "importance": round(float(m), 5), "std": round(float(s), 5)}
                                for f, m, s in zip(used, importance.importances_mean, importance.importances_std)),
                               key=lambda item: -item["importance"])

    normal = X_train[y_train == "normal"]
    normal_ranges = {f: {"p5": round(float(np.percentile(normal[:, i], 5)), 3),
                         "p50": round(float(np.percentile(normal[:, i], 50)), 3),
                         "p95": round(float(np.percentile(normal[:, i], 95)), 3)} for i, f in enumerate(FEATURES)}
    class_means = {c: {f: round(float(X_train[y_train == c][:, i].mean()), 3) for i, f in enumerate(FEATURES)}
                   for c in CLASSES}

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    if version is None:
        version = 1 + max([int(p.stem.split("_v")[-1]) for p in MODELS_DIR.glob("rf_v*.joblib")] or [0])
    path = MODELS_DIR / f"rf_v{version}.joblib"
    info = {
        "version": version, "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "params": params, "cv_macro_f1": round(float(search.best_score_), 4),
        "features": used, "dropped_features": dropped, "classes": list(final.classes_),
        "calibration": {"used": use_calibration, "method": "sigmoid" if use_calibration else None,
                        "brier_vote_share": round(brier_plain, 4), "brier_calibrated": round(brier_cal, 4)},
        "metrics": metrics, "hard": {**hard_scores(hard_rows, pred_hard), "text_only": hard_scores(hard_rows, pred_quiet)},
        "baselines": baselines,
        "importance": global_importance, "normal_ranges": normal_ranges, "class_means": class_means,
        "dataset": {"name": manifest["name"], "fingerprint": manifest["fingerprint"], "files": manifest["files"]},
        "environment": {"sklearn": sklearn.__version__, "numpy": np.__version__, "python": platform.python_version()},
        "trees": len(forest.estimators_), "seconds": round(time.time() - started, 1),
    }
    joblib.dump({"model": final, "info": info}, path, compress=3)
    info["file"] = str(path.relative_to(BASE_DIR)).replace("\\", "/")
    info["file_sha256"] = sha256_bytes(path.read_bytes())
    log(f"  test: accuracy {metrics['accuracy']}, macro F1 {metrics['macro_f1']}; "
        f"hard: detection {info['hard']['attack_detection_rate']}, false alarms {info['hard']['false_alarm_rate']}, "
        f"text-only detection {info['hard']['text_only']['attack_detection_rate']}")
    log(f"  rules baseline: accuracy {baselines['rules']['accuracy']}, macro F1 {baselines['rules']['macro_f1']}")
    log(f"  saved {info['file']} in {info['seconds']} s")
    return info


def load_bundle(path: Path) -> dict:
    return joblib.load(path)
