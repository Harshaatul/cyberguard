"""
Train, evaluate and save the AI models: Random Forest, Gradient Boosting, LSTM, Transformer,
Autoencoder and their ensemble (report section 3.2.4), plus the NSL-KDD benchmark.

    python -m app.cli ml-train      (or train-model.bat)

The Random Forest steps below are unchanged from Phase 5; the other models are described in
deep.py (neural networks) and ensemble.py (how the votes are combined).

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
from app.ml import deep, ensemble, explain, nslkdd, rules
from app.ml.dataset import group_key, read_manifest, read_split, row_to_observation, sha256_bytes
from app.ml.features import FEATURES, QUIET_VISITOR, extract
from app.simulations.traffic import CLASSES

MODELS_DIR = BASE_DIR / "ml_models"
SEED = 42
GRID = {"max_depth": [None, 16], "min_samples_leaf": [1, 3]}
GB_GRID = {"learning_rate": [0.05, 0.1], "max_leaf_nodes": [15, 31]}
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


def _sample_weights(y: np.ndarray) -> np.ndarray:
    """Balanced class weights for the neural networks (the same idea as class_weight='balanced')."""
    labels, counts = np.unique(y, return_counts=True)
    weight = {label: len(y) / (len(labels) * count) for label, count in zip(labels, counts)}
    return np.array([weight[label] for label in y], dtype=np.float32)


def _evaluate(name: str, bundle: dict, data: dict, y_true: np.ndarray, classes: list[str],
              weights: dict | None = None) -> tuple[np.ndarray, np.ndarray]:
    """Predicted labels and probabilities for one component (or the ensemble) on prepared data."""
    probas = ensemble.component_probas(bundle, data)
    proba = ensemble.combine(weights, probas) if name == "ensemble" else probas[name]
    if name == "ensemble":
        labels = np.array(ensemble.decide(classes, proba, ensemble.anomaly_scores(bundle, data)))
    else:
        labels = np.array([classes[i] for i in proba.argmax(axis=1)])
    return labels, proba


def train(log=print, version: int | None = None) -> dict:
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import log_loss, roc_auc_score

    started = time.time()
    manifest = read_manifest()
    train_rows, test_rows, hard_rows = read_split("train"), read_split("test"), read_split("hard")
    X_train, y_train, train_obs = _matrix(train_rows)
    X_test, y_test, test_obs = _matrix(test_rows)
    X_hard, y_hard, hard_obs = _matrix(hard_rows)
    quiet_obs = [{**o, "source": QUIET_VISITOR["source"], "target": QUIET_VISITOR["target"]} for o in hard_obs]
    groups = _groups(train_rows)
    folds = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(X_train, y_train, groups))
    classes = sorted(CLASSES)
    log(f"  rows: train {len(y_train)}, test {len(y_test)}, hard {len(y_hard)}; {len(FEATURES)} features")

    # ------------------------------------------------------------------ 1. Random Forest
    log("[1/6] Random Forest")
    base = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=SEED, n_jobs=-1)
    search = GridSearchCV(base, GRID, scoring="f1_macro", cv=folds, n_jobs=1)
    search.fit(X_train, y_train)
    params = {**search.best_params_, "n_estimators": 300, "class_weight": "balanced", "random_state": SEED}
    log(f"  best params {search.best_params_} (cross-validated macro F1 {search.best_score_:.4f})")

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
    Xtr = X_train[:, keep]

    proba_plain = cross_val_predict(RandomForestClassifier(**params, n_jobs=-1), Xtr, y_train, cv=folds,
                                    method="predict_proba")
    calibrated = CalibratedClassifierCV(RandomForestClassifier(**params, n_jobs=-1), method="sigmoid", cv=3)
    proba_cal = cross_val_predict(calibrated, Xtr, y_train, cv=folds, method="predict_proba")
    brier_plain, brier_cal = brier(y_train, proba_plain, classes), brier(y_train, proba_cal, classes)
    use_calibration = brier_cal < brier_plain
    log(f"  Brier score: vote share {brier_plain:.4f}, calibrated {brier_cal:.4f} -> "
        f"{'calibrated' if use_calibration else 'vote share'}")

    def make_rf():
        return (CalibratedClassifierCV(RandomForestClassifier(**params, n_jobs=-1), method="sigmoid", cv=3)
                if use_calibration else RandomForestClassifier(**params, n_jobs=-1))

    # ------------------------------------------------------------------ 2. Gradient Boosting
    log("[2/6] Gradient Boosting")
    gb_search = GridSearchCV(
        HistGradientBoostingClassifier(max_iter=300, class_weight="balanced", random_state=SEED, early_stopping=False),
        GB_GRID, scoring="f1_macro", cv=folds, n_jobs=1)
    gb_search.fit(Xtr, y_train)
    gb_params = {**gb_search.best_params_, "max_iter": 300, "class_weight": "balanced", "random_state": SEED,
                 "early_stopping": False}
    log(f"  best params {gb_search.best_params_} (cross-validated macro F1 {gb_search.best_score_:.4f})")

    # ------------------------------------------------------------------ validation split for the deep models
    # The first cross-validation fold: grouped, so no payload family is on both sides.
    tr_idx, val_idx = folds[0]
    beh_scaler = deep.Scaler.fit(deep.behaviour_matrix(X_train[tr_idx]))
    normal_tr = tr_idx[y_train[tr_idx] == "normal"]
    normal_val = val_idx[y_train[val_idx] == "normal"]
    ae_scaler = deep.Scaler.fit(X_train[normal_tr])
    text_train = deep.encode_text([r["payload"] for r in train_rows])
    beh_train = beh_scaler.transform(deep.behaviour_matrix(X_train))
    y_index = np.array([classes.index(label) for label in y_train])
    weights_train = _sample_weights(y_train[tr_idx])

    # ------------------------------------------------------------------ 3-4. LSTM and Transformer
    log("[3/6] LSTM (bidirectional, characters + behaviour)")
    lstm, lstm_info = deep.fit_sequence_model(
        "lstm", text_train[tr_idx], beh_train[tr_idx], y_index[tr_idx], text_train[val_idx], beh_train[val_idx],
        y_index[val_idx], weights_train, len(classes), log)
    log("[4/6] Transformer (self-attention, characters + behaviour)")
    transformer, transformer_info = deep.fit_sequence_model(
        "transformer", text_train[tr_idx], beh_train[tr_idx], y_index[tr_idx], text_train[val_idx],
        beh_train[val_idx], y_index[val_idx], weights_train, len(classes), log)

    # ------------------------------------------------------------------ 5. Autoencoder
    log("[5/6] Autoencoder (trained on normal traffic only)")
    autoencoder, ae_info = deep.fit_autoencoder(ae_scaler.transform(X_train[normal_tr]),
                                                ae_scaler.transform(X_train[normal_val]), log)

    # ------------------------------------------------------------------ 6. Ensemble weights
    log("[6/6] Ensemble weights (validation set)")
    rf_val = make_rf().fit(Xtr[tr_idx], y_train[tr_idx]).predict_proba(Xtr[val_idx])
    gb_val = HistGradientBoostingClassifier(**gb_params).fit(Xtr[tr_idx], y_train[tr_idx]).predict_proba(Xtr[val_idx])
    val_probas = {"rf": rf_val, "gb": gb_val,
                  "lstm": deep.predict_proba(lstm, text_train[val_idx], beh_train[val_idx]),
                  "transformer": deep.predict_proba(transformer, text_train[val_idx], beh_train[val_idx])}
    weighting = ensemble.choose_weights(y_train[val_idx], val_probas, classes)
    weighting["validation_log_loss_each"] = {
        name: round(float(log_loss(y_train[val_idx], p, labels=classes)), 5) for name, p in val_probas.items()}
    log(f"  weights {weighting['weights']} (validation log loss {weighting['validation_log_loss']})")

    # Final tree models on the whole training set (the deep models keep their validation-checked weights).
    final_rf = make_rf().fit(Xtr, y_train)
    forest = final_rf.calibrated_classifiers_[0].estimator if use_calibration else final_rf
    final_gb = HistGradientBoostingClassifier(**gb_params).fit(Xtr, y_train)

    normal = X_train[y_train == "normal"]
    normal_ranges = {f: {"p5": round(float(np.percentile(normal[:, i], 5)), 3),
                         "p50": round(float(np.percentile(normal[:, i], 50)), 3),
                         "p95": round(float(np.percentile(normal[:, i], 95)), 3)} for i, f in enumerate(FEATURES)}
    info = {"version": version, "features": used, "classes": classes, "autoencoder": ae_info,
            "normal_ranges": normal_ranges, "calibration": {"used": use_calibration}}
    bundle = {"kind": "ensemble", "info": info, "rf": final_rf, "forest": forest, "gb": final_gb,
              "weights": weighting["weights"], "beh_scaler": beh_scaler.to_dict(), "ae_scaler": ae_scaler.to_dict(),
              "deep": {"lstm": lstm, "transformer": transformer, "autoencoder": autoencoder}}

    # ------------------------------------------------------------------ evaluation: test set used once
    log("Evaluating every model on the test set, the hard set and the text-only check...")
    data = {name: ensemble.inputs(bundle, obs) for name, obs in
            (("test", test_obs), ("hard", hard_obs), ("quiet", quiet_obs))}
    models = {}
    for name in (*ensemble.COMPONENTS, "ensemble"):
        pred_test, proba_test = _evaluate(name, bundle, data["test"], y_test, classes, weighting["weights"])
        pred_hard, _ = _evaluate(name, bundle, data["hard"], y_hard, classes, weighting["weights"])
        pred_quiet, _ = _evaluate(name, bundle, data["quiet"], y_hard, classes, weighting["weights"])
        result = scores(y_test, pred_test)
        result["brier_test"] = round(brier(y_test, proba_test, classes), 4)
        result["hard"] = {**hard_scores(hard_rows, pred_hard), "text_only": hard_scores(hard_rows, pred_quiet)}
        result["unknown_flags"] = int(np.sum(pred_test == "unknown"))
        models[name] = result
        log(f"  {ensemble.COMPONENT_NAMES[name]:<18} accuracy {result['accuracy']:.4f}  macro F1 {result['macro_f1']:.4f}"
            f"  hard detection {result['hard']['attack_detection_rate']:.4f}"
            f"  text-only {result['hard']['text_only']['attack_detection_rate']:.4f}")

    errors_test = ensemble.anomaly_scores(bundle, data["test"])
    is_attack = (y_test != "normal").astype(int)
    ae_flags = errors_test > 1.0
    ae_eval = {"roc_auc": round(float(roc_auc_score(is_attack, errors_test)), 4),
               "detection_rate": round(float(ae_flags[is_attack == 1].mean()), 4),
               "false_alarm_rate": round(float(ae_flags[is_attack == 0].mean()), 4)}
    log(f"  Autoencoder (attack vs normal): ROC-AUC {ae_eval['roc_auc']}, detection {ae_eval['detection_rate']}, "
        f"false alarms {ae_eval['false_alarm_rate']}")

    rules_test = np.array([rules.predict_one(row_to_observation(r)) for r in test_rows])
    rules_hard = np.array([rules.predict_one(o) for o in hard_obs])
    dummy = DummyClassifier(strategy="most_frequent").fit(Xtr, y_train)
    baselines = {
        "rules": {**scores(y_test, rules_test), "hard": hard_scores(hard_rows, rules_hard)},
        "dummy": {k: v for k, v in scores(y_test, dummy.predict(data["test"]["X_used"])).items() if k != "per_class"},
    }

    importance = permutation_importance(final_rf, data["test"]["X_used"], y_test, scoring="f1_macro", n_repeats=5,
                                        random_state=SEED, n_jobs=1)
    global_importance = sorted(({"feature": f, "importance": round(float(m), 5), "std": round(float(s), 5)}
                                for f, m, s in zip(used, importance.importances_mean, importance.importances_std)),
                               key=lambda item: -item["importance"])
    shap_global = explain.global_shap(forest, data["test"]["X_used"], used, classes, log)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    if version is None:
        version = 1 + max([int(p.name[1:]) for p in MODELS_DIR.glob("v*") if p.name[1:].isdigit()] +
                          [int(p.stem.split("_v")[-1]) for p in MODELS_DIR.glob("rf_v*.joblib")] or [0])
    folder = MODELS_DIR / f"v{version}"
    import keras
    import tensorflow as tf
    info.update({
        "version": version, "kind": "ensemble", "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "params": params, "gb_params": {k: v for k, v in gb_params.items()}, "cv_macro_f1": round(float(search.best_score_), 4),
        "gb_cv_macro_f1": round(float(gb_search.best_score_), 4), "dropped_features": dropped,
        "calibration": {"used": use_calibration, "method": "sigmoid" if use_calibration else None,
                        "brier_vote_share": round(brier_plain, 4), "brier_calibrated": round(brier_cal, 4)},
        "metrics": models["ensemble"], "hard": models["ensemble"]["hard"], "models": models,
        "ensemble": weighting, "deep": {"lstm": lstm_info, "transformer": transformer_info,
                                        "max_len": deep.MAX_LEN, "behaviour": deep.BEHAVIOUR},
        "autoencoder": {**ae_info, "evaluation": ae_eval},
        "baselines": baselines, "importance": global_importance, "shap": shap_global,
        "class_means": {c: {f: round(float(X_train[y_train == c][:, i].mean()), 3) for i, f in enumerate(FEATURES)}
                        for c in CLASSES},
        "dataset": {"name": manifest["name"], "fingerprint": manifest["fingerprint"], "files": manifest["files"]},
        "environment": {"sklearn": sklearn.__version__, "numpy": np.__version__, "tensorflow": tf.__version__,
                        "keras": keras.__version__, "python": platform.python_version()},
        "trees": len(forest.estimators_), "validation_rows": int(len(val_idx)),
    })
    info["benchmark"] = nslkdd.run(log) if nslkdd.available() else {"available": False}
    info["seconds"] = round(time.time() - started, 1)
    ensemble.save(folder, bundle)
    info["file"] = str(folder.relative_to(BASE_DIR)).replace("\\", "/")
    info["file_sha256"] = ensemble.folder_sha256(folder)
    log(f"  rules baseline: accuracy {baselines['rules']['accuracy']}, macro F1 {baselines['rules']['macro_f1']}")
    log(f"  saved {info['file']} in {info['seconds']} s")
    return info


def load_bundle(path: Path) -> dict:
    return joblib.load(path)
