"""
The ML workflow around the pipeline in app/ml: register a dataset build, approve it, train a model
version on it, activate a version, and serve the active model to the API.

    build    -> ml_datasets row, status "pending"      (python -m app.cli ml-build)
    approve  -> status "approved", who and when        (python -m app.cli ml-approve)
    train    -> model_versions row, saved .joblib      (python -m app.cli ml-train)
    activate -> exactly one active version              (python -m app.cli ml-activate N)

Every step is written to the audit log. The Admin panel (Phase 9) will call the same functions.
"""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import BASE_DIR
from app.ml.features import QUIET_VISITOR
from app.models.ml import MLDataset, ModelVersion
from app.services.audit_service import log_action


class MLError(Exception):
    pass


def register_dataset(db: Session, manifest: dict) -> MLDataset:
    dataset = db.scalar(select(MLDataset).where(MLDataset.fingerprint == manifest["fingerprint"]))
    if dataset is None:
        dataset = MLDataset(name=manifest["name"], fingerprint=manifest["fingerprint"], manifest_json=manifest)
        db.add(dataset)
        db.flush()
        log_action(db, "ml.dataset.built", target_type="ml_dataset", target_id=dataset.id,
                   details={"fingerprint": manifest["fingerprint"], "files": {k: v["rows"] for k, v in manifest["files"].items()}})
    db.commit()
    return dataset


def latest_dataset(db: Session) -> MLDataset | None:
    from app.ml.dataset import DatasetError, read_manifest
    try:
        fingerprint = read_manifest()["fingerprint"]
    except DatasetError:
        return None
    return db.scalar(select(MLDataset).where(MLDataset.fingerprint == fingerprint))


def approve_dataset(db: Session, dataset: MLDataset, approver: str) -> MLDataset:
    if dataset.status != "approved":
        dataset.status = "approved"
        dataset.approved_by = approver
        dataset.approved_at = datetime.now(timezone.utc)
        log_action(db, "ml.dataset.approved", target_type="ml_dataset", target_id=dataset.id,
                   details={"approved_by": approver, "fingerprint": dataset.fingerprint})
        db.commit()
    return dataset


def train_version(db: Session, log=print) -> ModelVersion:
    from app.ml.train import train
    dataset = latest_dataset(db)
    if dataset is None:
        raise MLError("No registered dataset matches data/processed. Run: python -m app.cli ml-build")
    if dataset.status != "approved":
        raise MLError("The dataset is not approved yet. Run: python -m app.cli ml-approve")
    next_version = 1 + max(db.scalars(select(ModelVersion.version)).all() or [0])
    info = train(log=log, version=next_version)
    version = ModelVersion(
        version=next_version, dataset_id=dataset.id, params_json=info["params"],
        metrics_json={key: info[key] for key in ("metrics", "hard", "baselines", "calibration", "cv_macro_f1",
                                                 "features", "dropped_features", "environment", "trees", "seconds",
                                                 "kind", "models", "ensemble", "autoencoder", "gb_cv_macro_f1",
                                                 "benchmark") if key in info},
        feature_importance_json=info["importance"], file_path=info["file"], file_sha256=info["file_sha256"])
    db.add(version)
    db.flush()
    log_action(db, "ml.model.trained", target_type="model_version", target_id=version.id,
               details={"version": next_version, "accuracy": info["metrics"]["accuracy"], "macro_f1": info["metrics"]["macro_f1"]})
    if not db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True))):
        _activate(db, version)  # the very first model becomes active straight away
    db.commit()
    return version


def _activate(db: Session, version: ModelVersion) -> None:
    for other in db.scalars(select(ModelVersion).where(ModelVersion.is_active.is_(True))):
        other.is_active = False
    version.is_active = True
    log_action(db, "ml.model.activated", target_type="model_version", target_id=version.id, details={"version": version.version})


def activate(db: Session, number: int) -> ModelVersion:
    version = db.scalar(select(ModelVersion).where(ModelVersion.version == number))
    if version is None:
        raise MLError(f"There is no model version {number}.")
    if not (BASE_DIR / version.file_path).exists():
        raise MLError(f"The model file {version.file_path} is missing. Train again.")
    _activate(db, version)
    db.commit()
    from app.ml.predict import clear_cache
    clear_cache()
    return version


def active_version(db: Session) -> ModelVersion | None:
    return db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))


def active_bundle(db: Session):
    """The loaded active model, or None when no model is trained or the ML packages are missing."""
    version = active_version(db)
    if version is None:
        return None, None
    path = BASE_DIR / version.file_path
    if not path.exists():
        return version, None
    try:
        from app.ml.predict import load
        return version, load(path)
    except ImportError:
        return version, None


def model_view(db: Session, include_versions: bool = False) -> dict:
    version, bundle = active_bundle(db)
    if version is None:
        return {"ready": False, "reason": "no_model"}
    if bundle is None:
        return {"ready": False, "reason": "file_missing", "version": version.version}
    info = bundle["info"]
    dataset = version.dataset.manifest_json
    from app.ml.features import FAMILY, LABELS
    from app.ml.predict import CLASS_NAMES
    view = {
        "ready": True, "version": version.version, "trained_at": version.trained_at,
        "metrics": info["metrics"], "hard": info["hard"], "baselines": info["baselines"],
        "calibration": info["calibration"], "cv_macro_f1": info["cv_macro_f1"], "params": info["params"],
        "features": info["features"], "dropped_features": info["dropped_features"],
        "importance": [{**item, "label": LABELS[item["feature"]], "family": FAMILY[item["feature"]]} for item in info["importance"]],
        "classes": [c for c in CLASS_NAMES if c != "unknown"], "class_names": CLASS_NAMES,
        "environment": info["environment"], "trees": info["trees"],
        "kind": info.get("kind", "random_forest"),
        "models": info.get("models"), "ensemble": info.get("ensemble"), "deep": info.get("deep"),
        "autoencoder": info.get("autoencoder"), "shap": info.get("shap"), "benchmark": info.get("benchmark"),
        "gb_params": info.get("gb_params"), "gb_cv_macro_f1": info.get("gb_cv_macro_f1"),
        "dataset": {"name": dataset["name"], "fingerprint": dataset["fingerprint"], "files": dataset["files"],
                    "sources": dataset["sources"], "attack_payloads": dataset["attack_payloads"], "notes": dataset["notes"],
                    "approved_by": version.dataset.approved_by, "approved_at": version.dataset.approved_at},
    }
    if include_versions:
        view["versions"] = [{"version": v.version, "trained_at": v.trained_at, "is_active": v.is_active,
                             "accuracy": v.metrics_json["metrics"]["accuracy"], "macro_f1": v.metrics_json["metrics"]["macro_f1"],
                             "hard_detection": v.metrics_json["hard"]["attack_detection_rate"]}
                            for v in db.scalars(select(ModelVersion).order_by(ModelVersion.version.desc()))]
    return view


# Behaviour presets for the "Analyze" box: the payload is typed by the user, the context is chosen.
PRESETS = {
    "visitor": {"label": "A normal visitor", **QUIET_VISITOR},
    "failed_logins": {"label": "This IP failed 60 logins in the last minute",
                      "source": {"rps": 1.5, "failed_logins": 60, "distinct_usernames": 2, "distinct_endpoints": 1, "error_share": 0.95},
                      "target": {"rps": 3.0, "distinct_ips": 40, "avg_per_ip": 0.75}},
    "flood": {"label": "The site gets 1,200 requests a second from 1,500 IPs",
              "source": {"rps": 0.8, "failed_logins": 0, "distinct_usernames": 0, "distinct_endpoints": 1, "error_share": 0.2},
              "target": {"rps": 1200.0, "distinct_ips": 1500, "avg_per_ip": 8.0}},
    "flash_sale": {"label": "A flash sale: 900 customers browsing at once",
                   "source": {"rps": 0.3, "failed_logins": 0, "distinct_usernames": 1, "distinct_endpoints": 6, "error_share": 0.05},
                   "target": {"rps": 135.0, "distinct_ips": 900, "avg_per_ip": 1.5}},
}


def analyze(db: Session, payload: str, preset: str) -> dict:
    version, bundle = active_bundle(db)
    if bundle is None:
        raise MLError("No trained model is available yet. Run train-model.bat on the server.")
    from app.ml.predict import predict
    context = PRESETS.get(preset, PRESETS["visitor"])
    result = predict(bundle, {"payload": payload, "source": context["source"], "target": context["target"]})
    result["context"] = {"preset": preset if preset in PRESETS else "visitor", "label": context["label"]}
    return result
