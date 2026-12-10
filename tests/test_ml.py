"""
AI Threat Intelligence (Phase 5): features, dataset helpers, the simulator, the rules baseline,
the model registry, the API and the page.

Most tests use a tiny model trained right here in a second, so they run without the real dataset.
The last test checks the real model in ml_models/ and is skipped until train-model.bat has run.
"""

import random

import numpy as np
import pytest
from sqlalchemy import select

from app.ml import dataset, rules
from app.ml.features import FEATURES, QUIET_VISITOR, extract, payload_features
from app.models.ml import MLDataset, ModelVersion
from app.services import ml_service
from app.simulations.traffic import CLASSES, TRICKY_BENIGN, Vocabulary, observation
from tests.conftest import complete_onboarding, csrf_headers, register

SQLI = ["' OR 1=1--", "1' UNION SELECT username, password FROM users--", "admin'--", "1 AND SLEEP(5)#",
        "' OR 'a'='a", "1; DROP TABLE users--", "' UNION SELECT NULL,NULL--", "1' AND 1=CONVERT(int,@@version)--"]
XSS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
       "<a href=javascript:alert(1)>x</a>", "<body onload=alert('x')>", "<iframe src=javascript:alert(1)>"]


def feature(name: str, payload: str) -> float:
    return payload_features(payload)[FEATURES.index(name)]


# ---------------------------------------------------------------- features

def test_features_count_attack_signals():
    assert len(extract({"payload": "hello", **QUIET_VISITOR})) == len(FEATURES)
    assert feature("sql_keywords", "' OR 1=1 UNION SELECT--") >= 2
    assert feature("comment_sequences", "admin'--") == 1
    assert feature("script_tags", "<script>alert(1)</script>") == 2
    assert feature("event_handlers", "<img src=x onerror=alert(1)>") == 1
    assert feature("javascript_scheme", "javascript:alert(1)") == 1


def test_harmless_text_has_no_attack_signals():
    for text in ("O'Brien", "blue usb hub", "select a size"):
        assert feature("script_tags", text) == 0
        assert feature("event_handlers", text) == 0
    assert feature("quotes", "O'Brien") == 1
    assert feature("length", "") == 0


def test_very_long_input_is_cut_but_counted():
    huge = "a" * 50_000
    assert feature("length", huge) == 50_000  # the real length is kept as a feature
    assert len(payload_features(huge)) == 11   # and the analysis itself stays bounded


# ---------------------------------------------------------------- dataset helpers

def test_group_key_joins_near_copies():
    assert dataset.group_key("<img src=x onerror=alert(1)>") == dataset.group_key("<IMG src=x onload=alert(2)>")
    assert dataset.group_key("' UNION SELECT 1,2,3--") == dataset.group_key("' union select 1,2,3,4,5--")
    assert dataset.group_key("' OR 1=1--") != dataset.group_key("<script>alert(1)</script>")


def test_split_never_puts_one_group_in_both_halves():
    payloads = SQLI + XSS + [p.upper() for p in SQLI]
    train, test = dataset.split_by_group(dataset.dedupe(payloads), random.Random(7), test_share=0.3)
    assert train and test
    assert not set(train) & set(test)
    assert dataset.split_by_group(payloads, random.Random(7), 0.3) == dataset.split_by_group(payloads, random.Random(7), 0.3)


def test_dedupe_ignores_case_spaces_and_url_encoding():
    assert dataset.dedupe(["' OR 1=1--", "'  or 1=1--", "%27%20OR%201%3D1--", "admin'--"]) == ["' OR 1=1--", "admin'--"]


def test_changed_raw_file_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(dataset, "RAW_DIR", tmp_path)
    spec = dataset.json.loads(dataset.SOURCES_FILE.read_text(encoding="utf-8"))["sources"]
    (tmp_path / spec[0]["file"]).write_text("not the real file")
    with pytest.raises(dataset.DatasetError):
        dataset.load_sources(download=False, log=lambda *_: None)


def test_every_source_is_pinned_and_licensed():
    spec = dataset.json.loads(dataset.SOURCES_FILE.read_text(encoding="utf-8"))["sources"]
    assert len(spec) >= 10
    for item in spec:
        assert item["url"].startswith("https://raw.githubusercontent.com/")
        assert len(item["sha256"]) == 64
        assert item["licence"] and item["role"] in ("train", "hard", "vocabulary", "benchmark")


# ---------------------------------------------------------------- simulator and rules

def test_simulator_is_repeatable_and_behaves_like_each_class():
    vocab = Vocabulary()
    a = [observation(c, random.Random(1), vocab) for c in CLASSES if c not in ("sqli", "xss")]
    b = [observation(c, random.Random(1), vocab) for c in CLASSES if c not in ("sqli", "xss")]
    assert a == b
    rng = random.Random(5)
    brute = [observation("brute_force", rng, vocab)["source"]["failed_logins"] for _ in range(200)]
    normal = [observation("normal", rng, vocab)["source"]["failed_logins"] for _ in range(200)]
    flood = [observation("ddos", rng, vocab)["target"]["rps"] for _ in range(200)]
    quiet = [observation("normal", rng, vocab)["target"]["rps"] for _ in range(200)]
    assert np.median(brute) > 5 * max(np.median(normal), 1)
    assert np.median(flood) > 5 * np.median(quiet)


def test_manual_attacks_look_like_a_quiet_visitor():
    vocab, rng = Vocabulary(), random.Random(3)
    manual = observation("sqli", rng, vocab, payload="' OR 1=1--", manual=True)
    assert manual["source"]["failed_logins"] <= 2 and manual["source"]["rps"] < 5


def test_rules_baseline():
    assert rules.predict_one({"payload": "' OR 1=1--", **QUIET_VISITOR}) == "sqli"
    assert rules.predict_one({"payload": "<script>alert(1)</script>", **QUIET_VISITOR}) == "xss"
    assert rules.predict_one({"payload": "blue usb hub", **QUIET_VISITOR}) == "normal"


# ---------------------------------------------------------------- a tiny model for the API tests

def tiny_bundle() -> dict:
    """A small forest trained on simulator data in about a second. Test use only."""
    from sklearn.ensemble import RandomForestClassifier

    vocab, rng = Vocabulary(), random.Random(11)
    obs, labels = [], []
    for _ in range(60):
        for label in ("normal", "brute_force", "ddos"):
            obs.append(observation(label, rng, vocab)); labels.append(label)
        obs.append(observation("sqli", rng, vocab, payload=rng.choice(SQLI), manual=rng.random() < 0.5)); labels.append("sqli")
        obs.append(observation("xss", rng, vocab, payload=rng.choice(XSS))); labels.append("xss")
    X, y = np.array([extract(o) for o in obs]), np.array(labels)
    model = RandomForestClassifier(n_estimators=25, random_state=0).fit(X, y)
    normal = X[y == "normal"]
    ranges = {f: {"p5": float(np.percentile(normal[:, i], 5)), "p50": float(np.percentile(normal[:, i], 50)),
                  "p95": float(np.percentile(normal[:, i], 95))} for i, f in enumerate(FEATURES)}
    metrics = {"accuracy": 1.0, "macro_f1": 1.0, "per_class": {}}
    hard = {"attack_detection_rate": 1.0, "false_alarm_rate": 0.0, "subsets": {}, "text_only": {"attack_detection_rate": 1.0}}
    info = {"version": 1, "features": list(FEATURES), "dropped_features": [], "classes": list(model.classes_),
            "calibration": {"used": False}, "normal_ranges": ranges, "metrics": metrics, "hard": hard,
            "baselines": {}, "cv_macro_f1": 1.0, "params": {"n_estimators": 25}, "environment": {}, "trees": 25,
            "importance": [{"feature": f, "importance": float(v), "std": 0.0}
                           for f, v in zip(FEATURES, model.feature_importances_)]}
    return {"model": model, "info": info}


@pytest.fixture()
def tiny_model(tmp_path, db_session_factory):
    import joblib
    from app.ml.predict import clear_cache

    path = tmp_path / "rf_test.joblib"
    joblib.dump(tiny_bundle(), path)
    manifest = {"name": "test", "fingerprint": "f" * 64, "files": {}, "sources": [], "attack_payloads": {}, "notes": []}
    with db_session_factory() as db:
        data = MLDataset(name="test", fingerprint="f" * 64, manifest_json=manifest, status="approved", approved_by="pytest")
        db.add(data)
        db.flush()
        db.add(ModelVersion(version=1, dataset_id=data.id, params_json={}, metrics_json={
            "metrics": {"accuracy": 1.0, "macro_f1": 1.0}, "hard": {"attack_detection_rate": 1.0}},
            feature_importance_json=[], file_path=str(path), file_sha256="0" * 64, is_active=True))
        db.commit()
    clear_cache()
    yield path
    clear_cache()


def signed_in(client):
    register(client)
    complete_onboarding(client)
    return client


def analyze(client, payload, preset="visitor"):
    return client.post("/api/ml/analyze", json={"payload": payload, "preset": preset}, headers=csrf_headers(client))


# ---------------------------------------------------------------- API and page

def test_model_api_needs_login(client):
    assert client.get("/api/ml/model").status_code == 401
    assert analyze(client, "x").status_code == 401


def test_no_model_yet_is_reported_honestly(client):
    signed_in(client)
    body = client.get("/api/ml/model").json()
    assert body["ready"] is False and body["reason"] == "no_model"
    assert "versions" not in body
    response = analyze(client, "' OR 1=1--")
    assert response.status_code == 503 and "train-model.bat" in response.json()["detail"]


def test_analyze_checks_csrf_and_size(client):
    signed_in(client)
    assert client.post("/api/ml/analyze", json={"payload": "x"}).status_code == 403
    assert analyze(client, "a" * 2001).status_code == 422


def test_analyze_is_rate_limited(client):
    signed_in(client)
    codes = [analyze(client, "x").status_code for _ in range(31)]
    assert codes[-1] == 429 and 429 not in codes[:30]


def test_analyze_with_a_model(client, tiny_model):
    signed_in(client)
    body = client.get("/api/ml/model").json()
    assert body["ready"] is True and body["version"] == 1 and "visitor" in body["presets"]

    result = analyze(client, "<script>alert(1)</script>").json()
    assert result["label"] in CLASSES and result["name"]
    assert abs(sum(result["scores"].values()) - 1) < 1e-3
    assert result["confidence_kind"] == "Tree vote share"  # this tiny model is not calibrated, so it says so
    assert result["disclaimer"] and result["actions"]
    assert result["context"]["preset"] == "visitor"
    for item in result["evidence"]:
        assert "normal" in item["text"] and item["feature"] in FEATURES

    flood = analyze(client, "", preset="flood").json()
    assert flood["label"] == "ddos" and flood["risk"] in ("High", "Critical")
    assert analyze(client, "x", preset="no-such-preset").json()["context"]["preset"] == "visitor"


def test_the_payload_is_measured_not_stored(client, tiny_model, db_session_factory):
    signed_in(client)
    analyze(client, "<script>secret-marker-123</script>")
    from app.database import Base
    with db_session_factory() as db:
        for table in Base.metadata.sorted_tables:  # look through every row of every table
            assert "secret-marker-123" not in str(db.execute(table.select()).all()), table.name


def test_versions_are_for_admins_only(client, tiny_model, db_session_factory):
    from app.models.user import Role, User
    signed_in(client)
    assert "versions" not in client.get("/api/ml/model").json()
    with db_session_factory() as db:
        user = db.scalar(select(User).where(User.username == "defender_07"))
        user.role = Role.ADMIN
        db.commit()
    versions = client.get("/api/ml/model").json()["versions"]
    assert versions[0]["version"] == 1 and versions[0]["is_active"] is True


def test_training_needs_an_approved_dataset(db_session_factory, monkeypatch):
    monkeypatch.setattr(ml_service, "latest_dataset", lambda db: None)
    with db_session_factory() as db, pytest.raises(ml_service.MLError, match="ml-build"):
        ml_service.train_version(db)
    pending = MLDataset(name="x", fingerprint="p" * 64, manifest_json={}, status="pending")
    monkeypatch.setattr(ml_service, "latest_dataset", lambda db: pending)
    with db_session_factory() as db, pytest.raises(ml_service.MLError, match="ml-approve"):
        ml_service.train_version(db)


def test_intel_page(client):
    assert client.get("/intel", follow_redirects=False).status_code in (302, 303, 307)
    signed_in(client)
    page = client.get("/intel")
    assert page.status_code == 200 and "intel.js" in page.text


# ---------------------------------------------------------------- the real model, once trained

def test_real_model_on_clear_examples():
    from app.config import BASE_DIR
    from app.ml.predict import load, predict
    folder = BASE_DIR / "ml_models"
    models = sorted([p for p in folder.glob("v*") if p.is_dir() and p.name[1:].isdigit()],
                    key=lambda p: int(p.name[1:])) or sorted(folder.glob("rf_v*.joblib"))
    if not models:
        pytest.skip("No trained model yet. Run train-model.bat.")
    bundle = load(models[-1])  # the newest: the ensemble folder if there is one
    assert predict(bundle, {"payload": "' OR 1=1--", **QUIET_VISITOR})["label"] == "sqli"
    assert predict(bundle, {"payload": "<script>alert(1)</script>", **QUIET_VISITOR})["label"] == "xss"
    for text in ("O'Brien", "blue usb hub"):
        assert predict(bundle, {"payload": text, **QUIET_VISITOR})["label"] == "normal"
    flood = ml_service.PRESETS["flood"]
    assert predict(bundle, {"payload": "", "source": flood["source"], "target": flood["target"]})["label"] == "ddos"
    assert TRICKY_BENIGN  # the tricky-benign list the hard set is built from is not empty


# ---------------------------------------------------------------- the ensemble (report 3.2.4) and SHAP (3.2.5)

def test_choose_weights_prefers_the_better_model():
    from app.ml import ensemble
    classes = ["a", "b"]
    y = np.array(["a", "b", "a", "b"])
    good = np.array([[0.9, 0.1], [0.1, 0.9], [0.9, 0.1], [0.1, 0.9]])
    bad = np.array([[0.4, 0.6], [0.6, 0.4], [0.4, 0.6], [0.6, 0.4]])
    result = ensemble.choose_weights(y, {"rf": good, "gb": bad}, classes)
    assert result["weights"] == {"rf": 1.0, "gb": 0.0}
    assert abs(sum(result["weights"].values()) - 1) < 1e-9


def test_autoencoder_turns_a_strange_normal_into_unknown():
    from app.ml import ensemble
    proba = np.array([[0.9, 0.1], [0.9, 0.1], [0.2, 0.8]])
    labels = ensemble.decide(["normal", "sqli"], proba, np.array([0.5, 2.0, 5.0]))
    assert labels == ["normal", "unknown", "sqli"]  # only a "normal" answer can become unknown


def test_text_encoding_is_bytes_with_padding():
    from app.ml import deep
    encoded = deep.encode_text(["AB", "x" * 500])
    assert encoded.shape == (2, deep.MAX_LEN)
    assert list(encoded[0][:3]) == [ord("A") + 1, ord("B") + 1, 0]
    assert encoded[1].min() > 0  # long inputs are cut at MAX_LEN, not wrapped


def test_scaler_round_trip():
    from app.ml import deep
    X = np.array([[0.0, 10.0], [3.0, 1000.0], [9.0, 5.0]])
    scaler = deep.Scaler.fit(X)
    again = deep.Scaler.from_dict(scaler.to_dict())
    assert np.allclose(scaler.transform(X), again.transform(X))
    assert abs(float(scaler.transform(X).mean())) < 1e-6


def tiny_ensemble(tmp_path):
    """A complete ensemble (4 classifiers + autoencoder) trained for one epoch: tests the plumbing only."""
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier

    from app.ml import deep, ensemble
    vocab, rng = Vocabulary(), random.Random(5)
    obs, labels = [], []
    for _ in range(25):
        for label in ("normal", "brute_force", "ddos"):
            obs.append(observation(label, rng, vocab)); labels.append(label)
        obs.append(observation("sqli", rng, vocab, payload=rng.choice(SQLI))); labels.append("sqli")
        obs.append(observation("xss", rng, vocab, payload=rng.choice(XSS))); labels.append("xss")
    X, y = np.array([extract(o) for o in obs]), np.array(labels)
    classes = sorted(set(labels))
    y_index = np.array([classes.index(label) for label in y])
    beh = deep.Scaler.fit(deep.behaviour_matrix(X))
    ae_scaler = deep.Scaler.fit(X[y == "normal"])
    text, behaviour = deep.encode_text([o["payload"] for o in obs]), beh.transform(deep.behaviour_matrix(X))
    seq = {}
    for kind in ("lstm", "transformer"):
        model = deep.build_sequence_model(kind, len(classes))
        model.fit({"text": text, "behaviour": behaviour}, y_index, epochs=1, verbose=0)
        seq[kind] = model
    ae = deep.build_autoencoder(X.shape[1])
    ae.fit(ae_scaler.transform(X[y == "normal"]), ae_scaler.transform(X[y == "normal"]), epochs=1, verbose=0)
    forest = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, y)
    info = {**tiny_bundle()["info"], "kind": "ensemble", "classes": classes, "version": 9,
            "autoencoder": {"tau": 1e9, "tau_percentile": 99.5}}
    bundle = {"kind": "ensemble", "info": info, "rf": forest, "forest": forest,
              "gb": HistGradientBoostingClassifier(max_iter=10).fit(X, y),
              "weights": {"rf": 0.25, "gb": 0.25, "lstm": 0.25, "transformer": 0.25},
              "beh_scaler": beh.to_dict(), "ae_scaler": ae_scaler.to_dict(),
              "deep": {"lstm": seq["lstm"], "transformer": seq["transformer"], "autoencoder": ae}}
    folder = tmp_path / "v9"
    ensemble.save(folder, bundle)
    return folder


def test_ensemble_saves_loads_and_explains(tmp_path):
    from app.ml import ensemble
    from app.ml.predict import predict, predict_many
    folder = tiny_ensemble(tmp_path)
    assert {p.name for p in folder.iterdir()} == {"ensemble.joblib", "lstm.keras", "transformer.keras",
                                                   "autoencoder.keras", "info.json"}
    fingerprint = ensemble.folder_sha256(folder)
    assert len(fingerprint) == 64 and fingerprint == ensemble.folder_sha256(folder)

    bundle = ensemble.load(folder)
    result = predict(bundle, {"payload": "' OR 1=1--", **QUIET_VISITOR})
    assert set(result["votes"]) == {"rf", "gb", "lstm", "transformer"}
    assert abs(sum(result["scores"].values()) - 1) < 1e-3
    assert 0 <= result["risk_score"] <= 100 and result["anomaly"]["is_anomaly"] is False  # tau is huge here
    assert result["shap"] and len(result["shap"]["contributions"]) == 5
    assert result["confidence_kind"].startswith("Ensemble")
    batch = predict_many(bundle, [{"payload": "hello", **QUIET_VISITOR}] * 3)
    assert len(batch) == 3 and len({r["label"] for r in batch}) == 1


def test_nsl_kdd_attack_families():
    from app.ml import nslkdd
    assert nslkdd.ATTACK_FAMILY["neptune"] == "DoS" and nslkdd.ATTACK_FAMILY["portsweep"] == "Probe"
    assert nslkdd.ATTACK_FAMILY["guess_passwd"] == "R2L" and nslkdd.ATTACK_FAMILY["rootkit"] == "U2R"
    assert len(nslkdd.COLUMNS) == 41
    train = [["0", "tcp", "http", "SF"] + ["1"] * 37]
    other = [["0", "icmp", "unknown_service", "SF"] + ["2"] * 37]
    X_train, X_other, names = nslkdd.encode(train, other)
    assert X_train.shape[1] == X_other.shape[1] == len(names) == 38 + 3
    assert "service=http" in names and X_other[0, names.index("service=http")] == 0  # unseen service: all zeros
