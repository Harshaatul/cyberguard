"""
NSL-KDD benchmark (report section 3.1: "cybersecurity datasets such as KDD99, NSL-KDD").

NSL-KDD (Tavallaee et al., 2009) is the cleaned-up version of KDD Cup 99: network CONNECTIONS
described by 41 features (duration, protocol, service, bytes sent, error rates, ...), each labelled
normal or with one of 39 attack names. The attacks fall into four families:

    DoS     denial of service (neptune, smurf, back, teardrop, ...)  - flooding a service
    Probe   scanning (portsweep, ipsweep, nmap, satan, ...)          - looking for weak spots
    R2L     remote to local (guess_passwd, warezmaster, ...)          - getting in from outside
    U2R     user to root (buffer_overflow, rootkit, ...)              - becoming administrator

We use the official split: train on KDDTrain+ (125,973 connections), test ONCE on KDDTest+
(22,544). KDDTest+ deliberately contains 17 attack types that never appear in training, so it
measures how well a model copes with new attacks. Scores here are much lower than on CyberGuard's
own data, and that is expected: published results on KDDTest+ are typically about 75-85% accuracy.

This is a BENCHMARK: it shows how the report's models perform on a public, peer-reviewed dataset.
It is not used to judge live requests, because the Attack Lab sees web requests, not the 41
connection features.
"""

import time

import numpy as np

from app.ml.dataset import RAW_DIR, SOURCES_FILE

COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
CATEGORICAL = ("protocol_type", "service", "flag")
FAMILIES = {
    "DoS": "back land neptune pod smurf teardrop apache2 mailbomb processtable udpstorm",
    "Probe": "ipsweep nmap portsweep satan mscan saint",
    "R2L": ("ftp_write guess_passwd imap multihop phf spy warezclient warezmaster httptunnel named sendmail "
            "snmpgetattack snmpguess worm xlock xsnoop"),
    "U2R": "buffer_overflow loadmodule perl rootkit ps sqlattack xterm",
}
ATTACK_FAMILY = {name: family for family, names in FAMILIES.items() for name in names.split()}
CLASSES = ["normal", "DoS", "Probe", "R2L", "U2R"]
SEED = 42


def _files() -> dict[str, str]:
    import json
    sources = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))["sources"]
    return {s["file"].split("__")[-1].removesuffix(".txt"): s["file"] for s in sources if s["role"] == "benchmark"}


def available() -> bool:
    files = _files()
    return {"KDDTrain+", "KDDTest+"} <= set(files) and all((RAW_DIR / f).exists() for f in files.values())


def read(name: str) -> tuple[list[list[str]], np.ndarray, list[str]]:
    """Rows of the 41 features, the 5-family labels, and the original attack names."""
    rows, labels, names = [], [], []
    for line in (RAW_DIR / _files()[name]).read_text(encoding="utf-8").splitlines():
        parts = line.strip().split(",")
        if len(parts) < 42:
            continue
        attack = parts[41].strip().rstrip(".")
        rows.append(parts[:41])
        names.append(attack)
        labels.append("normal" if attack == "normal" else ATTACK_FAMILY.get(attack, "unknown"))
    return rows, np.array(labels), names


def encode(train_rows, other_rows):
    """One-hot encode the three text columns (categories learned from training only), numbers as floats."""
    cat_idx = [COLUMNS.index(c) for c in CATEGORICAL]
    num_idx = [i for i in range(len(COLUMNS)) if i not in cat_idx]
    categories = {i: sorted({r[i] for r in train_rows}) for i in cat_idx}

    def matrix(rows):
        numeric = np.array([[float(r[i]) for i in num_idx] for r in rows], dtype=np.float64)
        onehots = []
        for i in cat_idx:
            index = {value: k for k, value in enumerate(categories[i])}
            block = np.zeros((len(rows), len(categories[i])), dtype=np.float64)
            for row_no, r in enumerate(rows):
                if r[i] in index:  # a service never seen in training gets all zeros
                    block[row_no, index[r[i]]] = 1.0
            onehots.append(block)
        return np.hstack([numeric, *onehots])

    names = [COLUMNS[i] for i in num_idx] + [f"{COLUMNS[i]}={v}" for i in cat_idx for v in categories[i]]
    return matrix(train_rows), matrix(other_rows), names


def _scores(y_true, y_pred) -> dict:
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support
    precision, recall, f1, support = precision_recall_fscore_support(y_true, y_pred, labels=CLASSES, zero_division=0)
    attack_true, attack_pred = y_true != "normal", y_pred != "normal"
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, labels=CLASSES, average="macro", zero_division=0)), 4),
        "per_class": {c: {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f), 4),
                          "support": int(s)} for c, p, r, f, s in zip(CLASSES, precision, recall, f1, support)},
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=CLASSES).tolist(),
        "detection_rate": round(float(attack_pred[attack_true].mean()), 4),
        "false_alarm_rate": round(float(attack_pred[~attack_true].mean()), 4),
    }


def run(log=print) -> dict:
    """Train RF, Gradient Boosting, their average, and an anomaly autoencoder on KDDTrain+; test on KDDTest+."""
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.metrics import roc_auc_score

    from app.ml import deep

    started = time.time()
    log("NSL-KDD benchmark (train KDDTrain+, test KDDTest+)")
    train_rows, y_train, _ = read("KDDTrain+")
    test_rows, y_test, test_names = read("KDDTest+")
    X_train, X_test, feature_names = encode(train_rows, test_rows)
    seen = set(read("KDDTrain+")[2])
    new_attack = np.array([name != "normal" and name not in seen for name in test_names])
    log(f"  {len(y_train)} training and {len(y_test)} test connections, {X_train.shape[1]} encoded features; "
        f"{int(new_attack.sum())} test attacks are of types never seen in training")

    rf = RandomForestClassifier(n_estimators=150, class_weight="balanced_subsample", random_state=SEED, n_jobs=-1)
    rf.fit(X_train, y_train)
    gb = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, class_weight="balanced", random_state=SEED)
    gb.fit(X_train, y_train)
    classes = list(rf.classes_)
    p_rf, p_gb = rf.predict_proba(X_test), gb.predict_proba(X_test)
    p_avg = (p_rf + p_gb) / 2
    results = {}
    for name, proba in (("rf", p_rf), ("gb", p_gb), ("ensemble", p_avg)):
        pred = np.array([classes[i] for i in proba.argmax(axis=1)])
        results[name] = _scores(y_test, pred)
        results[name]["new_attack_detection"] = round(float((pred[new_attack] != "normal").mean()), 4)
        log(f"  {name:<9} accuracy {results[name]['accuracy']:.4f}  macro F1 {results[name]['macro_f1']:.4f}  "
            f"detection {results[name]['detection_rate']:.4f}  false alarms {results[name]['false_alarm_rate']:.4f}")

    # Autoencoder: learn normal connections only, flag the rest (no attack labels used at all).
    scaler = deep.Scaler.fit(X_train[y_train == "normal"])
    normal = scaler.transform(X_train[y_train == "normal"])
    rng = np.random.default_rng(SEED)
    order = rng.permutation(len(normal))
    split = int(len(order) * 0.9)
    # 95th percentile: a 5% false-alarm budget, the usual setting for anomaly detection on NSL-KDD.
    autoencoder, ae_info = deep.fit_autoencoder(normal[order[:split]], normal[order[split:]], log, percentile=95.0)
    errors = deep.reconstruction_error(autoencoder, scaler.transform(X_test))
    flags = errors > ae_info["tau"]
    is_attack = (y_test != "normal")
    results["autoencoder"] = {
        "roc_auc": round(float(roc_auc_score(is_attack.astype(int), errors)), 4),
        "detection_rate": round(float(flags[is_attack].mean()), 4),
        "false_alarm_rate": round(float(flags[~is_attack].mean()), 4),
        "new_attack_detection": round(float(flags[new_attack].mean()), 4), "tau": ae_info["tau"],
        "tau_percentile": ae_info["tau_percentile"],
    }
    log(f"  autoencoder ROC-AUC {results['autoencoder']['roc_auc']}, detection {results['autoencoder']['detection_rate']}, "
        f"false alarms {results['autoencoder']['false_alarm_rate']}")
    return {
        "available": True, "dataset": "NSL-KDD (KDDTrain+ / KDDTest+)", "classes": CLASSES,
        "train_rows": int(len(y_train)), "test_rows": int(len(y_test)), "features": len(COLUMNS),
        "encoded_features": int(X_train.shape[1]), "new_attack_rows": int(new_attack.sum()),
        "train_counts": {c: int((y_train == c).sum()) for c in CLASSES},
        "test_counts": {c: int((y_test == c).sum()) for c in CLASSES},
        "models": results, "seconds": round(time.time() - started, 1),
        "note": ("LSTM and Transformer are not run on NSL-KDD: each record is one connection summary, "
                 "not a sequence, so there is nothing for them to read in order."),
    }
