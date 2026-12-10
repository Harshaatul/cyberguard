"""
Build the training, test and hard-test datasets.

    python scripts/build_dataset.py        (or train-model.bat, which runs everything)

1. Load    download each public file listed in content/ml/sources.json (pinned to an exact Git
           commit) into data/raw/, and refuse to continue if its SHA-256 does not match.
2. Clean   drop empty lines and list comments, then remove duplicate payloads (compared after one
           round of URL-decoding, lower-cased, spaces collapsed).
3. Split   split the payloads 80/20 into a train pool and a test pool BEFORE any rows are built.
           Payloads that only differ in a tag or event name (the PortSwigger list has ~100 copies of
           each trick) are grouped, and a whole group goes to one side, so near-copies of a test
           payload are never in training. The simulator uses different random seeds for each set.
4. Rows    each row = one payload + simulated behaviour around it (app/simulations/traffic.py).
5. Hard    payloads from a DIFFERENT project (PayloadsAllTheThings) that share no group with the
           training pool, plus disguised copies (mixed case, /**/ instead of spaces, URL-encoding).
           Never used for training; tested once.

The result goes to data/processed/ with a manifest (counts, seeds, hashes of every file).
"""

import csv
import hashlib
import json
import random
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote_plus

from app.config import BASE_DIR
from app.simulations.traffic import CLASSES, TRICKY_BENIGN, Vocabulary, observation

SOURCES_FILE = BASE_DIR / "content" / "ml" / "sources.json"
RAW_DIR = BASE_DIR / "data" / "raw"
OUT_DIR = BASE_DIR / "data" / "processed"
COLUMNS = ["label", "subset", "payload", "src_rps", "src_failed_logins", "src_distinct_usernames",
           "src_distinct_endpoints", "src_error_share", "tgt_rps", "tgt_distinct_ips", "tgt_avg_per_ip"]
SEEDS = {"split": 7, "train": 42, "test": 4242, "hard": 777}
PER_GROUP = {"train": 3, "test": 2}     # at most this many payloads from one group of near-copies
HARD_PER_FILE = 100                     # at most this many unseen payloads from each hard-set file
SIZES = {"train": {"normal": 3200, "brute_force": 1400, "ddos": 1400},
         "test": {"normal": 800, "brute_force": 350, "ddos": 350},
         "hard": {"normal": 400}}


class DatasetError(Exception):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_sources(download: bool = True, log=print) -> list[dict]:
    """Return the source list with each file's text, verified against its pinned SHA-256."""
    spec = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))["sources"]
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for item in spec:
        path = RAW_DIR / item["file"]
        if not path.exists() or sha256_bytes(path.read_bytes()) != item["sha256"]:
            if not download:
                raise DatasetError(f"Missing or changed raw file: {path.name}")
            log(f"  downloading {item['project']}: {item['url'].rsplit('/', 1)[-1]}")
            with urllib.request.urlopen(item["url"], timeout=60) as response:  # noqa: S310 (fixed https URLs)
                path.write_bytes(response.read())
        data = path.read_bytes()
        if sha256_bytes(data) != item["sha256"]:
            raise DatasetError(f"{path.name}: SHA-256 does not match the pinned value. Refusing to use it.")
        if item["role"] != "benchmark":  # the benchmark files are large and read by nslkdd.py
            item["text"] = data.decode("utf-8", errors="replace")
    return spec


def normalise(payload: str) -> str:
    return re.sub(r"\s+", " ", unquote_plus(payload)).strip().lower()


def group_key(payload: str) -> str:
    """Payloads that are the same trick with a different tag, event or number share a key."""
    text = normalise(payload)
    text = re.sub(r"</?\s*[a-z][a-z0-9-]*", "<t", text)
    text = re.sub(r"\bon[a-z]+\s*=", "on=", text)
    text = re.sub(r"\d+", "0", text)
    text = re.sub(r"0(\s*,\s*0)+", "0", text)   # "1,2,3,4" and "1,2,3" are the same trick
    text = re.sub(r"['\"`]", "'", text)
    return text


def clean_lines(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip("\r\n")
        if not line.strip() or line.startswith("# ") or len(line) > 2000:
            continue
        out.append(line)
    return out


def dedupe(payloads: list[str]) -> list[str]:
    seen, out = set(), []
    for p in payloads:
        key = normalise(p)
        if key and key not in seen:
            seen.add(key)
            out.append(p)
    return out


def split_by_group(payloads: list[str], rng: random.Random, test_share: float = 0.2) -> tuple[dict, dict]:
    groups: dict[str, list[str]] = {}
    for p in payloads:
        groups.setdefault(group_key(p), []).append(p)
    keys = sorted(groups)
    rng.shuffle(keys)
    cut = int(len(keys) * test_share)
    return {k: groups[k] for k in keys[cut:]}, {k: groups[k] for k in keys[:cut]}


def sample_groups(groups: dict, per_group: int, rng: random.Random) -> list[str]:
    chosen = []
    for key in sorted(groups):
        items = sorted(groups[key])
        rng.shuffle(items)
        chosen.extend(items[:per_group])
    return chosen


def disguise(payload: str, label: str, rng: random.Random) -> str:
    """An evasive copy: the same attack written differently, as attackers do to dodge filters."""
    text = unquote_plus(payload)
    text = "".join(ch.upper() if ch.isalpha() and rng.random() < 0.5 else ch.lower() for ch in text)
    if label == "sqli":
        text = text.replace(" ", "/**/") if rng.random() < 0.6 else text.replace(" ", "%20")
    else:
        text = text.replace("(", "%28").replace(")", "%29") if rng.random() < 0.5 else text.replace("<", "%3C")
    if rng.random() < 0.4:
        text = quote(text, safe="")
    return text


def _row(label: str, subset: str, obs: dict) -> dict:
    s, t = obs["source"], obs["target"]
    return {"label": label, "subset": subset, "payload": obs["payload"],
            "src_rps": s["rps"], "src_failed_logins": s["failed_logins"], "src_distinct_usernames": s["distinct_usernames"],
            "src_distinct_endpoints": s["distinct_endpoints"], "src_error_share": s["error_share"],
            "tgt_rps": t["rps"], "tgt_distinct_ips": t["distinct_ips"], "tgt_avg_per_ip": t["avg_per_ip"]}


def row_to_observation(row: dict) -> dict:
    return {"payload": row["payload"],
            "source": {"rps": float(row["src_rps"]), "failed_logins": float(row["src_failed_logins"]),
                       "distinct_usernames": float(row["src_distinct_usernames"]),
                       "distinct_endpoints": float(row["src_distinct_endpoints"]), "error_share": float(row["src_error_share"])},
            "target": {"rps": float(row["tgt_rps"]), "distinct_ips": float(row["tgt_distinct_ips"]),
                       "avg_per_ip": float(row["tgt_avg_per_ip"])}}


def build(log=print, download: bool = True) -> dict:
    sources = load_sources(download=download, log=log)
    pools = {("train", "sqli"): [], ("train", "xss"): [], ("hard", "sqli"): [], ("hard", "xss"): []}
    words, names = [], []
    for item in sources:
        if item["role"] == "benchmark":
            continue  # NSL-KDD: read separately by nslkdd.py (already checked by its hash above)
        lines = clean_lines(item["text"])
        if item["role"] == "vocabulary":
            (names if "names" in item["file"].lower() else words).extend(l.strip() for l in lines)
        elif item["role"] == "hard":
            pools[("hard", item["label"])].append(lines)  # kept per file, so no single list dominates
        else:
            pools[(item["role"], item["label"])].extend(lines)

    vocab_rng = random.Random(SEEDS["split"])
    words = sorted({w.lower() for w in words if w.isalpha() and 3 <= len(w) <= 10})
    vocab = Vocabulary(words=vocab_rng.sample(words, min(20000, len(words))), names=sorted(set(names)))

    split_rng = random.Random(SEEDS["split"])
    attack = {}
    for label in ("sqli", "xss"):
        train_groups, test_groups = split_by_group(dedupe(pools[("train", label)]), split_rng)
        known = set(train_groups) | set(test_groups)
        hard, seen = [], set()
        for lines in pools[("hard", label)]:
            fresh = [p for p in dedupe(lines) if group_key(p) not in known and normalise(p) not in seen]
            split_rng.shuffle(fresh)
            for p in fresh[:HARD_PER_FILE]:
                seen.add(normalise(p))
                hard.append(p)
        attack[label] = {"train": sample_groups(train_groups, PER_GROUP["train"], split_rng),
                         "test": sample_groups(test_groups, PER_GROUP["test"], split_rng),
                         "hard": hard, "groups": (len(train_groups), len(test_groups))}

    sets: dict[str, list[dict]] = {}
    for split in ("train", "test"):
        rng = random.Random(SEEDS[split])
        rows = []
        for label in CLASSES:
            if label in ("sqli", "xss"):
                payloads = attack[label][split]
                # In training each payload is seen twice: once from a quiet attacker typing by hand (so the
                # text itself must carry the signal) and once with simulated behaviour. Test rows: once.
                repeats = 2 if split == "train" else 1
                for payload in payloads:
                    for copy in range(repeats):
                        manual = split == "train" and copy == 0
                        rows.append(_row(label, "standard", observation(label, rng, vocab, payload, manual=manual)))
            else:
                for _ in range(SIZES[split][label]):
                    rows.append(_row(label, "standard", observation(label, rng, vocab)))
        rng.shuffle(rows)
        sets[split] = rows

    rng = random.Random(SEEDS["hard"])
    hard_rows = []
    for label in ("sqli", "xss"):
        for payload in attack[label]["hard"]:
            hard_rows.append(_row(label, "unseen source", observation(label, rng, vocab, payload)))
            hard_rows.append(_row(label, "disguised", observation(label, rng, vocab, disguise(payload, label, rng))))
    for i in range(SIZES["hard"]["normal"]):
        payload = rng.choice(TRICKY_BENIGN) if i % 2 == 0 else None
        hard_rows.append(_row("normal", "tricky benign", observation("normal", rng, vocab, payload)))
    rng.shuffle(hard_rows)
    sets["hard"] = hard_rows

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    files = {}
    for split, rows in sets.items():
        path = OUT_DIR / f"{split}.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        files[split] = {"file": f"data/processed/{split}.csv", "rows": len(rows), "sha256": sha256_bytes(path.read_bytes()),
                        "classes": {c: sum(r["label"] == c for r in rows) for c in CLASSES if any(r["label"] == c for r in rows)}}

    manifest = {
        "name": "cyberguard-hybrid", "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seeds": SEEDS, "files": files,
        "sources": [{k: item[k] for k in ("project", "licence", "url", "label", "role", "sha256", "bytes")} for item in sources],
        "attack_payloads": {label: {"train_pool": len(attack[label]["train"]), "test_pool": len(attack[label]["test"]),
                                    "hard_pool": len(attack[label]["hard"]), "train_groups": attack[label]["groups"][0],
                                    "test_groups": attack[label]["groups"][1]} for label in ("sqli", "xss")},
        "notes": ["SQL injection and XSS payloads are real public attack strings; their behaviour context is simulated.",
                  "Normal inputs, Brute Force and DDoS rows are generated by CyberGuard's traffic simulator.",
                  "Test and hard sets use different random seeds; the hard set never shares a payload group with training."],
    }
    benchmark = [item["sha256"] for item in sources if item["role"] == "benchmark"]
    manifest["fingerprint"] = sha256_bytes(json.dumps([files[s]["sha256"] for s in ("train", "test", "hard")]
                                                      + benchmark).encode())
    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def read_split(split: str) -> list[dict]:
    path = OUT_DIR / f"{split}.csv"
    if not path.exists():
        raise DatasetError(f"{path} not found. Build the dataset first: python scripts/build_dataset.py")
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def read_manifest() -> dict:
    path = OUT_DIR / "manifest.json"
    if not path.exists():
        raise DatasetError("No dataset manifest. Build the dataset first: python scripts/build_dataset.py")
    return json.loads(path.read_text(encoding="utf-8"))
