"""
Feature extraction: turn one observation into 19 numbers.

An observation is one web request plus its recent context:

    {"payload": "' OR 1=1--",              # the text the user sent (form field, search, URL value)
     "source": {"rps": 0.4, "failed_logins": 0, "distinct_usernames": 1,
                "distinct_endpoints": 3, "error_share": 0.0},   # this IP, last 60 seconds
     "target": {"rps": 18.0, "distinct_ips": 25, "avg_per_ip": 0.7}}  # whole site, last 10 seconds

The SAME function runs when the dataset is built and when a live request is predicted. If the two
ever differed the model would quietly get worse (training-serving skew), so there is only one copy.
"""

import math
import re
from urllib.parse import unquote_plus

# The order matters: the model sees the features in exactly this order.
FEATURES = [
    # payload (what the user typed)
    "length", "sql_keywords", "quotes", "comment_sequences", "angle_brackets", "script_tags",
    "event_handlers", "javascript_scheme", "percent_encoded_share", "special_char_share", "entropy",
    # source behaviour (this IP, last 60 s)
    "src_rps", "src_failed_logins", "src_distinct_usernames", "src_distinct_endpoints", "src_error_share",
    # target load (whole site, last 10 s)
    "tgt_rps", "tgt_distinct_ips", "tgt_avg_per_ip",
]

FAMILY = {name: "payload" for name in FEATURES[:11]}
FAMILY.update({name: "source" for name in FEATURES[11:16]})
FAMILY.update({name: "target" for name in FEATURES[16:]})

# The context of a quiet, ordinary visitor: used by the text-only test and the Analyze box.
QUIET_VISITOR = {"source": {"rps": 0.2, "failed_logins": 0, "distinct_usernames": 0, "distinct_endpoints": 4, "error_share": 0.0},
                 "target": {"rps": 3.0, "distinct_ips": 40, "avg_per_ip": 0.75}}

# Plain-English names for the Threat Intelligence page and the explanations.
LABELS = {
    "length": "payload length (characters)",
    "sql_keywords": "SQL keywords in the input",
    "quotes": "quote characters",
    "comment_sequences": "SQL comment sequences (--, #, /*)",
    "angle_brackets": "< and > characters",
    "script_tags": "<script> tags",
    "event_handlers": "HTML event handlers (onerror=, onload= ...)",
    "javascript_scheme": "javascript: links",
    "percent_encoded_share": "share of percent-encoded characters",
    "special_char_share": "share of special characters",
    "entropy": "character entropy (randomness)",
    "src_rps": "requests per second from this IP",
    "src_failed_logins": "failed logins from this IP in 60 s",
    "src_distinct_usernames": "different usernames tried from this IP in 60 s",
    "src_distinct_endpoints": "different pages requested by this IP in 60 s",
    "src_error_share": "share of this IP's requests that got an error",
    "tgt_rps": "requests per second to the whole site",
    "tgt_distinct_ips": "different IP addresses in the last 10 s",
    "tgt_avg_per_ip": "average requests per IP in the last 10 s",
}

SQL_WORDS = re.compile(
    r"\b(select|union|insert|update|delete|drop|from|where|having|order\s+by|group\s+by|sleep|benchmark|"
    r"waitfor|delay|exec|execute|xp_cmdshell|information_schema|char|concat|substring|ascii|cast|"
    r"convert|declare|table|null|and|or)\b", re.IGNORECASE)
COMMENTS = re.compile(r"--|#|/\*|\*/")
SCRIPT_TAG = re.compile(r"<\s*/?\s*script", re.IGNORECASE)
EVENT_HANDLER = re.compile(r"\bon[a-z]{3,20}\s*=", re.IGNORECASE)
JS_SCHEME = re.compile(r"(java|vb)\s*script\s*:", re.IGNORECASE)
PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
MAX_PAYLOAD = 4000  # longer inputs are cut before analysis (they are counted in "length" first)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def payload_features(raw: str) -> list[float]:
    raw = str(raw or "")
    length = len(raw)
    raw = raw[:MAX_PAYLOAD]
    percent_share = len(PERCENT.findall(raw)) * 3 / len(raw) if raw else 0.0
    text = unquote_plus(raw)  # decode once, as a web server would
    special = sum(1 for ch in text if not ch.isalnum() and not ch.isspace())
    return [
        float(length),
        float(len(SQL_WORDS.findall(text))),
        float(text.count("'") + text.count('"') + text.count("`")),
        float(len(COMMENTS.findall(text))),
        float(text.count("<") + text.count(">")),
        float(len(SCRIPT_TAG.findall(text))),
        float(len(EVENT_HANDLER.findall(text))),
        float(len(JS_SCHEME.findall(text))),
        round(min(percent_share, 1.0), 4),
        round(special / len(text), 4) if text else 0.0,
        round(_entropy(text), 4),
    ]


def extract(observation: dict) -> list[float]:
    source = observation.get("source") or {}
    target = observation.get("target") or {}
    return payload_features(observation.get("payload", "")) + [
        float(source.get("rps", 0.2)),
        float(source.get("failed_logins", 0)),
        float(source.get("distinct_usernames", 0)),
        float(source.get("distinct_endpoints", 1)),
        float(source.get("error_share", 0.0)),
        float(target.get("rps", 10.0)),
        float(target.get("distinct_ips", 10)),
        float(target.get("avg_per_ip", 1.0)),
    ]
