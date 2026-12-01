"""
The baseline the model has to beat: a hand-written rule-based detector, the way many simple
web application firewalls work. Its thresholds were chosen before looking at any test data.
If the Random Forest does not beat these rules, the Threat Intelligence page says so.
"""

import re
from urllib.parse import unquote_plus

SQLI = re.compile(r"(\bunion\b.{0,40}\bselect\b|'\s*(or|and)\s*'?\d|\bor\s+1\s*=\s*1\b|\bsleep\s*\(|\bbenchmark\s*\(|"
                  r"\bwaitfor\s+delay\b|;\s*(drop|delete|insert|update|exec)\b|'\s*--|\bxp_cmdshell\b|information_schema)",
                  re.IGNORECASE)
XSS = re.compile(r"(<\s*script|\bon[a-z]{3,20}\s*=|javascript\s*:|<\s*(svg|iframe|img|body|object|embed)\b[^>]*\bon)",
                 re.IGNORECASE)


def predict_one(observation: dict) -> str:
    text = unquote_plus(str(observation.get("payload", "")))
    source = observation.get("source") or {}
    target = observation.get("target") or {}
    if target.get("rps", 0) >= 200 and target.get("avg_per_ip", 0) >= 2:
        return "ddos"
    if source.get("failed_logins", 0) >= 10:
        return "brute_force"
    if XSS.search(text):
        return "xss"
    if SQLI.search(text):
        return "sqli"
    return "normal"
