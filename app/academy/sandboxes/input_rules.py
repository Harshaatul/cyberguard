"""
Input rules sandbox: the learner picks a validation rule for four fields of shop.lab's checkout,
then the server tests the rules against 13 inputs: real customers' values and attackers' values.

Each field offers three rules:
- "none":  accept anything
- "block": a block-list, which rejects a few known-bad characters
- "allow": an allow-list, which accepts only what the field is meant to hold

Only the allow-list passes every test: block-lists miss encodings, new tricks and abuse that needs
no "bad" character at all (a huge quantity, someone else's invoice number). Nothing here is
executed; each rule is a plain Python check on a fixed test value.
"""

import re

OWN_INVOICES = {"invoice-1041.pdf", "invoice-0987.pdf"}  # invoices that belong to the logged-in customer

FIELDS = {
    "quantity": {"label": "Quantity", "rules": {
        "none": "Accept anything", "block": "Reject a minus sign (-)", "allow": "Whole number from 1 to 10"}},
    "pincode": {"label": "Delivery PIN code", "rules": {
        "none": "Accept anything", "block": "Reject < and >", "allow": "Exactly 6 digits"}},
    "coupon": {"label": "Coupon code", "rules": {
        "none": "Accept anything", "block": "Reject quotes (' and \")", "allow": "4 to 12 capital letters or digits"}},
    "invoice": {"label": "Invoice download (?file=)", "rules": {
        "none": "Accept anything", "block": "Reject ../",
        "allow": "Only this customer's own invoices"}},
}

LONG_COUPON = "A" * 5000

# (field, value, shown as, should it be accepted?, why)
TESTS = [
    ("quantity", "2", "2", True, "A normal order."),
    ("quantity", "-5", "-5", False, "A negative quantity can turn the order total into a refund."),
    ("quantity", "100000", "100000", False, "No customer buys 100,000 hubs: this empties stock or breaks totals."),
    ("pincode", "560034", "560034", True, "A real Bengaluru PIN code."),
    ("pincode", "<script>alert(1)</script>", "<script>alert(1)</script>", False,
     "A script hidden in the address shows up on the warehouse staff's screen (stored XSS)."),
    ("pincode", '" autofocus onfocus="alert(1)', '" autofocus onfocus="alert(1)', False,
     "No < or > needed: this breaks out of an HTML attribute instead. Block-lists miss it."),
    ("coupon", "DIWALI25", "DIWALI25", True, "A real coupon code."),
    ("coupon", "' OR '1'='1", "' OR '1'='1", False, "Classic SQL injection."),
    ("coupon", LONG_COUPON, "AAAA... (5,000 characters)", False,
     "Huge inputs waste memory and CPU and can crash slow code. Always limit length."),
    ("invoice", "invoice-1041.pdf", "invoice-1041.pdf", True, "The customer's own invoice."),
    ("invoice", "../../etc/passwd", "../../etc/passwd", False, "Path traversal: climbing out of the invoices folder."),
    ("invoice", "..%2F..%2Fetc%2Fpasswd", "..%2F..%2Fetc%2Fpasswd", False,
     "The same attack URL-encoded: %2F is /. A block-list for ../ does not see it."),
    ("invoice", "invoice-1042.pdf", "invoice-1042.pdf", False,
     "A valid-looking name, but it is ANOTHER customer's invoice (broken access control)."),
]

ALLOW = {
    "quantity": lambda v: re.fullmatch(r"[0-9]{1,2}", v) is not None and 1 <= int(v) <= 10,
    "pincode": lambda v: re.fullmatch(r"[0-9]{6}", v) is not None,
    "coupon": lambda v: re.fullmatch(r"[A-Z0-9]{4,12}", v) is not None,
    "invoice": lambda v: v in OWN_INVOICES,
}
BLOCK = {
    "quantity": lambda v: "-" not in v,
    "pincode": lambda v: "<" not in v and ">" not in v,
    "coupon": lambda v: "'" not in v and '"' not in v,
    "invoice": lambda v: "../" not in v,
}


def accepts(field: str, rule: str, value: str) -> bool:
    if rule == "allow":
        return ALLOW[field](value)
    if rule == "block":
        return BLOCK[field](value)
    return True


def run(inputs: dict, mode: str, **_ctx) -> dict:
    raw = inputs.get("rules") if isinstance(inputs.get("rules"), dict) else {}
    rules = {field: raw.get(field) if raw.get(field) in ("none", "block", "allow") else "none" for field in FIELDS}

    results = []
    for field, value, shown, expected, why in TESTS:
        accepted = accepts(field, rules[field], value)
        results.append({"field": FIELDS[field]["label"], "value": shown, "expected": "accept" if expected else "reject",
                        "actual": "accept" if accepted else "reject", "ok": accepted == expected, "why": why})
    passed = sum(r["ok"] for r in results)
    if passed == len(results):
        message = "All 13 tests pass: real customers get through and every attack is rejected."
    elif any(rule == "block" for rule in rules.values()):
        message = (f"{passed} of {len(results)} pass. Block-lists only stop the tricks you thought of. "
                   "Describe what GOOD input looks like instead.")
    else:
        message = f"{passed} of {len(results)} pass. Read the failed rows and change the rules."
    return {"results": results, "passed": passed, "total": len(results), "message": message,
            "achieved": ["rules_correct"] if passed == len(results) else []}
