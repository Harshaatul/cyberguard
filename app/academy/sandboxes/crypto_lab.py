"""
Crypto lab: encoding vs encryption vs hashing, plus a Caesar-cipher cracking exercise.

- Caesar: shift every letter by N. Trying all 26 shifts breaks it instantly, which shows
  why real encryption needs keys far too many to try (AES has 2^128 or more).
- Base64: ENCODING, not encryption. Anyone can reverse it; there is no key.
- SHA-256: HASHING. One-way: you cannot get the input back, and changing one character
  changes the whole hash (the "avalanche effect").

The lesson's secret plaintext is passed in by the step checker as `expected`;
the learner never receives it.
"""

import base64
import hashlib

MAX_INPUT = 300


def caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def run(inputs: dict, mode: str, *, panel: dict, check: dict, **_ctx) -> dict:
    operation = str(inputs.get("operation", "caesar"))
    achieved: list[str] = []

    if operation == "caesar":
        ciphertext = panel.get("ciphertext", "")
        try:
            shift = int(inputs.get("shift", 0)) % 26
        except (TypeError, ValueError):
            shift = 0
        plaintext = caesar(ciphertext, -shift)
        if plaintext == check.get("expected"):
            achieved.append("decrypted")
        return {"operation": "caesar", "shift": shift, "output": plaintext,
                "message": "Readable English? Then you found the key." if achieved else
                           "Still scrambled. Try another shift.",
                "achieved": achieved}

    text = str(inputs.get("text", ""))[:MAX_INPUT]
    if operation == "base64":
        encoded = base64.b64encode(text.encode()).decode()
        decoded_back = base64.b64decode(encoded).decode(errors="replace")
        return {"operation": "base64", "output": encoded, "reversible": decoded_back,
                "message": "Encoding is reversible by anyone: no key needed.", "achieved": achieved}

    # sha256
    digest = hashlib.sha256(text.encode()).hexdigest()
    previous = str(inputs.get("previous_text", ""))[:MAX_INPUT]
    if previous and previous != text and len(previous) == len(text) and \
            sum(a != b for a, b in zip(previous, text)) == 1:
        achieved.append("avalanche_seen")
    return {"operation": "sha256", "output": digest,
            "message": "One-way: there is no key and no way back to the input.", "achieved": achieved}
