"""
Incident decisions sandbox: the analyst workstation analyst-ws (10.10.20.5) is talking to an attacker's
machine. The learner makes four decisions, one per phase of incident response, and the server explains
the consequence of each choice. The goal is reached only when all four follow good practice.

The phases follow the NIST incident response lifecycle: containment, evidence and analysis,
eradication, then recovery and lessons learned.
"""

SITUATION = ("Sunday 22 Nov, 09:00. The IDS shows a reverse shell from analyst-ws (10.10.20.5) to the unknown "
             "host 10.10.20.66 on port 4444, open since Saturday 21:47, and 48 MB sent to it at 02:13. "
             "You are the analyst on duty.")

# (id, phase, question, [(option id, text, consequence)], correct option id)
DECISIONS = [
    ("contain", "Contain", "What do you do first?", [
        ("a", "Switch the workstation off at the plug, right now.",
         "The connection stops, but the running malware, its network connections and everything in memory are lost. "
         "Containment should not destroy the evidence you need next."),
        ("b", "Isolate it from the network and block 10.10.20.66 at the firewall, but leave it switched on.",
         "Right. The attacker loses access immediately, and the machine's memory, processes and connections are "
         "still there to examine."),
        ("c", "Watch quietly for a day to learn more about the attacker.",
         "Data is already leaving. Watching an active attacker is a decision for a mature team with legal sign-off, "
         "not the first move of the duty analyst."),
    ], "b"),
    ("evidence", "Collect evidence", "The machine is isolated. What next?", [
        ("a", "Delete the suspicious program kworker-upd so it can never run again.",
         "Deleting it destroys the most important evidence: what it is, how it got there and what it did."),
        ("b", "Run the antivirus and trust its report.",
         "Antivirus is one useful tool, but it missed this program in the first place. It is not an investigation."),
        ("c", "Record the running processes and connections, capture memory, copy the logs, and hash every file you collect.",
         "Right. Volatile evidence first, then logs and files, each with a SHA-256 hash so you can prove nothing changed."),
    ], "c"),
    ("eradicate", "Eradicate", "You found the cause: a fake 'POS patch' (installer.bin) from an email. How do you remove the threat?", [
        ("a", "Check every other host for the same file, the same connections and the same email, then rebuild analyst-ws from a clean image.",
         "Right. Scope first (is it only this machine?), then rebuild: you can never be sure a cleaned machine has no "
         "other backdoor."),
        ("b", "Delete kworker-upd, reboot, and carry on.",
         "It was started by a service (kworker-upd.service) that would simply restore it, and other hosts may have "
         "the same infection."),
        ("c", "Reinstall the web browser.",
         "The browser was never involved. Eradication must remove the real cause and everything it changed."),
    ], "a"),
    ("recover", "Recover and learn", "analyst-ws is rebuilt. What closes the incident properly?", [
        ("a", "Close the ticket as soon as the machine is back online.",
         "Without resetting credentials and learning from it, the same attack can work again tomorrow."),
        ("b", "Reset passwords used on that machine, watch for the attacker's indicators, write the report and hold a lessons-learned meeting.",
         "Right. Recovery includes the accounts, not just the computer, and the lessons (verify installer hashes, "
         "block executable attachments) stop the next one."),
        ("c", "Find out who ran the installer and discipline them.",
         "Blame makes people hide mistakes. Good teams fix the process: the email filter and the patch procedure failed too."),
    ], "b"),
]


def public_decisions() -> list[dict]:
    """What the browser may see: the questions and options, never the answers."""
    return [{"id": did, "phase": phase, "question": question,
             "options": [{"id": oid, "text": text} for oid, text, _consequence in options]}
            for did, phase, question, options, _correct in DECISIONS]


def run(inputs: dict, mode: str, **_ctx) -> dict:
    answers = inputs.get("answers") if isinstance(inputs.get("answers"), dict) else {}
    results = []
    for did, phase, _question, options, correct in DECISIONS:
        chosen = answers.get(did)
        consequence = next((c for oid, _text, c in options if oid == chosen), "No choice made.")
        results.append({"id": did, "phase": phase, "chosen": chosen if chosen in {o[0] for o in options} else None,
                        "ok": chosen == correct, "consequence": consequence})
    good = sum(r["ok"] for r in results)
    if good == len(results):
        message = "Incident handled well: contained, evidence kept, cause removed, and the organisation learned from it."
    else:
        message = f"{good} of {len(results)} decisions follow good practice. Read the consequences and try again."
    return {"results": results, "good": good, "total": len(results), "message": message,
            "achieved": ["incident_handled"] if good == len(results) else []}
