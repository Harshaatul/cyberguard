"""Security tools: hashes, base64, permissions, strings."""

import base64 as b64
import binascii
import hashlib
import re

from app.cgos.commands import UsageError, command, getopts
from app.cgos.commands.files import read_input, split_lines
from app.cgos.vfs import FsError, mode_bits


def _hash_command(name: str, algorithm: str):
    def run(sh, io, args):
        opts, targets = getopts(name, args, "c")
        if "-c" in opts:
            return _check_sums(sh, io, name, algorithm, targets)
        status = 0
        for target in targets or ["-"]:
            text = read_input(sh, io, name, None if target == "-" else target)
            if text is None:
                status = 1
                continue
            io.line(f"{hashlib.new(algorithm, text.encode('utf-8')).hexdigest()}  {target}")
        return status
    return run


def _check_sums(sh, io, name, algorithm, targets):
    if not targets:
        raise UsageError(f"{name}: -c needs a checksum file, e.g.  {name} -c SHA256SUMS")
    text = read_input(sh, io, name, targets[0])
    if text is None:
        return 1
    failed = 0
    for line in split_lines(text):
        match = re.fullmatch(r"([0-9a-fA-F]+)\s+\*?(.+)", line.strip())
        if not match:
            continue
        expected, filename = match.groups()
        content = read_input(sh, io, name, filename)
        if content is None:
            io.line(f"{filename}: FAILED open or read")
            failed += 1
            continue
        actual = hashlib.new(algorithm, content.encode("utf-8")).hexdigest()
        ok = actual == expected.lower()
        failed += 0 if ok else 1
        io.line(f"{filename}: " + (io.color("OK", "32") if ok else io.color("FAILED", "01;31")))
    if failed:
        io.err(f"{name}: WARNING: {failed} computed checksum{'s' if failed > 1 else ''} did NOT match")
        return 1
    return 0


HASH_HELP = ("A hash is a fingerprint of a file's content. Change one character and the whole "
             "fingerprint changes. Compare it with the one the publisher lists to be sure a download "
             "was not tampered with.")

for _name, _algo, _note in (
        ("sha256sum", "sha256", "SHA-256 is the standard choice today."),
        ("sha1sum", "sha1", "SHA-1 is broken for security uses (collisions exist): prefer sha256sum."),
        ("md5sum", "md5", "MD5 is broken for security uses (collisions are easy): only use it to spot "
                          "accidental changes, never to prove a file is genuine.")):
    command(_name, category="security", summary=f"Fingerprint a file with {_algo.upper()}",
            usage=f"{_name} [FILE...]   |   {_name} -c CHECKSUM_FILE",
            description=HASH_HELP,
            options=[("-c FILE", "check files against the fingerprints listed in FILE")],
            examples=[(f"{_name} ~/evidence/installer.bin", "Fingerprint a file"),
                      (f"cd ~/evidence && {_name} -c SHA256SUMS" if _algo == "sha256" else
                       f"echo -n hello | {_name}", "Verify downloads" if _algo == "sha256" else "Hash some text")],
            security=_note)(_hash_command(_name, _algo))


@command("base64", category="security", summary="Encode or decode Base64", usage="base64 [-d] [FILE]",
         description="Base64 turns any data into plain letters and digits so it can travel in emails and "
                     "web pages. It is an ENCODING, not encryption: anyone can decode it, no key needed.",
         options=[("-d", "decode instead of encode")],
         examples=[("echo -n 'admin:secret' | base64", "Encode text"),
                   ("base64 -d ~/evidence/message.b64", "Decode a file")],
         security="Attackers hide commands and stolen data in Base64 to slip past simple filters. "
                  "Analysts decode it to see what is really there.")
def base64(sh, io, args):
    opts, targets = getopts("base64", args, "dw:", ["decode"])
    text = read_input(sh, io, "base64", targets[0] if targets else None)
    if text is None:
        return 1
    if "-d" in opts or "--decode" in opts:
        cleaned = re.sub(r"\s+", "", text)
        try:
            raw = b64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=True)
        except (binascii.Error, ValueError):
            io.err("base64: invalid input")
            return 1
        io.out(raw.decode("utf-8", errors="replace"))
        return 0
    encoded = b64.b64encode(text.encode("utf-8")).decode("ascii")
    for start in range(0, len(encoded), 76):
        io.line(encoded[start:start + 76])
    if not encoded:
        io.line("")
    return 0


SYMBOLIC = re.compile(r"^([ugoa]*)([+\-=])([rwx]*)$")


def _apply_mode(current: int, spec: str) -> int:
    if re.fullmatch(r"[0-7]{3,4}", spec):
        return int(spec, 8)
    mode = current
    for clause in spec.split(","):
        match = SYMBOLIC.match(clause)
        if not match:
            raise UsageError(f"chmod: invalid mode: '{spec}'")
        who, op, perms = match.groups()
        who = who or "a"
        bits = (4 if "r" in perms else 0) | (2 if "w" in perms else 0) | (1 if "x" in perms else 0)
        mask = 0
        for letter, shift in (("u", 6), ("g", 3), ("o", 0)):
            if letter in who or "a" in who:
                mask |= bits << shift
                if op == "=":
                    mode &= ~(7 << shift)
        mode = mode | mask if op in "+=" else mode & ~mask
    return mode


@command("chmod", category="security", summary="Change who may read, write or run a file",
         usage="chmod MODE FILE...",
         description="MODE can be numbers or letters.\n"
                     "Numbers: three digits for owner, group, others. 4 = read, 2 = write, 1 = execute; add them.\n"
                     "  chmod 600 secret.txt   owner read+write, nobody else anything\n"
                     "  chmod 644 notes.txt    owner read+write, everyone else read\n"
                     "Letters: u (owner) g (group) o (others) a (all), then + - =, then r w x.\n"
                     "  chmod o-r notes.txt    take read away from others\n"
                     "You can only change files you own.",
         examples=[("chmod 600 ~/notes/case-CG-1123.txt", "Keep a case file private"),
                   ("ls -l ~/notes", "Check the result in the first column")],
         security="Wrong permissions are a top cause of leaks: a password file readable by everyone, or a "
                  "script anyone can edit that root later runs.")
def chmod(sh, io, args):
    _opts, rest = getopts("chmod", args, "Rv")
    if len(rest) < 2:
        raise UsageError("chmod: missing operand. Example:  chmod 600 notes.txt")
    spec, *targets = rest
    status = 0
    for target in targets:
        path = sh.resolve(target)
        try:
            node = sh.fs.stat(path)
            special = mode_bits(node) & 0o7000
            sh.fs.chmod(path, _apply_mode(mode_bits(node) & 0o777, spec) | special)
        except FsError as error:
            io.err(f"chmod: changing permissions of '{target}': {error}")
            status = 1
    return status


@command("strings", category="security", summary="Pull readable text out of a binary file",
         usage="strings [-n MIN] FILE...",
         description="Prints every run of at least 4 readable characters inside a file. Programs contain "
                     "text such as web addresses, file paths and messages, even when the rest is unreadable.",
         options=[("-n MIN", "only runs of at least MIN characters")],
         examples=[("strings ~/evidence/Invoice_Nov.pdf", "What text hides inside a suspicious file?")],
         security="Malware analysts run strings first: it often reveals the attacker's server address "
                  "(the 'command and control' server) without running the malware at all.")
def strings(sh, io, args):
    opts, targets = getopts("strings", args, "n:a")
    minimum = int(opts.get("-n", "4")) if opts.get("-n", "4").isdigit() else 4
    status = 0
    for target in targets or [None]:
        text = read_input(sh, io, "strings", target)
        if text is None:
            status = 1
            continue
        for run in re.findall(r"[\x20-\x7e\t]{%d,}" % max(1, minimum), text):
            io.line(run)
    return status
