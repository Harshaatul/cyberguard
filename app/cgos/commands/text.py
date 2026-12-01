"""Reading and searching text: grep, wc, sort, uniq, cut, awk, tr, diff, tee."""

import difflib
import getopt
import posixpath
import re

import regex

from app.cgos.commands import UsageError, command, getopts, int_arg
from app.cgos.commands.files import read_input, split_lines
from app.cgos.vfs import FsError

MATCH_TIMEOUT = 0.05  # seconds per line: a pattern that needs longer is stopped
MAX_PATTERN = 256

POSIX_CLASSES = {
    "[:digit:]": "0-9", "[:alpha:]": "a-zA-Z", "[:alnum:]": "a-zA-Z0-9", "[:upper:]": "A-Z",
    "[:lower:]": "a-z", "[:space:]": r"\s", "[:xdigit:]": "0-9A-Fa-f", "[:punct:]": r"!-/:-@\[-`{-~",
}


class SlowPattern(Exception):
    pass


# ------------------------------------------------------------------ patterns (shared by grep and awk)

def bre_to_python(pattern: str) -> str:
    """grep's default 'basic' regex: \\| \\( \\) \\+ \\? are special, the plain characters are not."""
    out, i = [], 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            out.append(nxt if nxt in "|(){}+?" else (r"\b" if nxt in "<>" else "\\" + nxt))
            i += 2
        elif char == "[":
            end = pattern.find("]", i + (3 if pattern[i + 1:i + 2] == "^" else 2))
            if end == -1:
                raise UsageError("grep: Unmatched [, [^, [:, [., or [=")
            out.append(pattern[i:end + 1])
            i = end + 1
        else:
            out.append("\\" + char if char in "|(){}+?" else char)
            i += 1
    return "".join(out)


def compile_pattern(name: str, patterns: list[str], *, extended=False, fixed=False,
                    ignore_case=False, word=False):
    parts = []
    for pattern in patterns:
        if len(pattern) > MAX_PATTERN:
            raise UsageError(f"{name}: pattern too long (limit {MAX_PATTERN} characters)")
        if fixed:
            expression = re.escape(pattern)
        else:
            if re.search(r"\\[1-9]", pattern):
                raise UsageError(f"{name}: back-references (\\1) are not supported in the CyberGuard Terminal")
            expression = pattern.replace("\\<", r"\b").replace("\\>", r"\b") if extended else bre_to_python(pattern)
            for posix, python in POSIX_CLASSES.items():
                expression = expression.replace(posix, python)
        if word:
            expression = rf"(?<!\w)(?:{expression})(?!\w)"
        parts.append(f"(?:{expression})")
    try:
        return regex.compile("|".join(parts) or "", regex.IGNORECASE if ignore_case else 0)
    except regex.error as error:
        raise UsageError(f"{name}: invalid regular expression: {error}") from error


def search(pattern, text: str):
    try:
        return pattern.search(text, timeout=MATCH_TIMEOUT)
    except TimeoutError as error:
        raise SlowPattern() from error


def finditer(pattern, text: str):
    try:
        return list(pattern.finditer(text, timeout=MATCH_TIMEOUT))
    except TimeoutError as error:
        raise SlowPattern() from error


SLOW_MESSAGE = ("{name}: pattern stopped: it needs too much work on this text. Simplify it "
                "(avoid repeating a group that itself repeats, like (a+)+).")


# ------------------------------------------------------------------ grep

GREP_LONG = ["ignore-case", "invert-match", "count", "line-number", "only-matching", "extended-regexp",
             "fixed-strings", "word-regexp", "recursive", "files-with-matches", "no-filename", "with-filename",
             "regexp="]


@command("grep", category="text", summary="Find lines that contain a pattern",
         usage="grep [-i] [-v] [-c] [-n] [-o] [-E] [-F] [-w] [-r] [-l] PATTERN [FILE...]",
         description="Prints every line that matches PATTERN. Works on files, or on text piped in with |.\n"
                     "PATTERN is a regular expression: . means any character, * means 'repeat', "
                     "^ is the start of a line and $ the end. Use -F to search for the exact text.",
         options=[("-i", "ignore upper/lower case"), ("-v", "show lines that do NOT match"),
                  ("-c", "only count matching lines"), ("-n", "show line numbers"),
                  ("-o", "show only the matching part"), ("-E", "extended regex: a|b, (ab)+ without backslashes"),
                  ("-F", "plain text, no regex"), ("-w", "whole words only"),
                  ("-r", "search every file in a folder"), ("-l", "only list the files that match"),
                  ("-e PATTERN", "add another pattern (lines matching any of them are shown)")],
         examples=[("grep \"Failed password\" /var/log/auth.log", "Every failed login"),
                   ("grep -c \"Failed password\" /var/log/auth.log", "How many there are"),
                   ("grep -i \"union select\" /var/log/shop/access.log", "SQL injection attempts"),
                   ("grep -E \"Failed|Accepted\" /var/log/auth.log", "Two patterns at once"),
                   ("grep -o \"from [0-9.]*\" /var/log/auth.log", "Only the 'from IP' part")],
         security="grep is the analyst's most used tool. Logs have thousands of lines; grep finds the "
                  "handful that matter in a second.")
def grep(sh, io, args):
    args = [a for a in args if not a.startswith(("--color", "--colour"))]
    try:
        pairs, rest = getopt.gnu_getopt(args, "ivcnoEFwrRlhHe:", GREP_LONG)
    except getopt.GetoptError as error:
        raise UsageError(f"grep: {error.msg}") from error
    opts = {key for key, _ in pairs}
    patterns = [value for key, value in pairs if key in ("-e", "--regexp")]
    if not patterns:
        if not rest:
            raise UsageError("grep: missing PATTERN. Example:  grep \"Failed\" /var/log/auth.log")
        patterns = [rest.pop(0)]

    has = lambda *names: any(n in opts for n in names)  # noqa: E731
    pattern = compile_pattern("grep", patterns, extended=has("-E", "--extended-regexp"),
                              fixed=has("-F", "--fixed-strings"), ignore_case=has("-i", "--ignore-case"),
                              word=has("-w", "--word-regexp"))
    invert, count_only = has("-v", "--invert-match"), has("-c", "--count")
    numbers, only = has("-n", "--line-number"), has("-o", "--only-matching")
    list_files, recursive = has("-l", "--files-with-matches"), has("-r", "-R", "--recursive")

    sources: list[tuple[str | None, str | None]] = []  # (shown name, real path); None = stdin
    status_error = False
    if not rest and recursive:
        rest = ["."]
    for target in rest:
        if target == "-":
            sources.append((None, None))
            continue
        path = sh.resolve(target)
        if recursive and sh.fs.is_dir(path):
            errors: list = []
            for found, node, _depth in sh.fs.walk(path, errors):
                if node["type"] == "file":
                    sources.append((posixpath.join(target, posixpath.relpath(found, path)), found))
            for bad, reason in errors:
                io.err(f"grep: {bad}: {reason}")
                status_error = True
        else:
            sources.append((target, path))
    if not rest:
        if io.stdin is None:
            io.err("grep: no input. Give a file name, e.g.  grep Failed /var/log/auth.log\n"
                   "      or pipe text in:   cat /var/log/auth.log | grep Failed")
            return 2
        sources = [(None, None)]

    show_names = (len(sources) > 1 or recursive) and not has("-h", "--no-filename") or has("-H", "--with-filename")
    selected_any = False
    try:
        for shown, path in sources:
            if path is None:
                text, binary = io.stdin or "", False
            else:
                try:
                    node = sh.fs.read(path)
                except FsError as error:
                    io.err(f"grep: {shown}: {error}")
                    status_error = True
                    continue
                text, binary = node.get("content", ""), bool(node.get("binary"))
            label = shown or "(standard input)"
            matches = 0
            for number, line in enumerate(split_lines(text), start=1):
                found = search(pattern, line) is not None
                if found == invert:
                    continue
                matches += 1
                if count_only or list_files or binary:
                    continue
                prefix = ""
                if show_names:
                    prefix += io.color(label, "35") + io.color(":", "36")
                if numbers:
                    prefix += io.color(str(number), "32") + io.color(":", "36")
                if only and not invert:
                    for match in finditer(pattern, line):
                        if match.group(0):
                            io.line(prefix + io.color(match.group(0), "01;31"))
                elif io.tty and not invert:
                    io.line(prefix + _highlight(io, pattern, line))
                else:
                    io.line(prefix + line)
            selected_any = selected_any or matches > 0
            if count_only:
                io.line((io.color(label, "35") + io.color(":", "36") if show_names else "") + str(matches))
            elif list_files and matches:
                io.line(io.color(label, "35"))
            elif binary and matches:
                io.line(f"grep: {label}: binary file matches")
    except SlowPattern:
        io.err(SLOW_MESSAGE.format(name="grep"))
        return 2
    if selected_any:
        return 0
    return 2 if status_error else 1


def _highlight(io, pattern, line: str) -> str:
    pieces, last = [], 0
    for match in finditer(pattern, line):
        if not match.group(0):
            continue
        pieces += [line[last:match.start()], io.color(match.group(0), "01;31")]
        last = match.end()
    return "".join(pieces) + line[last:]


# ------------------------------------------------------------------ counting and sorting

@command("wc", category="text", summary="Count lines, words and characters",
         usage="wc [-l] [-w] [-c] [FILE...]",
         options=[("-l", "count lines"), ("-w", "count words"), ("-c", "count characters (bytes)")],
         examples=[("wc -l /var/log/auth.log", "How many lines a log has"),
                   ("grep \"Failed password\" /var/log/auth.log | wc -l", "How many failed logins")],
         security="Counting answers the first question of any incident: how big is it?")
def wc(sh, io, args):
    opts, targets = getopts("wc", args, "lwcm")
    chosen = [k for k in ("-l", "-w", "-c") if k in opts or (k == "-c" and "-m" in opts)] or ["-l", "-w", "-c"]
    rows, status = [], 0
    for target in targets or [None]:
        text = read_input(sh, io, "wc", target)
        if text is None:
            status = 1
            continue
        counts = {"-l": text.count("\n"), "-w": len(text.split()), "-c": len(text.encode("utf-8"))}
        rows.append(([counts[k] for k in chosen], target))
    if len(rows) > 1:
        rows.append(([sum(r[0][i] for r in rows) for i in range(len(chosen))], "total"))
    if len(rows) == 1 and rows[0][1] is None and len(chosen) == 1:
        io.line(str(rows[0][0][0]))
        return status
    width = max([len(str(n)) for numbers, _ in rows for n in numbers] + [1])
    if any(name is None for _, name in rows) and len(chosen) > 1:
        width = max(width, 7)
    for numbers, name in rows:
        io.line(" ".join(f"{n:>{width}}" for n in numbers) + (f" {name}" if name else ""))
    return status


NUMBER = re.compile(r"^\s*(-?\d+(?:\.\d+)?)")


@command("sort", category="text", summary="Sort lines", usage="sort [-r] [-n] [-u] [-f] [-k N] [-t SEP] [FILE...]",
         options=[("-r", "reverse (biggest/last first)"), ("-n", "sort as numbers: 9 before 10"),
                  ("-u", "drop duplicate lines"), ("-f", "ignore upper/lower case"),
                  ("-k N", "sort by column N (columns are separated by spaces)"),
                  ("-t SEP", "columns are separated by SEP instead, e.g. -t :")],
         examples=[("sort -rn counts.txt", "Biggest numbers first"),
                   ("cut -d: -f1 /etc/passwd | sort", "Account names A to Z")],
         security="Sorting is half of 'top talkers' analysis: grep | sort | uniq -c | sort -rn")
def sort(sh, io, args):
    opts, targets = getopts("sort", args, "rnufk:t:")
    lines, status = [], 0
    for target in targets or [None]:
        text = read_input(sh, io, "sort", target)
        if text is None:
            status = 2
            continue
        lines += split_lines(text)

    separator = opts.get("-t")
    if separator is not None and len(separator) != 1:
        raise UsageError("sort: the separator after -t must be one character")
    start = end = None
    if "-k" in opts:
        spec = re.match(r"^(\d+)(?:,(\d+))?$", opts["-k"])
        if not spec or int(spec.group(1)) < 1:
            raise UsageError(f"sort: invalid field specification '{opts['-k']}'")
        start, end = int(spec.group(1)), int(spec.group(2)) if spec.group(2) else None

    def field(line: str) -> str:
        if start is None:
            return line
        parts = line.split(separator) if separator else line.split()
        chosen = parts[start - 1:end] if end else parts[start - 1:]
        return (separator or " ").join(chosen)

    def key(line: str):
        value = field(line)
        if "-f" in opts:
            value = value.lower()
        if "-n" in opts:
            number = NUMBER.match(value)
            return (float(number.group(1)) if number else 0.0, line)
        return (value, line)

    result = sorted(lines, key=key, reverse="-r" in opts)
    if "-u" in opts:
        seen, unique = set(), []
        for line in result:
            marker = key(line)[0]
            if marker not in seen:
                seen.add(marker)
                unique.append(line)
        result = unique
    for line in result:
        io.line(line)
    return status


@command("uniq", category="text", summary="Collapse repeated lines (use after sort)",
         usage="uniq [-c] [-d] [-u] [-i] [FILE]",
         description="Removes lines that repeat the line just above them. Because it only compares "
                     "NEIGHBOURS, you almost always run sort first.",
         options=[("-c", "put the number of repeats in front of each line"),
                  ("-d", "only show lines that were repeated"), ("-u", "only show lines that were not repeated"),
                  ("-i", "ignore upper/lower case")],
         examples=[("sort ips.txt | uniq -c", "How many times each IP appears"),
                   ("sort ips.txt | uniq -c | sort -rn", "The busiest IPs first")],
         security="sort | uniq -c turns thousands of log lines into a ranking: the attacker is usually at "
                  "the top.")
def uniq(sh, io, args):
    opts, targets = getopts("uniq", args, "cdui")
    text = read_input(sh, io, "uniq", targets[0] if targets else None)
    if text is None:
        return 1
    groups: list[list] = []
    for line in split_lines(text):
        compare = line.lower() if "-i" in opts else line
        if groups and groups[-1][2] == compare:
            groups[-1][1] += 1
        else:
            groups.append([line, 1, compare])
    for line, count, _ in groups:
        if ("-d" in opts and count < 2) or ("-u" in opts and count > 1):
            continue
        io.line(f"{count:>7} {line}" if "-c" in opts else line)


def _field_list(name: str, spec: str) -> list[tuple[int, int | None]]:
    ranges = []
    for part in spec.split(","):
        match = re.fullmatch(r"(\d*)-(\d*)|(\d+)", part)
        if not match or part == "-":
            raise UsageError(f"{name}: invalid field list '{spec}'")
        if match.group(3):
            ranges.append((int(match.group(3)), int(match.group(3))))
        else:
            ranges.append((int(match.group(1) or 1), int(match.group(2)) if match.group(2) else None))
    if any(a < 1 for a, _ in ranges):
        raise UsageError(f"{name}: fields are numbered from 1")
    return ranges


def _pick(items: list[str], ranges) -> list[str]:
    return [item for index, item in enumerate(items, start=1)
            if any(a <= index and (b is None or index <= b) for a, b in ranges)]


@command("cut", category="text", summary="Pick columns from each line",
         usage="cut -d SEP -f LIST [FILE...]   |   cut -c LIST [FILE...]",
         options=[("-d SEP", "the column separator (default: a tab)"),
                  ("-f LIST", "which columns: 1  or 1,3  or 2-4  or 3-"),
                  ("-c LIST", "which characters, e.g. -c 1-15")],
         examples=[("cut -d: -f1 /etc/passwd", "Only the user names"),
                   ("cut -d' ' -f1 /var/log/shop/access.log", "Only the IP column of a web log")])
def cut(sh, io, args):
    opts, targets = getopts("cut", args, "d:f:c:s")
    if "-f" not in opts and "-c" not in opts:
        raise UsageError("cut: you must specify a list of fields (-f) or characters (-c)")
    delimiter = opts.get("-d", "\t")
    if len(delimiter) != 1:
        raise UsageError("cut: the delimiter must be a single character")
    ranges = _field_list("cut", opts.get("-f") or opts.get("-c"))
    status = 0
    for target in targets or [None]:
        text = read_input(sh, io, "cut", target)
        if text is None:
            status = 1
            continue
        for line in split_lines(text):
            if "-c" in opts:
                io.line("".join(_pick(list(line), ranges)))
            elif delimiter not in line:
                if "-s" not in opts:
                    io.line(line)
            else:
                io.line(delimiter.join(_pick(line.split(delimiter), ranges)))
    return status


# ------------------------------------------------------------------ awk (field printing)

AWK_HELP = ("awk: CyberGuard Terminal awk prints fields only, for example:\n"
            "  awk '{print $1}' FILE            first column\n"
            "  awk '{print $1, $NF}' FILE       first and last column\n"
            "  awk '/Failed/ {print $11}' FILE  column 11 of lines containing Failed\n"
            "  awk -F: '{print $1}' /etc/passwd use : as the separator\n"
            "For counting, combine it with:  sort | uniq -c | sort -rn")
AWK_TOKEN = re.compile(r'\s*(\$\(NF-\d+\)|\$NF|\$\d+|NR|NF|"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|,)')


def _awk_items(text: str):
    items, i = [], 0
    while i < len(text):
        if text[i:].strip() == "":
            break
        match = AWK_TOKEN.match(text, i)
        if not match:
            raise UsageError(AWK_HELP)
        token = match.group(1)
        spaced = match.group(0)[0].isspace() if match.group(0) else False
        items.append((token, spaced))
        i = match.end()
    return items


def _awk_value(token: str, fields: list[str], line: str, nr: int) -> str:
    if token == "NR":
        return str(nr)
    if token == "NF":
        return str(len(fields))
    if token == "$NF":
        return fields[-1] if fields else ""
    if token.startswith("$(NF-"):
        index = len(fields) - int(token[5:-1])
        return fields[index - 1] if 1 <= index <= len(fields) else ""
    if token.startswith("$"):
        index = int(token[1:])
        return line if index == 0 else (fields[index - 1] if index <= len(fields) else "")
    if token.startswith('"'):
        return token[1:-1].replace('\\"', '"').replace("\\t", "\t").replace("\\n", "\n")
    return token


@command("awk", category="text", summary="Print chosen columns (fields) of each line",
         usage="awk [-F SEP] '[/PATTERN/] {print $N, ...}' [FILE...]",
         description="Splits every line into fields at spaces: $1 is the first field, $NF the last, $0 the "
                     "whole line. CyberGuard Terminal supports printing fields, an optional /pattern/ filter, "
                     "and simple conditions like  $9 == 500  or  NR > 1.",
         options=[("-F SEP", "split fields at SEP instead of spaces, e.g. -F:")],
         examples=[("awk '{print $1}' /var/log/shop/access.log", "IP address of every web request"),
                   ("awk '/Failed password/ {print $11}' /var/log/auth.log", "IPs of failed logins"),
                   ("awk '$9 == 500 {print $1, $7}' /var/log/shop/access.log", "Requests that crashed the app")],
         security="Logs are tables. awk turns a line into columns so you can pull out the IP, user or URL.")
def awk(sh, io, args):
    opts, rest = getopts("awk", args, "F:")
    if not rest:
        raise UsageError(AWK_HELP)
    program, targets = rest[0].strip(), rest[1:]
    separator = opts.get("-F")

    condition = None
    action = program
    match = re.fullmatch(r"(.*?)\s*\{\s*(.*?)\s*;?\s*\}", program, re.S)
    if match:
        condition, action = match.group(1).strip() or None, match.group(2)
    elif program.startswith("/") or re.match(r"^(\$|NR|NF)", program):
        condition, action = program, "print"
    if not re.match(r"^print\b", action):
        raise UsageError(AWK_HELP)
    items = _awk_items(action[5:]) or [("$0", False)]

    test = _awk_condition(condition) if condition else None
    status = 0
    nr = 0
    try:
        for target in targets or [None]:
            text = read_input(sh, io, "awk", target)
            if text is None:
                status = 2
                continue
            for line in split_lines(text):
                nr += 1
                if separator is None:
                    fields = line.split()
                elif len(separator) == 1:
                    fields = line.split(separator)
                else:
                    fields = re.split(re.escape(separator), line)
                if test and not test(fields, line, nr):
                    continue
                pieces, previous_was_value = [], False
                for token, _spaced in items:
                    if token == ",":
                        pieces.append(" ")
                        previous_was_value = False
                        continue
                    pieces.append(_awk_value(token, fields, line, nr))
                    previous_was_value = True
                io.line("".join(pieces))
    except SlowPattern:
        io.err(SLOW_MESSAGE.format(name="awk"))
        return 2
    return status


def _awk_condition(text: str):
    negate = text.startswith("!")
    regex_only = re.fullmatch(r"!?/(.*)/", text, re.S)
    if regex_only:
        pattern = compile_pattern("awk", [regex_only.group(1)], extended=True)
        return lambda fields, line, nr: (search(pattern, line) is not None) != negate
    field_match = re.fullmatch(r"(\$\d+|\$NF)\s*(!?~)\s*/(.*)/", text, re.S)
    if field_match:
        pattern = compile_pattern("awk", [field_match.group(3)], extended=True)
        wanted = field_match.group(2) == "~"
        return lambda fields, line, nr: (search(pattern, _awk_value(field_match.group(1), fields, line, nr))
                                         is not None) == wanted
    compare = re.fullmatch(r'(\$\d+|\$NF|NR|NF)\s*(==|!=|>=|<=|>|<)\s*("(?:[^"]*)"|-?\d+(?:\.\d+)?)', text)
    if not compare:
        raise UsageError(AWK_HELP)
    left, operator, right = compare.groups()
    numeric = not right.startswith('"')
    right_value = float(right) if numeric else right[1:-1]

    def check(fields, line, nr):
        value = _awk_value(left, fields, line, nr)
        if numeric:
            try:
                value = float(value)
            except ValueError:
                return operator == "!="
        return {"==": value == right_value, "!=": value != right_value, ">": value > right_value,
                "<": value < right_value, ">=": value >= right_value, "<=": value <= right_value}[operator]
    return check


# ------------------------------------------------------------------ tr, diff, tee

def _tr_set(name: str, spec: str) -> str:
    for posix, chars in {"[:upper:]": "A-Z", "[:lower:]": "a-z", "[:digit:]": "0-9",
                         "[:space:]": " \t\n", "[:alpha:]": "a-zA-Z"}.items():
        spec = spec.replace(posix, chars)
    spec = spec.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
    out, i = [], 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            low, high = ord(spec[i]), ord(spec[i + 2])
            if high < low or high - low > 1000:
                raise UsageError(f"{name}: invalid range '{spec[i:i + 3]}'")
            out += [chr(c) for c in range(low, high + 1)]
            i += 3
        else:
            out.append(spec[i])
            i += 1
    return "".join(out)


@command("tr", category="text", summary="Replace or delete characters", usage="tr [-d] [-s] SET1 [SET2]",
         options=[("-d", "delete the characters in SET1"), ("-s", "squeeze repeats into one")],
         examples=[("echo HELLO | tr A-Z a-z", "Lower case"), ("tr ',' '\\n' < list.csv", "Commas to new lines"),
                   ("tr -s ' ' < file", "Collapse runs of spaces")])
def tr(sh, io, args):
    opts, sets = getopts("tr", args, "ds")
    if not sets or (len(sets) < 2 and "-d" not in opts and "-s" not in opts):
        raise UsageError("tr: missing operand. Example:  echo hello | tr a-z A-Z")
    if io.stdin is None:
        io.err("tr: tr only reads piped input, e.g.  cat file | tr a-z A-Z")
        return 1
    text = io.stdin
    first = _tr_set("tr", sets[0])
    if "-d" in opts:
        text = "".join(c for c in text if c not in first)
        squeeze = _tr_set("tr", sets[1]) if len(sets) > 1 else ""
    else:
        if len(sets) > 1:
            second = _tr_set("tr", sets[1])
            second = (second + second[-1:] * len(first))[:len(first)] if second else ""
            text = text.translate(str.maketrans(first, second)) if second else text
            squeeze = second
        else:
            squeeze = first
    if "-s" in opts and squeeze:
        text = re.sub("([" + re.escape(squeeze) + r"])\1+", r"\1", text)
    io.out(text)


def _range(a: int, b: int) -> str:
    return str(a + 1) if b - a == 1 else f"{a + 1},{b}"


@command("diff", category="text", summary="Show the differences between two files",
         usage="diff [-u] FILE1 FILE2",
         description="Prints what changed. In the normal format, '<' lines are only in FILE1 and '>' lines "
                     "only in FILE2. With -u, '-' lines were removed and '+' lines were added.",
         options=[("-u", "unified format, like code reviews and git")],
         examples=[("diff hosts.bak /etc/hosts", "What changed in a config file")],
         security="Comparing a config file against a known-good copy reveals tampering, such as a new "
                  "line in /etc/hosts that sends a bank's name to an attacker's server.")
def diff(sh, io, args):
    opts, files = getopts("diff", args, "uq")
    if len(files) != 2:
        raise UsageError("diff: give exactly two files to compare")
    texts = []
    for target in files:
        text = read_input(sh, io, "diff", target)
        if text is None:
            return 2
        texts.append(split_lines(text))
    a, b = texts
    if a == b:
        return 0
    if "-q" in opts:
        io.line(f"Files {files[0]} and {files[1]} differ")
        return 1
    if "-u" in opts:
        for line in difflib.unified_diff(a, b, files[0], files[1], lineterm=""):
            code = "1" if line.startswith(("---", "+++")) else "32" if line.startswith("+") else \
                "31" if line.startswith("-") else "36" if line.startswith("@@") else ""
            io.line(io.color(line, code) if code else line)
        return 1
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if tag == "replace":
            io.line(f"{_range(i1, i2)}c{_range(j1, j2)}")
        elif tag == "delete":
            io.line(f"{_range(i1, i2)}d{j1}")
        else:
            io.line(f"{i1}a{_range(j1, j2)}")
        for line in a[i1:i2]:
            io.line(io.color(f"< {line}", "31"))
        if tag == "replace":
            io.line("---")
        for line in b[j1:j2]:
            io.line(io.color(f"> {line}", "32"))
    return 1


@command("tee", category="text", summary="Save piped text to a file AND show it", usage="tee [-a] FILE...",
         options=[("-a", "append instead of overwriting")],
         examples=[("grep Failed /var/log/auth.log | tee failed.txt", "See the result and keep a copy")])
def tee(sh, io, args):
    opts, targets = getopts("tee", args, "a")
    text = io.stdin or ""
    status = 0
    for target in targets:
        try:
            sh.fs.write(sh.resolve(target), text, append="-a" in opts)
        except FsError as error:
            io.err(f"tee: {target}: {error}")
            status = 1
    io.out(text)
    return status
