"""Files and folders: ls, cat, head, tail, less, touch, mkdir, cp, mv, rm, find, file, tree, stat."""

import fnmatch
import math
import posixpath
import re
from datetime import datetime

from app.cgos.commands import UsageError, command, getopts, int_arg
from app.cgos.vfs import FsError, IS_DIR, mode_bits, mode_string, node_size

DIR_COLOR = "01;34"
EXEC_COLOR = "01;32"
DEFAULT_MTIME = "2026-11-20T08:00:00"


# ------------------------------------------------------------------ shared helpers

def read_input(sh, io, name: str, path: str | None) -> str | None:
    """Read a file (or stdin for None / '-'). Prints the Linux-style error and returns None on failure."""
    if path is None or path == "-":
        if io.stdin is None:
            io.err(f"{name}: no input. Give a file name, or send text in with a pipe ( | ).")
            return None
        return io.stdin
    try:
        return sh.fs.read_text(sh.resolve(path))
    except FsError as error:
        io.err(f"{name}: {path}: {error}")
        return None


def split_lines(text: str) -> list[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def human_size(size: int) -> str:
    if size < 1024:
        return str(size)
    for unit in ("K", "M", "G"):
        size /= 1024
        if size < 1024 or unit == "G":
            return f"{math.ceil(size * 10) / 10:.1f}{unit}" if size < 10 else f"{math.ceil(size)}{unit}"
    return str(size)


def format_mtime(node: dict, now: datetime) -> str:
    when = datetime.fromisoformat(node.get("mtime", DEFAULT_MTIME))
    if when.year == now.year:
        return f"{when:%b} {when.day:>2} {when:%H:%M}"
    return f"{when:%b} {when.day:>2}  {when.year}"


def color_name(io, name: str, node: dict) -> str:
    if node["type"] == "dir":
        return io.color(name, DIR_COLOR)
    if mode_bits(node) & 0o111:
        return io.color(name, EXEC_COLOR)
    return name


def link_count(sh, path: str, node: dict) -> int:
    if node["type"] != "dir":
        return 1
    try:
        return 2 + sum(1 for n in sh.fs.list_dir(path) if sh.fs.is_dir(posixpath.join(path, n)))
    except FsError:
        return 2


# ------------------------------------------------------------------ ls

@command("ls", category="files", summary="List files in a folder",
         usage="ls [-l] [-a] [-h] [-R] [-t] [-r] [-S] [-1] [-d] [PATH...]",
         description="Lists the files and folders inside PATH (default: the current folder).\n"
                     "Names starting with a dot are hidden unless you add -a.",
         options=[("-l", "long format: permissions, owner, size, date"),
                  ("-a", "show hidden files (names starting with .)"),
                  ("-A", "like -a, but without . and .."), ("-h", "sizes like 4.0K instead of 4096"),
                  ("-R", "also list every folder inside, recursively"), ("-t", "newest first"),
                  ("-S", "biggest first"), ("-r", "reverse the order"), ("-1", "one name per line"),
                  ("-d", "show the folder itself, not what is inside it")],
         examples=[("ls -la", "Everything here, including hidden files, with details"),
                   ("ls -lh /var/log", "The log folder with readable sizes"),
                   ("ls -lt ~/evidence", "Most recently changed files first")],
         security="Hidden files (.name) are a classic place to hide tools and notes. Always use ls -la when "
                  "investigating a folder, and read the permissions column: who may read or change each file?")
def ls(sh, io, args):
    opts, targets = getopts("ls", args, "laAh1RtrSd", ["all", "almost-all", "human-readable"])
    flags = {
        "all": "-a" in opts or "--all" in opts, "almost": "-A" in opts or "--almost-all" in opts,
        "long": "-l" in opts, "human": "-h" in opts or "--human-readable" in opts,
        "one": "-1" in opts, "recursive": "-R" in opts, "time": "-t" in opts,
        "reverse": "-r" in opts, "size": "-S" in opts, "dir_only": "-d" in opts,
    }
    targets = targets or ["."]
    status = 0
    loose, folders = [], []
    for target in targets:
        path = sh.resolve(target)
        try:
            node = sh.fs.stat(path)
        except FsError as error:
            io.err(f"ls: cannot access '{target}': {error}")
            status = 2
            continue
        if node["type"] == "dir" and not flags["dir_only"]:
            folders.append((target, path))
        else:
            loose.append((target, path, node))

    if loose:
        _render(sh, io, _sorted(loose, flags), flags, show_total=False)
    show_headers = len(targets) > 1 or flags["recursive"] or bool(loose)
    first = not loose
    for target, path in folders:
        status = max(status, _list_folder(sh, io, target, path, flags, show_headers, first))
        first = False
    return status


def _sorted(entries, flags):
    if flags["time"]:
        entries = sorted(entries, key=lambda e: e[2].get("mtime", DEFAULT_MTIME), reverse=True)
    elif flags["size"]:
        entries = sorted(entries, key=lambda e: node_size(e[2]), reverse=True)
    else:
        entries = sorted(entries, key=lambda e: (e[0].lstrip(".").lower() or e[0], e[0]))
    return list(reversed(entries)) if flags["reverse"] else entries


def _list_folder(sh, io, shown, path, flags, show_header, first) -> int:
    if show_header:
        io.line(("" if first else "\n") + f"{shown}:")
    try:
        names = sh.fs.list_dir(path)
    except FsError as error:
        io.err(f"ls: cannot open directory '{shown}': {error}")
        return 2
    entries = []
    if flags["all"]:
        entries += [(".", path, sh.fs.get(path)), ("..", posixpath.dirname(path), sh.fs.get(posixpath.dirname(path)))]
    for name in names:
        if name.startswith(".") and not (flags["all"] or flags["almost"]):
            continue
        child = posixpath.join(path, name)
        entries.append((name, child, sh.fs.get(child)))
    dots = [e for e in entries if e[0] in (".", "..")]
    entries = dots + _sorted([e for e in entries if e[0] not in (".", "..")], flags)
    _render(sh, io, entries, flags, show_total=True)

    status = 0
    if flags["recursive"]:
        for name, child, node in entries:
            if node["type"] == "dir" and name not in (".", ".."):
                status = max(status, _list_folder(sh, io, posixpath.join(shown, name), child, flags, True, False))
    return status


def _render(sh, io, entries, flags, show_total):
    if not flags["long"]:
        names = [color_name(io, name, node) for name, _path, node in entries]
        if not names:
            return
        if io.tty and not flags["one"]:
            io.line("  ".join(names))
        else:
            for name in names:
                io.line(name)
        return

    now = sh.clock()
    rows = []
    for name, path, node in entries:
        size = node_size(node)
        rows.append((mode_string(node), str(link_count(sh, path, node)), node.get("owner", "root"),
                     node.get("group", "root"), human_size(size) if flags["human"] else str(size),
                     format_mtime(node, now), color_name(io, name, node)))
    if show_total:
        blocks = sum(math.ceil(node_size(node) / 4096) * 4 for _n, _p, node in entries)
        io.line(f"total {human_size(blocks * 1024) if flags['human'] else blocks}")
    widths = [max(len(r[i]) for r in rows) for i in range(5)]
    for mode, links, owner, group, size, when, name in rows:
        io.line(f"{mode} {links:>{widths[1]}} {owner:<{widths[2]}} {group:<{widths[3]}} "
                f"{size:>{widths[4]}} {when} {name}")


# ------------------------------------------------------------------ reading files

@command("cat", category="files", summary="Print a file", usage="cat [-n] [FILE...]",
         description="Prints the whole content of each FILE. With no file, prints what is piped in.",
         options=[("-n", "number every line")],
         examples=[("cat README.txt", "Read a file"), ("cat -n /etc/hosts", "With line numbers")],
         security="Reading configuration and log files is most of an analyst's day. For big files use "
                  "head, tail or grep instead.")
def cat(sh, io, args):
    opts, targets = getopts("cat", args, "n")
    status = 0
    number = 1
    for target in targets or [None]:
        text = read_input(sh, io, "cat", target)
        if text is None:
            status = 1
            continue
        if "-n" in opts:
            for line in split_lines(text):
                io.line(f"{number:>6}\t{line}")
                number += 1
        else:
            io.out(text)
    return status


def _shorthand_count(args: list[str]) -> list[str]:
    """`head -5` means `head -n 5`."""
    return [item for arg in args for item in (["-n", arg[1:]] if re.fullmatch(r"-\d+", arg) else [arg])]


def _head_tail(name, sh, io, args, pick):
    opts, targets = getopts(name, _shorthand_count(args), "n:c:q")
    raw = opts.get("-n", "10")
    from_start = name == "tail" and raw.startswith("+")
    count = int_arg(name, raw.lstrip("+"), "number of lines")
    if count < 0:
        raise UsageError(f"{name}: invalid number of lines: '{raw}'")
    status = 0
    for index, target in enumerate(targets or [None]):
        text = read_input(sh, io, name, target)
        if text is None:
            status = 1
            continue
        if len(targets) > 1 and "-q" not in opts:
            io.line(("" if index == 0 else "\n") + f"==> {target} <==")
        if "-c" in opts:
            n = int_arg(name, opts["-c"], "number of bytes")
            io.out(text[:n] if name == "head" else text[-n:] if n else "")
            continue
        lines = split_lines(text)
        for line in pick(lines, count, from_start):
            io.line(line)
    return status


@command("head", category="files", summary="Show the first lines of a file",
         usage="head [-n N] [FILE...]",
         options=[("-n N", "show the first N lines (default 10); 'head -5' also works"),
                  ("-c N", "show the first N characters")],
         examples=[("head /var/log/auth.log", "Look at the format of a log before searching it"),
                   ("head -n 3 /etc/passwd", "First three accounts")],
         security="Always look at the first lines of an unknown log first: it tells you which column holds "
                  "the time, the IP address and the event.")
def head(sh, io, args):
    return _head_tail("head", sh, io, args, lambda lines, n, _s: lines[:n])


@command("tail", category="files", summary="Show the last lines of a file",
         usage="tail [-n N|+N] [FILE...]",
         options=[("-n N", "show the last N lines (default 10)"), ("-n +N", "show everything from line N on"),
                  ("-c N", "show the last N characters")],
         examples=[("tail -n 20 /var/log/auth.log", "The 20 most recent log entries"),
                   ("tail -n +2 data.csv", "Skip a header line")],
         security="Logs grow at the bottom, so the newest events are at the end: tail shows them.")
def tail(sh, io, args):
    return _head_tail("tail", sh, io, args,
                      lambda lines, n, from_start: lines[max(0, n - 1):] if from_start else (lines[-n:] if n else []))


@command("less", category="files", summary="Read a long file", usage="less FILE", aliases=("more",),
         description="On a real system, less shows a file one screen at a time. CyberGuard Terminal prints it in "
                     "full; scroll the terminal to read it.")
def less(sh, io, args):
    _opts, targets = getopts("less", args, "NSR")
    status = 0
    for target in targets or [None]:
        text = read_input(sh, io, "less", target)
        if text is None:
            status = 1
            continue
        io.out(text)
    if io.tty and status == 0:
        io.line(io.color("(less: shown in full. Scroll up to read, or use head, tail and grep.)", "2"))
    return status


# ------------------------------------------------------------------ changing files

@command("touch", category="files", summary="Create an empty file (or update its time)",
         usage="touch FILE...",
         examples=[("touch findings.txt", "Create an empty notes file")])
def touch(sh, io, args):
    if not args:
        raise UsageError("touch: missing file operand")
    status = 0
    for target in args:
        try:
            sh.fs.touch(sh.resolve(target))
        except FsError as error:
            io.err(f"touch: cannot touch '{target}': {error}")
            status = 1
    return status


@command("mkdir", category="files", summary="Create a folder", usage="mkdir [-p] FOLDER...",
         options=[("-p", "also create missing parent folders, and do not complain if it exists")],
         examples=[("mkdir -p cases/CG-1123", "Create a folder for a case")])
def mkdir(sh, io, args):
    opts, targets = getopts("mkdir", args, "pv")
    if not targets:
        raise UsageError("mkdir: missing operand")
    status = 0
    for target in targets:
        path = sh.resolve(target)
        try:
            if "-p" in opts:
                parts = path.strip("/").split("/")
                for i in range(1, len(parts) + 1):
                    partial = "/" + "/".join(parts[:i])
                    if not sh.fs.exists(partial):
                        sh.fs.mkdir(partial)
                    elif not sh.fs.is_dir(partial):
                        raise FsError("File exists")
            else:
                sh.fs.mkdir(path)
        except FsError as error:
            io.err(f"mkdir: cannot create directory '{target}': {error}")
            status = 1
    return status


def _copy_tree(sh, src: str, dst: str) -> None:
    node = sh.fs.stat(src)
    if node["type"] == "dir":
        if not sh.fs.exists(dst):
            sh.fs.mkdir(dst)
        for name in sh.fs.list_dir(src):
            _copy_tree(sh, posixpath.join(src, name), posixpath.join(dst, name))
    else:
        sh.fs.copy_node(src, dst)


def _destination(sh, sources: list[str], target: str, name: str) -> tuple[str, bool]:
    dest = sh.resolve(target)
    into = sh.fs.is_dir(dest)
    if len(sources) > 1 and not into:
        raise UsageError(f"{name}: target '{target}' is not a directory")
    return dest, into


@command("cp", category="files", summary="Copy files", usage="cp [-r] SOURCE... DESTINATION",
         options=[("-r", "copy folders and everything inside them")],
         examples=[("cp /var/log/auth.log ~/evidence/", "Keep a copy of a log as evidence"),
                   ("cp -r notes notes-backup", "Copy a whole folder")],
         security="Investigators work on COPIES of evidence and keep the original untouched, "
                  "so nobody can say the evidence was changed.")
def cp(sh, io, args):
    opts, items = getopts("cp", args, "rRv", ["recursive"])
    if len(items) < 2:
        raise UsageError("cp: missing destination file operand")
    recursive = any(k in opts for k in ("-r", "-R", "--recursive"))
    *sources, target = items
    dest, into = _destination(sh, sources, target, "cp")
    status = 0
    for source in sources:
        src = sh.resolve(source)
        final = posixpath.join(dest, posixpath.basename(src)) if into else dest
        try:
            node = sh.fs.stat(src)
            if node["type"] == "dir" and not recursive:
                io.err(f"cp: -r not specified; omitting directory '{source}'")
                status = 1
                continue
            if final == src or final.startswith(src + "/"):
                io.err(f"cp: cannot copy '{source}' into itself")
                status = 1
                continue
            _copy_tree(sh, src, final)
        except FsError as error:
            io.err(f"cp: cannot copy '{source}': {error}")
            status = 1
    return status


@command("mv", category="files", summary="Move or rename files", usage="mv SOURCE... DESTINATION",
         examples=[("mv draft.txt report.txt", "Rename a file"), ("mv report.txt cases/", "Move it into a folder")])
def mv(sh, io, args):
    _opts, items = getopts("mv", args, "vf")
    if len(items) < 2:
        raise UsageError("mv: missing destination file operand")
    *sources, target = items
    dest, into = _destination(sh, sources, target, "mv")
    status = 0
    for source in sources:
        src = sh.resolve(source)
        final = posixpath.join(dest, posixpath.basename(src)) if into else dest
        try:
            node = sh.fs.stat(src)
            if final == src:
                continue
            if final.startswith(src + "/"):
                raise FsError("Invalid argument")
            sh.fs._check_can_remove(src, node)  # moving away needs the same rights as deleting
            if sh.fs.exists(final) and sh.fs.is_dir(final) != (node["type"] == "dir"):
                raise FsError(IS_DIR if sh.fs.is_dir(final) else "Not a directory")
            _copy_tree(sh, src, final)
            errors: list = []
            sh.fs.remove_tree(src, errors)
        except FsError as error:
            io.err(f"mv: cannot move '{source}' to '{target}': {error}")
            status = 1
    return status


@command("rm", category="files", summary="Delete files", usage="rm [-r] [-f] FILE...",
         options=[("-r", "delete folders and everything inside them"),
                  ("-f", "do not complain about files that do not exist")],
         examples=[("rm old.txt", "Delete a file"), ("rm -r drafts", "Delete a folder")],
         description="There is no recycle bin on Linux: deleted means gone. In the CyberGuard Terminal only your own "
                     "practice files can be deleted, and 'cg reset' restores the machine.",
         security="Attackers delete logs to hide their tracks (anti-forensics). That is why real systems "
                  "send a copy of every log to a separate server the attacker cannot reach.")
def rm(sh, io, args):
    opts, targets = getopts("rm", args, "rRfiv", ["recursive", "force", "no-preserve-root"])
    recursive = any(k in opts for k in ("-r", "-R", "--recursive"))
    force = "-f" in opts or "--force" in opts
    if not targets:
        if force:
            return 0
        raise UsageError("rm: missing operand")
    status = 0
    for target in targets:
        path = sh.resolve(target)
        if path == "/" and recursive and "--no-preserve-root" not in opts:
            io.err("rm: it is dangerous to operate recursively on '/'\n"
                   "rm: use --no-preserve-root to override this failsafe")
            status = 1
            continue
        try:
            node = sh.fs.stat(path)
        except FsError as error:
            if not force:
                io.err(f"rm: cannot remove '{target}': {error}")
                status = 1
            continue
        if node["type"] == "dir" and not recursive:
            io.err(f"rm: cannot remove '{target}': Is a directory")
            status = 1
            continue
        if node["type"] == "dir":
            errors: list = []
            sh.fs.remove_tree(path, errors)
            for bad_path, reason in errors[:200]:
                io.err(f"rm: cannot remove '{bad_path}': {reason}")
            if len(errors) > 200:
                io.err(f"rm: ... and {len(errors) - 200} more")
            status = 1 if errors else status
        else:
            try:
                sh.fs.remove(path)
            except FsError as error:
                io.err(f"rm: cannot remove '{target}': {error}")
                status = 1
    return status


@command("rmdir", category="files", summary="Delete an empty folder", usage="rmdir FOLDER...")
def rmdir(sh, io, args):
    if not args:
        raise UsageError("rmdir: missing operand")
    status = 0
    for target in args:
        path = sh.resolve(target)
        try:
            if not sh.fs.is_dir(path):
                sh.fs.stat(path)
                raise FsError("Not a directory")
            sh.fs.remove(path)
        except FsError as error:
            io.err(f"rmdir: failed to remove '{target}': {error}")
            status = 1
    return status


# ------------------------------------------------------------------ finding and inspecting

@command("find", category="files", summary="Search for files by name or type",
         usage="find [PATH...] [-name PATTERN] [-iname PATTERN] [-type f|d] [-maxdepth N] [-user NAME] [-empty]",
         options=[("-name PATTERN", "names matching a pattern, e.g. '*.log' (use quotes)"),
                  ("-iname PATTERN", "like -name but ignoring upper/lower case"),
                  ("-type f / -type d", "only files / only folders"),
                  ("-maxdepth N", "do not go deeper than N folders"),
                  ("-user NAME", "files owned by NAME"), ("-empty", "empty files and folders")],
         examples=[("find / -name '*.log'", "Every log file on the machine"),
                   ("find ~ -name '.*' -type f", "Hidden files in your home folder"),
                   ("find /home -user trainee", "Everything one user owns")],
         security="find is how responders sweep a machine for suspicious files: recently added scripts, "
                  "hidden files, or files owned by an unexpected user.")
def find(sh, io, args):
    roots = []
    while args and not args[0].startswith("-"):
        roots.append(args.pop(0))
    tests, max_depth = [], 64
    i = 0
    while i < len(args):
        flag = args[i]
        needs_value = flag in ("-name", "-iname", "-type", "-maxdepth", "-user")
        if needs_value and i + 1 >= len(args):
            raise UsageError(f"find: missing argument to '{flag}'")
        value = args[i + 1] if needs_value else None
        if flag == "-name":
            tests.append(lambda p, n, v=value: fnmatch.fnmatchcase(posixpath.basename(p) or "/", v))
        elif flag == "-iname":
            tests.append(lambda p, n, v=value.lower(): fnmatch.fnmatchcase((posixpath.basename(p) or "/").lower(), v))
        elif flag == "-type":
            if value not in ("f", "d"):
                raise UsageError(f"find: unknown argument to -type: {value}")
            tests.append(lambda p, n, v=value: (n["type"] == "dir") == (v == "d"))
        elif flag == "-maxdepth":
            max_depth = int_arg("find", value, "depth")
        elif flag == "-user":
            tests.append(lambda p, n, v=value: n.get("owner") == v)
        elif flag == "-empty":
            tests.append(lambda p, n: (not sh.fs.list_dir(p)) if n["type"] == "dir" else node_size(n) == 0)
        elif flag == "-print":
            pass
        else:
            raise UsageError(f"find: unknown predicate '{flag}'")
        i += 2 if needs_value else 1

    status = 0
    for root in roots or ["."]:
        real = sh.resolve(root)
        errors: list = []
        try:
            for path, node, depth in sh.fs.walk(real, errors, max_depth):
                if depth > max_depth:
                    continue
                if all(test(path, node) for test in tests):
                    shown = root if path == real else posixpath.join(root, posixpath.relpath(path, real))
                    io.line(shown)
        except FsError as error:
            io.err(f"find: '{root}': {error}")
            status = 1
        for bad, reason in errors:
            shown = posixpath.join(root, posixpath.relpath(bad, real)) if bad != real else root
            io.err(f"find: '{shown}': {reason}")
            status = 1
    return status


def describe(node: dict) -> str:
    if node["type"] == "dir":
        return "directory"
    if node.get("kind"):
        return node["kind"]
    content = node.get("content", "")
    if not content:
        return "empty"
    if node.get("binary"):
        return "data"
    if content.startswith("#!/bin/bash"):
        return "Bourne-Again shell script, ASCII text executable"
    if content.startswith("#!"):
        return "script, ASCII text executable"
    lowered = content[:200].lower()
    if lowered.startswith("<!doctype html") or lowered.startswith("<html"):
        return "HTML document, ASCII text"
    if content.lstrip().startswith(("{", "[")) and content.rstrip().endswith(("}", "]")):
        return "JSON text data"
    text = "ASCII text" if content.isascii() else "Unicode text, UTF-8 text"
    if any(len(line) > 300 for line in content.split("\n")):
        text += ", with very long lines"
    return text


@command("file", category="files", summary="Tell what kind of file something really is",
         usage="file FILE...",
         description="Looks at the CONTENT of a file (its first bytes, called 'magic numbers'), not at its name, "
                     "and says what it really is.",
         examples=[("file ~/evidence/*", "Check every file in the evidence folder")],
         security="Attackers rename programs to look harmless, like 'invoice.pdf'. The name can lie; the "
                  "content cannot. file sees through the disguise.")
def file_(sh, io, args):
    if not args:
        raise UsageError("file: missing file operand")
    width = max(len(a) for a in args) + 1
    status = 0
    for target in args:
        path = sh.resolve(target)
        try:
            node = sh.fs.stat(path)
            if node["type"] != "dir":
                node = sh.fs.read(path)
            io.line(f"{target + ':':<{width}} {describe(node)}")
        except FsError as error:
            io.line(f"{target + ':':<{width}} cannot open '{target}' ({error})")
            status = 1
    return status


@command("tree", category="files", summary="Draw a folder and everything inside it",
         usage="tree [-a] [-L DEPTH] [FOLDER]",
         options=[("-a", "include hidden files"), ("-L N", "go at most N levels deep")],
         examples=[("tree ~", "Your home folder as a tree"), ("tree -L 1 /", "Top level of the machine")])
def tree(sh, io, args):
    opts, targets = getopts("tree", args, "aL:d")
    depth_limit = int_arg("tree", opts["-L"], "level") if "-L" in opts else 64
    root = targets[0] if targets else "."
    path = sh.resolve(root)
    try:
        sh.fs.enter(path)
    except FsError as error:
        io.err(f"{root} [error opening dir: {error}]")
        return 2
    counts = {"dirs": 0, "files": 0}
    io.line(io.color(root, DIR_COLOR))

    def draw(folder: str, prefix: str, depth: int):
        if depth > depth_limit:
            return
        try:
            names = [n for n in sh.fs.list_dir(folder) if "-a" in opts or not n.startswith(".")]
        except FsError:
            return
        if "-d" in opts:
            names = [n for n in names if sh.fs.is_dir(posixpath.join(folder, n))]
        for index, name in enumerate(names):
            child = posixpath.join(folder, name)
            node = sh.fs.get(child)
            last = index == len(names) - 1
            io.line(f"{prefix}{'└── ' if last else '├── '}{color_name(io, name, node)}")
            if node["type"] == "dir":
                counts["dirs"] += 1
                draw(child, prefix + ("    " if last else "│   "), depth + 1)
            else:
                counts["files"] += 1

    draw(path, "", 1)
    io.line(f"\n{counts['dirs']} directories, {counts['files']} files")


@command("stat", category="files", summary="Show a file's details and permissions", usage="stat FILE...",
         security="stat shows exactly who owns a file and who may read or change it: the first thing to "
                  "check when sensitive data leaked.")
def stat(sh, io, args):
    if not args:
        raise UsageError("stat: missing operand")
    status = 0
    for target in args:
        try:
            node = sh.fs.stat(sh.resolve(target))
        except FsError as error:
            io.err(f"stat: cannot statx '{target}': {error}")
            status = 1
            continue
        kind = "directory" if node["type"] == "dir" else ("regular empty file" if not node_size(node)
                                                          else "regular file")
        owner, group = node.get("owner", "root"), node.get("group", "root")
        uid, gid = sh.machine.uids.get(owner, 0), sh.machine.gids.get(group, 0)
        when = datetime.fromisoformat(node.get("mtime", DEFAULT_MTIME))
        io.line(f"  File: {target}")
        io.line(f"  Size: {node_size(node):<10}\tBlocks: {math.ceil(node_size(node) / 4096) * 8:<10} "
                f"IO Block: 4096   {kind}")
        io.line(f"Access: ({mode_bits(node):04o}/{mode_string(node)})  Uid: ({uid:>5}/{owner:>8})   "
                f"Gid: ({gid:>5}/{group:>8})")
        io.line(f"Modify: {when:%Y-%m-%d %H:%M:%S}.000000000 +0530")
    return status
