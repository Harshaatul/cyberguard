"""
The shell: runs a parsed line, connects pipes and redirects, and enforces the limits.

Limits (so one learner can never slow the server down):
- 512 characters per line, 20 commands per line, 10 commands per pipe
- 1 MB of output per command inside a pipe, 200 KB sent back to the screen
- 2 seconds of work per line
Commands are Python functions from app/cgos/commands. Nothing is ever executed for real.
"""

import fnmatch
import logging
import posixpath
import re
import time
from dataclasses import dataclass, field
from datetime import datetime

from app.cgos.commands import REGISTRY, UNAVAILABLE, UsageError
from app.cgos.parser import STATUS_MARK, Command, ParseError, Pipeline, Word, parse
from app.cgos.vfs import FsError, VirtualFS

logger = logging.getLogger("cyberguard.cgos")

MAX_LINE = 512
MAX_COMMANDS_PER_LINE = 20
MAX_PIPE_LENGTH = 10
MAX_STREAM = 1_000_000
MAX_SCREEN = 200_000
TIME_BUDGET_SECONDS = 2.0

ANSI = re.compile(r"\x1b\[[0-9;]*m")
GLOB_ESCAPE = re.compile(r"\[([*?\[])\]")


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text)


class OutputLimit(Exception):
    pass


class TimeLimit(Exception):
    pass


class IO:
    """What a command reads from and writes to. `tty` is True when output goes to the screen."""

    def __init__(self, shell: "Shell", stdin: str | None, tty: bool, err_sink=None):
        self.shell = shell
        self.stdin = stdin
        self.tty = tty
        self._chunks: list[tuple[bool, str]] = []  # (is_error, text) in the order they were written
        self._size = 0
        self._err_sink = err_sink  # None: keep errors in order with the output (for the screen)

    def out(self, text: str) -> None:
        self._size += len(text)
        if self._size > MAX_STREAM:
            raise OutputLimit()
        self._chunks.append((False, text))
        self.shell.tick()

    def line(self, text: str = "") -> None:
        self.out(text + "\n")

    def err(self, text: str) -> None:
        text = text if text.endswith("\n") else text + "\n"
        if self._err_sink is None:
            self._chunks.append((True, text))
        else:
            self._err_sink(text)

    def color(self, text: str, code: str) -> str:
        """Colour only when a person will see it, like real ls/grep (pipes get plain text)."""
        return f"\x1b[{code}m{text}\x1b[0m" if self.tty and text else text

    @property
    def output(self) -> str:
        """Standard output only: what a pipe or a redirect receives."""
        return "".join(text for is_error, text in self._chunks if not is_error)

    @property
    def screen(self) -> str:
        """Output and errors interleaved, as a person would see them in a real terminal."""
        return "".join(text for _is_error, text in self._chunks)


@dataclass
class PipelineResult:
    commands: list[str]
    output: str           # what reached the screen, without colour codes
    exit_code: int
    files_read: set[str]
    line: str = ""


@dataclass
class LineResult:
    output: str
    exit_code: int
    pipelines: list[PipelineResult] = field(default_factory=list)
    clear: bool = False
    reset_requested: bool = False
    valid_commands: int = 0


class Shell:
    def __init__(self, *, fs: VirtualFS, machine, cwd: str, history: list[str], hooks=None,
                 clock=None, oldpwd: str | None = None):
        self.fs = fs
        self.machine = machine
        self.user = machine.user
        self.cwd = cwd if fs.is_dir(cwd) else machine.user["home"]
        self.history = history
        self.hooks = hooks
        self.clock = clock or datetime.now
        home = machine.user["home"]
        self.env = {
            "HOME": home, "USER": self.user["name"], "LOGNAME": self.user["name"],
            "SHELL": "/bin/bash", "PATH": "/usr/local/bin:/usr/bin:/bin", "HOSTNAME": machine.hostname,
            "PWD": self.cwd, "OLDPWD": oldpwd or self.cwd, "TERM": "xterm-256color", "LANG": "en_IN.UTF-8",
            "TZ": "Asia/Kolkata", "?": "0",
        }
        self.clear_screen = False
        self.reset_requested = False
        self._screen: list[str] = []
        self._screen_size = 0
        self._truncated = False
        self._deadline = 0.0
        self._valid = 0

    # ------------------------------------------------------------------ helpers for commands

    def resolve(self, path: str) -> str:
        return VirtualFS.resolve(path, self.cwd)

    def display_cwd(self) -> str:
        home = self.user["home"]
        if self.cwd == home:
            return "~"
        if self.cwd.startswith(home + "/"):
            return "~" + self.cwd[len(home):]
        return self.cwd

    def set_cwd(self, path: str) -> None:
        self.env["OLDPWD"] = self.cwd
        self.cwd = path
        self.env["PWD"] = path

    def tick(self) -> None:
        if time.monotonic() > self._deadline:
            raise TimeLimit()

    def screen_write(self, text: str) -> None:
        if not text or self._truncated:
            return
        room = MAX_SCREEN - self._screen_size
        if len(text) > room:
            text = text[:max(0, room)] + "\n\x1b[33m[output cut: CyberGuard Terminal shows at most 200 KB. " \
                                         "Narrow it down with grep, head or tail.]\x1b[0m\n"
            self._truncated = True
        self._screen.append(text)
        self._screen_size += len(text)

    # ------------------------------------------------------------------ running

    def run_line(self, line: str) -> LineResult:
        self._deadline = time.monotonic() + TIME_BUDGET_SECONDS
        if len(line) > MAX_LINE:
            self.screen_write(f"cgos: line too long ({len(line)} characters; the limit is {MAX_LINE})\n")
            return self._result(2, [])
        try:
            pipelines = parse(line, self.env)
        except ParseError as error:
            self.screen_write(f"cgos: {error}\n")
            return self._result(2, [])
        if sum(len(p.commands) for p in pipelines) > MAX_COMMANDS_PER_LINE:
            self.screen_write(f"cgos: too many commands in one line (limit {MAX_COMMANDS_PER_LINE})\n")
            return self._result(2, [])
        if any(len(p.commands) > MAX_PIPE_LENGTH for p in pipelines):
            self.screen_write(f"cgos: pipe too long (limit {MAX_PIPE_LENGTH} commands)\n")
            return self._result(2, [])

        status = 0
        results: list[PipelineResult] = []
        for pipeline in pipelines:
            if (pipeline.connector == "&&" and status != 0) or (pipeline.connector == "||" and status == 0):
                continue
            result = self._run_pipeline(pipeline)
            results.append(result)
            status = result.exit_code
            self.env["?"] = str(status)
            if result.exit_code == 124:  # stopped for taking too long: do not run the rest
                break
        return self._result(status, results)

    def _result(self, status: int, results: list[PipelineResult]) -> LineResult:
        return LineResult(output="".join(self._screen), exit_code=status, pipelines=results,
                          clear=self.clear_screen, reset_requested=self.reset_requested,
                          valid_commands=self._valid)

    def _run_pipeline(self, pipeline: Pipeline) -> PipelineResult:
        self.fs.files_read = set()
        names: list[str] = []
        data: str | None = None
        status = 0
        shown = ""
        for index, command in enumerate(pipeline.commands):
            last = index == len(pipeline.commands) - 1
            argv = self.expand(command.words)
            if not argv:
                data, status = "", 0
                continue
            names.append(posixpath.basename(argv[0]))
            stdin = data if index > 0 else None
            stdout, screen, status = self._run_command(command, argv, stdin, tty=last and command.stdout is None)
            if last:
                self.screen_write(screen)
                shown = stdout if command.stdout is None else ""
            else:
                data = stdout
            if status == 124:
                break
        return PipelineResult(commands=names, output=strip_ansi(shown), exit_code=status,
                              files_read=set(self.fs.files_read))

    def _run_command(self, command: Command, argv: list[str], stdin: str | None, tty: bool
                     ) -> tuple[str, str, int]:
        """Run one command. Returns (stdout, what the screen shows, exit code)."""
        errors: list[str] = []
        if command.stdin is not None:
            path = self.expand_one(command.stdin)
            try:
                stdin = self.fs.read_text(self.resolve(path))
            except FsError as error:
                self.screen_write(f"cgos: {path}: {error}\n")
                return "", "", 1

        if command.stderr is not None:
            err_sink = errors.append                  # 2> file
        elif command.stderr_to_stdout:
            err_sink = None                           # 2>&1: errors travel with the output
        elif tty:
            err_sink = None                           # last command: keep errors in order on screen
        else:
            err_sink = self.screen_write              # earlier in a pipe: errors go straight to the screen
        io = IO(self, stdin, tty, err_sink)
        status = self.execute(argv, io)
        stdout = io.screen if command.stderr_to_stdout else io.output
        screen = io.screen if tty else ""

        target = ""
        try:
            if command.stdout is not None:
                target = self.expand_one(command.stdout)
                self.fs.write(self.resolve(target), strip_ansi(stdout), append=command.stdout_append)
                stdout = ""
            if command.stderr is not None:
                target = self.expand_one(command.stderr)
                self.fs.write(self.resolve(target), "".join(errors), append=command.stderr_append)
        except FsError as error:
            self.screen_write(f"cgos: {target}: {error}\n")
            return "", "", 1
        return stdout, screen, status

    def execute(self, argv: list[str], io: IO) -> int:
        name, args = argv[0], argv[1:]
        spec = REGISTRY.get(name)
        if spec is None and "/" in name:
            path = self.resolve(name)
            builtin = posixpath.basename(path)
            if posixpath.dirname(path) in ("/usr/bin", "/bin") and builtin in REGISTRY:
                spec = REGISTRY[builtin]
            elif self.fs.exists(path):
                io.err(f"cgos: {name}: cannot run it. CyberGuard Terminal is a safe simulator: it never "
                       "runs programs or scripts. Try 'file' or 'cat' to inspect it instead.")
                return 126
            else:
                io.err(f"cgos: {name}: No such file or directory")
                return 127
        if spec is None:
            hint = UNAVAILABLE.get(name)
            io.err(f"cgos: {name}: command not found" + (f"\n{hint}" if hint else
                   ". Type 'help' to see the commands this machine has."))
            return 127
        try:
            status = spec.func(self, io, args) or 0
        except UsageError as error:
            io.err(f"{error}\nTry 'man {spec.name}' for help.")
            status = 2
        except OutputLimit:
            io.err(f"{name}: output too large (more than 1 MB). Narrow it down with grep, head or tail.")
            status = 1
        except TimeLimit:
            io.err(f"{name}: stopped because it took longer than {TIME_BUDGET_SECONDS:g} seconds.")
            status = 124
        except Exception:  # a bug in one command must never break the terminal
            logger.exception("CyberGuard Terminal command failed: %s", argv)
            io.err(f"{name}: internal error in the CyberGuard Terminal (it has been logged).")
            status = 1
        if status == 0:
            self._valid += 1
        return status

    # ------------------------------------------------------------------ wildcards

    def expand_one(self, word: Word) -> str:
        expanded = self.expand([word])
        return expanded[0] if len(expanded) == 1 else word.text

    def expand(self, words: list[Word]) -> list[str]:
        argv: list[str] = []
        for word in words:
            if STATUS_MARK in word.text:
                word = Word(word.text.replace(STATUS_MARK, self.env["?"]))
            if word.pattern is None:
                argv.append(word.text)
            else:
                argv.extend(self.glob(word.pattern) or [word.text])  # no match: keep it, like bash
        return argv

    def glob(self, pattern: str) -> list[str]:
        absolute = pattern.startswith("/")
        parts = [p for p in pattern.split("/") if p]
        found = [("/" if absolute else "", "/" if absolute else self.cwd)]
        for part in parts:
            matches = []
            for shown, real in found:
                if not any(c in GLOB_ESCAPE.sub("", part) for c in "*?["):
                    literal = GLOB_ESCAPE.sub(r"\1", part)
                    matches.append((posixpath.join(shown, literal) if shown else literal,
                                    VirtualFS.resolve(literal, real)))
                    continue
                try:
                    names = self.fs.list_dir(real)
                except FsError:
                    continue
                for name in names:
                    if name.startswith(".") and not part.startswith("."):
                        continue
                    if fnmatch.fnmatchcase(name, part):
                        matches.append((posixpath.join(shown, name) if shown else name,
                                        posixpath.join(real, name)))
            found = matches
        return sorted(shown for shown, real in found if self.fs.get(real) is not None)

    # ------------------------------------------------------------------ Tab completion

    def complete(self, line: str) -> dict:
        """Suggest completions for the last word of a partly typed line."""
        start = max(line.rfind(" "), line.rfind("|"), line.rfind(";"), line.rfind(">"), line.rfind("<")) + 1
        token = line[start:]
        before = line[:start].strip()
        first_word = before == "" or before[-1] in "|;&"
        if first_word and "/" not in token:
            names = sorted(n for n in REGISTRY if n.startswith(token))
            return {"start": start, "token": token, "matches": names, "kind": "command"}

        folder_part, _, prefix = token.rpartition("/")
        if token.startswith("~"):
            real_folder = self.resolve(self.user["home"] + folder_part[1:]) if folder_part else self.user["home"]
        else:
            real_folder = self.resolve(folder_part or ("/" if token.startswith("/") else "."))
        try:
            names = self.fs.list_dir(real_folder)
        except FsError:
            names = []
        matches = []
        for name in names:
            if not name.startswith(prefix) or (name.startswith(".") and not prefix.startswith(".")):
                continue
            is_dir = self.fs.is_dir(posixpath.join(real_folder, name))
            shown = f"{folder_part}/{name}" if folder_part or token.startswith("/") else name
            matches.append(shown + ("/" if is_dir else ""))
        return {"start": start, "token": token, "matches": matches[:200], "kind": "path"}
