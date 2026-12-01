"""
The command registry (the "Command pattern").

Each command is one small function registered with @command(...):

    @command("pwd", category="basics", summary="Print the current folder", usage="pwd")
    def pwd(sh, io, args):
        io.line(sh.cwd)
        return 0           # exit code: 0 = success, anything else = failure

`sh` is the shell (filesystem, current folder, machine), `io` is where the command reads
stdin and writes output. The same metadata powers `help`, `man`, Tab completion and the
command reference on the CyberGuard Terminal page, so documentation can never fall out of date.
"""

import getopt
from collections.abc import Callable
from dataclasses import dataclass, field

CATEGORIES = {
    "basics": "Getting around",
    "files": "Files and folders",
    "text": "Reading and searching text",
    "security": "Security tools",
    "network": "Lab network",
    "learning": "CyberGuard helpers",
}


@dataclass
class CommandSpec:
    name: str
    func: Callable
    category: str
    summary: str
    usage: str
    description: str = ""
    options: list[tuple[str, str]] = field(default_factory=list)
    examples: list[tuple[str, str]] = field(default_factory=list)
    security: str = ""
    alias_of: str | None = None  # 'more' is an alias of 'less'


REGISTRY: dict[str, CommandSpec] = {}


class UsageError(Exception):
    """Wrong options or arguments. The shell prints it plus "Try 'man <command>'"."""


def command(name: str, *, category: str, summary: str, usage: str, description: str = "",
            options=(), examples=(), security: str = "", aliases=()):
    def register(func: Callable) -> Callable:
        for alias in (name, *aliases):
            REGISTRY[alias] = CommandSpec(alias, func, category, summary, usage, description,
                                          list(options), list(examples), security,
                                          alias_of=None if alias == name else name)
        return func
    return register


def getopts(name: str, args: list[str], short: str, long: list[str] | None = None
            ) -> tuple[dict[str, str], list[str]]:
    """Parse options the GNU way: -la, -n 5, -n5, --all, and options after file names."""
    try:
        pairs, rest = getopt.gnu_getopt(args, short, long or [])
    except getopt.GetoptError as error:
        raise UsageError(f"{name}: {error.msg}") from error
    opts: dict[str, str] = {}
    for key, value in pairs:
        opts[key] = value
    return opts, rest


def int_arg(name: str, value: str, what: str = "number") -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as error:
        raise UsageError(f"{name}: invalid {what}: '{value}'") from error


# Commands people often try that this machine does not have, with a friendly explanation.
UNAVAILABLE = {
    "nano": "There is no text editor here. Create files with:  echo \"some text\" > notes.txt",
    "vim": "There is no text editor here. Create files with:  echo \"some text\" > notes.txt",
    "vi": "There is no text editor here. Create files with:  echo \"some text\" > notes.txt",
    "python": "CyberGuard Terminal does not run programming languages: it only simulates shell commands.",
    "python3": "CyberGuard Terminal does not run programming languages: it only simulates shell commands.",
    "bash": "You are already in the CyberGuard Terminal shell. Scripts cannot be run here.",
    "sh": "You are already in the CyberGuard Terminal shell. Scripts cannot be run here.",
    "apt": "This machine is offline and has no package manager. Everything you need is installed.",
    "apt-get": "This machine is offline and has no package manager. Everything you need is installed.",
    "wget": "Use curl instead, for example:  curl http://shop.lab/",
    "ssh": "Remote logins are not simulated. Investigate from this workstation with the logs in /var/log.",
    "kill": "Processes are only shown, not controlled, in the CyberGuard Terminal. Report what you find instead.",
    "sed": "sed is not available. Use grep to find lines, cut or awk to pick columns, tr to swap characters.",
    "nc": "netcat is not available: it can open raw connections, which CyberGuard Terminal never does.",
    "ncat": "netcat is not available: it can open raw connections, which CyberGuard Terminal never does.",
    "telnet": "telnet is not available. Use nmap to see open ports, or curl for web servers.",
    "traceroute": "traceroute is not simulated. Use ping to check a host is reachable.",
}

# Importing the modules registers their commands.
from app.cgos.commands import basics, files, learning, network, security, text  # noqa: E402,F401
