"""Getting around: where am I, who am I, what machine is this."""

import re
from datetime import datetime, timezone

from app.cgos.commands import REGISTRY, UsageError, command, getopts
from app.cgos.vfs import FsError

DATE_CODES = re.compile(r"%[YmdHMSFTaAbBjysZ%]")


@command("pwd", category="basics", summary="Print the folder you are in",
         usage="pwd",
         description="Prints the full path of the current working directory, starting from /.",
         examples=[("pwd", "Show where you are, e.g. /home/trainee")],
         security="Analysts run pwd before deleting or copying evidence, to be sure where they are.")
def pwd(sh, io, args):
    io.line(sh.cwd)


@command("cd", category="basics", summary="Change folder",
         usage="cd [FOLDER]",
         description="Moves you into FOLDER. With no folder, goes to your home folder (~).\n"
                     "'..' means the parent folder, '-' means the folder you were in before.",
         examples=[("cd /var/log", "Go to the folder where logs are kept"),
                   ("cd ..", "Go up one level"), ("cd", "Go home"), ("cd -", "Go back")])
def cd(sh, io, args):
    if len(args) > 1:
        io.err("cd: too many arguments")
        return 1
    target = args[0] if args else sh.user["home"]
    if target == "-":
        target = sh.env.get("OLDPWD", sh.cwd)
        io.line(target)
    path = sh.resolve(target)
    try:
        sh.fs.enter(path)
    except FsError as error:
        io.err(f"cd: {target}: {error}")
        return 1
    sh.set_cwd(path)


@command("whoami", category="basics", summary="Print your user name", usage="whoami",
         security="The first command an attacker runs after breaking in, to see which account they got.")
def whoami(sh, io, args):
    io.line(sh.user["name"])


@command("id", category="basics", summary="Show your user and group IDs", usage="id",
         description="Shows your user ID (uid), main group (gid) and every group you belong to.\n"
                     "Groups decide which files you may read: 'adm' lets you read system logs.",
         security="Being in a powerful group (adm, sudo, docker) is often how attackers escalate.")
def id_(sh, io, args):
    user = sh.user
    groups = ",".join(f"{gid}({name})" for name, gid in user["groups"])
    io.line(f"uid={user['uid']}({user['name']}) gid={user['gid']}({user['name']}) groups={groups}")


@command("hostname", category="basics", summary="Print the machine's name", usage="hostname")
def hostname(sh, io, args):
    io.line(sh.machine.hostname)


@command("uname", category="basics", summary="Show operating system information",
         usage="uname [-a] [-s] [-n] [-r] [-m]",
         options=[("-a", "all information"), ("-s", "kernel name"), ("-n", "machine name"),
                  ("-r", "kernel release"), ("-m", "hardware type")],
         security="Attackers check the kernel version to look for known vulnerabilities in it.")
def uname(sh, io, args):
    opts, _ = getopts("uname", args, "asnrm")
    kernel = sh.machine.os.get("kernel", "6.8.0-cgos")
    parts = {"-s": "Linux", "-n": sh.machine.hostname, "-r": kernel, "-m": "x86_64"}
    if "-a" in opts:
        io.line(f"Linux {sh.machine.hostname} {kernel} #1 SMP PREEMPT_DYNAMIC CyberGuard Linux x86_64 GNU/Linux")
        return
    chosen = [value for key, value in parts.items() if key in opts] or ["Linux"]
    io.line(" ".join(chosen))


@command("date", category="basics", summary="Show the date and time", usage="date [-u] [+FORMAT]",
         options=[("-u", "show UTC instead of India time"), ("+FORMAT", "e.g. +%Y-%m-%d or +%H:%M")],
         security="Timestamps matter in investigations: always note the time zone (this machine uses IST).")
def date(sh, io, args):
    opts, rest = getopts("date", args, "u")
    now = datetime.now(timezone.utc) if "-u" in opts else sh.clock()
    zone = "UTC" if "-u" in opts else "IST"
    if rest and rest[0].startswith("+"):
        fmt = rest[0][1:]
        if "%" in DATE_CODES.sub("", fmt):
            raise UsageError("date: CyberGuard Terminal supports %Y %m %d %H %M %S %F %T %a %A %b %B %j %y %s %Z")
        # Expanded by hand so the output is the same on Windows and Linux.
        fmt = (fmt.replace("%F", "%Y-%m-%d").replace("%T", "%H:%M:%S").replace("%Z", zone)
               .replace("%s", str(int(now.timestamp()))))
        io.line(now.strftime(fmt))
        return
    io.line(f"{now:%a %b} {now.day:>2} {now:%H:%M:%S} {zone} {now.year}")


@command("echo", category="basics", summary="Print text", usage="echo [-n] [-e] [TEXT...]",
         description="Prints its arguments. Combine with > to create a file:  echo hello > note.txt",
         options=[("-n", "do not add a newline at the end"), ("-e", "understand \\n and \\t")],
         examples=[("echo $HOME", "Print a variable"),
                   ("echo \"suspicious: 203.0.113.77\" >> findings.txt", "Add a line to a file")])
def echo(sh, io, args):
    newline, escapes = True, False
    while args and args[0] in ("-n", "-e", "-ne", "-en"):
        newline = newline and "n" not in args[0]
        escapes = escapes or "e" in args[0]
        args = args[1:]
    text = " ".join(args)
    if escapes:
        text = text.replace("\\n", "\n").replace("\\t", "\t")
    io.out(text + ("\n" if newline else ""))


@command("env", category="basics", summary="List environment variables", usage="env",
         aliases=("printenv",),
         security="Environment variables sometimes leak secrets such as API keys. Never store passwords there.")
def env(sh, io, args):
    for key, value in sorted(sh.env.items()):
        if key != "?":
            io.line(f"{key}={value}")


@command("which", category="basics", summary="Show where a command lives", usage="which COMMAND...")
def which(sh, io, args):
    status = 0
    for name in args:
        if name in REGISTRY:
            io.line(f"/usr/bin/{name}")
        else:
            status = 1
    return status


@command("history", category="basics", summary="Show the commands you typed before",
         usage="history [N]",
         description="Lists your previous commands with numbers. Use the Up arrow to bring one back.",
         security="Attackers read ~/.bash_history for passwords typed by mistake; defenders read it to see "
                  "what an intruder did.")
def history(sh, io, args):
    items = sh.history
    if args:
        try:
            items = items[-int(args[0]):]
        except ValueError:
            io.err(f"history: {args[0]}: numeric argument required")
            return 1
    first = len(sh.history) - len(items) + 1
    for number, line in enumerate(items, start=first):
        io.line(f"{number:>5}  {line}")


@command("clear", category="basics", summary="Clear the screen (or press Ctrl+L)", usage="clear")
def clear(sh, io, args):
    sh.clear_screen = True


@command("exit", category="basics", summary="Explain how to leave", usage="exit", aliases=("logout",))
def exit_(sh, io, args):
    io.line("This is a training terminal, so there is nothing to log out of. "
            "Leave the page whenever you like: your files are saved.")


@command("sudo", category="basics", summary="Explain why you cannot become root",
         usage="sudo COMMAND",
         description="On a real system, sudo runs one command as the administrator (root).",
         security="Least privilege: analysts work as normal users and only use root for the few tasks that "
                  "need it. Every sudo use is logged in /var/log/auth.log.",
         aliases=("su",))
def sudo(sh, io, args):
    io.err(f"[sudo] trainee is not in the sudoers file. This incident will be reported.\n"
           "  Why: in the CyberGuard Terminal you work as an ordinary user, like most analysts on a real team.\n"
           "  This is the principle of least privilege: an account can only do what its job needs,\n"
           "  so a stolen account (or a typo) cannot damage the whole system.")
    return 1


@command("passwd", category="basics", summary="Explain password changes here", usage="passwd")
def passwd(sh, io, args):
    io.err("passwd: your CyberGuard account password is changed on the Account & Security page, "
           "not inside the training machine.")
    return 1


@command("ps", category="basics", summary="List running processes", usage="ps [aux]",
         description="Shows the programs running on this machine, who started them and the command line.",
         examples=[("ps aux", "Every process, with its user"),
                   ("ps aux | grep trainee", "Only processes started by your account")],
         security="Malware has to run somewhere. Look for odd names, programs running from hidden or temporary "
                  "folders, and processes that belong to a user who is not logged in.")
def ps(sh, io, args):
    processes = sh.machine.processes
    wide = any("a" in a for a in args)
    io.line(f"{'USER':<9}{'PID':>6} {'%CPU':>4} {'%MEM':>4} {'START':>6} COMMAND")
    for p in processes:
        if wide or p["user"] == sh.user["name"]:
            io.line(f"{p['user']:<9}{p['pid']:>6} {p['cpu']:>4} {p['mem']:>4} {p['start']:>6} {p['command']}")


@command("true", category="basics", summary="Do nothing, successfully (exit code 0)", usage="true",
         examples=[("true && echo yes", "&& runs the next command only if the first worked")])
def true_(sh, io, args):
    return 0


@command("false", category="basics", summary="Do nothing, unsuccessfully (exit code 1)", usage="false",
         examples=[("false || echo plan-b", "|| runs the next command only if the first failed")])
def false_(sh, io, args):
    return 1
