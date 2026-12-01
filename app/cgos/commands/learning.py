"""CyberGuard helpers: help, man and cg (lesson, hint, status, challenges, reset)."""

import textwrap

from app.cgos.commands import CATEGORIES, REGISTRY, UsageError, command


def primary_commands():
    return [spec for spec in REGISTRY.values() if spec.alias_of is None]


@command("help", category="learning", summary="List every command on this machine", usage="help [COMMAND]",
         examples=[("help", "The full list"), ("help grep", "One command in short")])
def help_(sh, io, args):
    if args:
        spec = REGISTRY.get(args[0])
        if spec is None:
            io.err(f"help: no help for '{args[0]}'. Type 'help' for the list.")
            return 1
        io.line(f"{io.color(spec.name, '1')}: {spec.summary}")
        io.line(f"usage: {spec.usage}")
        io.line(io.color(f"More detail and examples: man {spec.name}", "2"))
        return 0
    io.line(io.color("CyberGuard Terminal commands", "1") + "   (type " + io.color("man NAME", "36")
            + " to learn one, Tab to complete, Up arrow for history)")
    for key, title in CATEGORIES.items():
        specs = sorted((s for s in primary_commands() if s.category == key), key=lambda s: s.name)
        io.line("")
        io.line(io.color(title, "01;33"))
        for spec in specs:
            io.line(f"  {io.color(f'{spec.name:<10}', '36')} {spec.summary}")
    io.line("")
    io.line("Pipes connect commands: " + io.color("grep Failed /var/log/auth.log | wc -l", "36"))


def _wrap(text: str, indent: str = "    ") -> list[str]:
    lines = []
    for paragraph in text.split("\n"):
        lines += textwrap.wrap(paragraph, width=88, initial_indent=indent, subsequent_indent=indent,
                               break_on_hyphens=False) or [""]
    return lines


@command("man", category="learning", summary="Read the manual page of a command", usage="man COMMAND",
         examples=[("man grep", "Everything about grep, with examples")])
def man(sh, io, args):
    if not args:
        raise UsageError("What manual page do you want?\nFor example, try 'man ls'.")
    spec = REGISTRY.get(args[0])
    if spec is None:
        io.err(f"No manual entry for {args[0]}")
        return 16
    heading = lambda text: io.line(io.color(text, "1"))  # noqa: E731
    heading("NAME")
    io.line(f"    {spec.name} - {spec.summary}")
    if spec.alias_of:
        io.line(f"    (another name for {spec.alias_of})")
    io.line("")
    heading("SYNOPSIS")
    io.line(f"    {spec.usage}")
    if spec.description:
        io.line("")
        heading("DESCRIPTION")
        for line in _wrap(spec.description):
            io.line(line)
    if spec.options:
        io.line("")
        heading("OPTIONS")
        width = max(len(flag) for flag, _ in spec.options) + 2
        for flag, text in spec.options:
            io.line(f"    {io.color(f'{flag:<{width}}', '36')}{text}")
    if spec.examples:
        io.line("")
        heading("EXAMPLES")
        for example, text in spec.examples:
            io.line(f"    {io.color('$', '32')} {io.color(example, '36')}")
            io.line(f"        {text}")
    if spec.security:
        io.line("")
        heading("WHY IT MATTERS IN SECURITY")
        for line in _wrap(spec.security):
            io.line(line)


CG_USAGE = """cg - your CyberGuard assistant inside the terminal

  cg status       your level, XP, Field Guide progress and commands run
  cg challenges   the Field Guide challenges and which ones you solved
  cg hint [N]     a hint for the next unsolved challenge (N = 1, 2 or 3)
  cg lesson       what this lesson's terminal task asks you to do
  cg mission      the current terminal task of this mission (in a mission terminal)
  cg reset        restore this machine to how it was at the start"""


@command("cg", category="learning", summary="CyberGuard helper: status, hints, challenges, reset",
         usage="cg status | cg challenges | cg hint [N] | cg lesson | cg mission | cg reset",
         description=CG_USAGE.split("\n", 2)[2],
         examples=[("cg hint", "Stuck? Get a nudge"), ("cg reset", "Undo everything you changed")])
def cg(sh, io, args):
    hooks = sh.hooks
    action = args[0] if args else "help"
    if action in ("help", "-h", "--help"):
        io.line(CG_USAGE)
        return 0
    if action == "reset":
        if "--confirm" not in args[1:]:
            io.line("This restores " + sh.machine.hostname + " to its original state:")
            io.line("  - every file you created or changed is removed")
            io.line("  - every file you deleted comes back")
            io.line("  - you go back to your home folder")
            io.line("Your XP, badges and solved challenges are NOT affected.")
            io.line("To continue, type:  " + io.color("cg reset --confirm", "36"))
            return 0
        sh.reset_requested = True
        io.line(io.color("Machine restored.", "32") + " Everything is back to how it was at the start.")
        return 0
    if hooks is None:
        io.err("cg: the CyberGuard assistant is not connected in this terminal.")
        return 1
    if action == "status":
        io.out(hooks.status_text(io))
    elif action in ("challenges", "guide"):
        io.out(hooks.challenges_text(io))
    elif action == "hint":
        number = None
        if len(args) > 1:
            if not args[1].isdigit():
                raise UsageError("cg: usage: cg hint [1|2|3]")
            number = int(args[1])
        io.out(hooks.hint_text(io, number))
    elif action in ("lesson", "mission", "task"):
        io.out(hooks.lesson_text(io))
    else:
        io.err(f"cg: unknown action '{action}'\n{CG_USAGE}")
        return 2
    return 0
