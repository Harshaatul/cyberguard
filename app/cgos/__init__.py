"""
CyberGuard Terminal: a simulated Linux workstation for learning the command line safely.

Nothing in this package runs real programs, opens real files or touches the network.
Every command is a small Python function that works on a pretend filesystem kept in
the database. So a learner can type `rm -rf /` and the worst that happens is their own
practice files disappear (and `cg reset` brings the machine back).

Modules
- vfs.py       the virtual filesystem: a machine image + the learner's own changes (overlay)
- parser.py    turns a typed line into commands: quotes, pipes |, redirects > >> <, ; && ||
- shell.py     runs the parsed commands, connects pipes, applies limits
- network.py   the pretend lab network 10.10.20.0/24 (ping, nmap, curl ... never real sockets)
- commands/    one small function per command (ls, grep, nmap ...)
- checks.py    decides whether a command the learner ran completes a challenge or lesson step
- machines.py  loads machine images from content/cgos/ into the database
"""
