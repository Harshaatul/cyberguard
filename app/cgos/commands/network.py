"""Lab network commands: ifconfig, ip, ping, nslookup, dig, netstat, nmap, curl. All simulated."""

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from app.cgos.commands import UsageError, command, getopts, int_arg
from app.cgos.network import LEGAL_NOTE, OFFLINE_NOTE
from app.cgos.vfs import FsError

SERVICE_NAMES = {22: "ssh", 25: "smtp", 53: "domain", 80: "http", 443: "https", 3306: "mysql",
                 631: "ipp", 8080: "http-proxy"}
REASONS = {200: "OK", 301: "Moved Permanently", 302: "Found", 400: "Bad Request", 401: "Unauthorized",
           403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 500: "Internal Server Error"}


def _offline(io, name: str, message: str) -> int:
    io.err(f"{name}: {message}\n{OFFLINE_NOTE}")
    return 2


# ------------------------------------------------------------------ interfaces

@command("ifconfig", category="network", summary="Show this machine's network interfaces", usage="ifconfig",
         description="Shows each network interface with its IP address, network mask and hardware (MAC) address.",
         security="Your own IP and subnet tell you which network you are on and which addresses are 'local'.")
def ifconfig(sh, io, args):
    nic = sh.machine.network.interface
    net = sh.machine.network.subnet
    io.line("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500")
    io.line(f"        inet {nic['ip']}  netmask {net.netmask}  broadcast {net.broadcast_address}")
    io.line(f"        ether {nic['mac']}  txqueuelen 1000  (Ethernet)")
    io.line("        RX packets 48211  bytes 51734922 (51.7 MB)")
    io.line("        TX packets 30188  bytes 4120577 (4.1 MB)")
    io.line("")
    io.line("lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536")
    io.line("        inet 127.0.0.1  netmask 255.0.0.0")
    io.line("        loop  txqueuelen 1000  (Local Loopback)")


@command("ip", category="network", summary="Show addresses (ip a) and routes (ip r)", usage="ip addr | ip route")
def ip(sh, io, args):
    nic = sh.machine.network.interface
    net = sh.machine.network.subnet
    what = args[0] if args else ""
    if what in ("a", "addr", "address"):
        io.line("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN")
        io.line("    inet 127.0.0.1/8 scope host lo")
        io.line("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP")
        io.line(f"    link/ether {nic['mac']} brd ff:ff:ff:ff:ff:ff")
        io.line(f"    inet {nic['ip']}/{net.prefixlen} brd {net.broadcast_address} scope global eth0")
    elif what in ("r", "route"):
        io.line(f"default via {nic['gateway']} dev eth0")
        io.line(f"{net} dev eth0 proto kernel scope link src {nic['ip']}")
    else:
        raise UsageError("ip: CyberGuard Terminal supports 'ip addr' and 'ip route'")


@command("arp", category="network", summary="Show which hardware (MAC) address each IP uses",
         usage="arp [-a] [-n]",
         description="Computers on the same network find each other by MAC address. The ARP table remembers which "
                     "MAC belongs to which IP. Normally every IP has its own MAC.",
         options=[("-a", "BSD style: one line per entry, with names"), ("-n", "numbers only, no names")],
         examples=[("arp -a", "The whole table"), ("ip route", "First find your gateway's IP")],
         security="ARP spoofing: an attacker tells your computer 'I am the gateway'. Then all your traffic flows "
                  "through them (a Man-in-the-Middle). The sign: the gateway's IP and another IP share one MAC.")
def arp(sh, io, args):
    opts, _ = getopts("arp", args, "an")
    net = sh.machine.network
    rows = net.data.get("arp", [])
    if "-a" in opts:
        for row in rows:
            name = None if "-n" in opts else net.name_for(row["ip"])
            io.line(f"{name or '?'} ({row['ip']}) at {row['mac']} [ether] on eth0")
        return
    io.line(f"{'Address':<24} HWtype  {'HWaddress':<19} Flags Mask  Iface")
    for row in rows:
        shown = row["ip"] if "-n" in opts else (net.name_for(row["ip"]) or row["ip"])
        io.line(f"{shown:<24} ether   {row['mac']:<19} C           eth0")


# ------------------------------------------------------------------ ping and DNS

@command("ping", category="network", summary="Check whether a host answers", usage="ping [-c COUNT] HOST",
         description="Sends small 'echo request' packets and shows how long each answer took.",
         options=[("-c N", "send N packets (default 4, at most 10)")],
         examples=[("ping shop.lab", "Is the shop server up?"), ("ping -c 2 10.10.20.1", "Ping the router twice")],
         security="Many firewalls block ping, so 'no answer' does not always mean 'not there'.")
def ping(sh, io, args):
    opts, rest = getopts("ping", args, "c:i:W:q")
    if not rest:
        raise UsageError("ping: usage error: Destination address required")
    count = min(max(int_arg("ping", opts.get("-c", "4"), "count"), 1), 10)
    net = sh.machine.network
    target = rest[0]
    address = net.resolve(target)
    if address is None:
        return _offline(io, "ping", f"{target}: Temporary failure in name resolution")
    if not net.in_lab(address):
        return _offline(io, "ping", "connect: Network is unreachable")
    shown = net.label(address) if net.name_for(address) else address
    io.line(f"PING {target} ({address}) 56(84) bytes of data.")
    host = net.host(address)
    if host is None:
        for seq in range(1, count + 1):
            io.line(f"From {net.interface['ip']} icmp_seq={seq} Destination Host Unreachable")
        io.line(f"\n--- {target} ping statistics ---")
        io.line(f"{count} packets transmitted, 0 received, +{count} errors, 100% packet loss, time {count * 1000 - 3}ms")
        return 1
    times = [net.latency_ms(address, seq) for seq in range(1, count + 1)]
    for seq, value in enumerate(times, start=1):
        io.line(f"64 bytes from {shown}: icmp_seq={seq} ttl=64 time={value:.3f} ms")
    avg = sum(times) / len(times)
    mdev = (sum((t - avg) ** 2 for t in times) / len(times)) ** 0.5
    io.line(f"\n--- {target} ping statistics ---")
    io.line(f"{count} packets transmitted, {count} received, 0% packet loss, time {(count - 1) * 1001}ms")
    io.line(f"rtt min/avg/max/mdev = {min(times):.3f}/{avg:.3f}/{max(times):.3f}/{mdev:.3f} ms")


def _reverse_name(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


@command("nslookup", category="network", summary="Look up a name in DNS", usage="nslookup NAME|IP",
         description="Asks the DNS server which IP address belongs to a name (or which name belongs to an IP).",
         examples=[("nslookup shop.lab", "Name to address"), ("nslookup 10.10.20.12", "Address to name")],
         security="DNS is the internet's phone book. Attackers register look-alike names (sh0p.lab) for "
                  "phishing; defenders check what a suspicious name really points to.")
def nslookup(sh, io, args):
    if not args:
        raise UsageError("nslookup: give a name to look up, e.g.  nslookup shop.lab")
    net = sh.machine.network
    target = args[0].rstrip(".")
    io.line(f"Server:\t\t{net.dns_server}")
    io.line(f"Address:\t{net.dns_server}#53\n")
    if net.parse_ip(target):
        name = net.name_for(target)
        if not net.in_lab(target):
            return _offline(io, "nslookup", f"connection timed out; no servers could be reached for {target}")
        if not name:
            io.line(f"** server can't find {_reverse_name(target)}: NXDOMAIN")
            return 1
        io.line(f"{_reverse_name(target)}\tname = {name}.")
        return 0
    records = net.dns_records(target, "A")
    if not records:
        if not target.lower().endswith(".lab"):
            io.line(f"** server can't find {target}: NXDOMAIN")
            io.err(OFFLINE_NOTE)
        else:
            io.line(f"** server can't find {target}: NXDOMAIN")
        return 1
    io.line(f"Name:\t{target}")
    for address in records:
        io.line(f"Address: {address}")


@command("dig", category="network", summary="Detailed DNS lookup", usage="dig [+short] NAME [A|MX|TXT] | dig -x IP",
         options=[("+short", "only the answer"), ("-x IP", "reverse lookup (address to name)"),
                  ("TYPE", "A (address, default), MX (mail server) or TXT (text notes such as SPF)")],
         examples=[("dig shop.lab", "Full answer"), ("dig +short shop.lab", "Just the IP"),
                   ("dig shop.lab TXT", "TXT records, e.g. the SPF anti-spoofing rule")],
         security="TXT records hold SPF and DMARC: the rules that stop attackers sending email as your domain.")
def dig(sh, io, args):
    short = "+short" in args
    args = [a for a in args if not a.startswith(("+", "@"))]
    net = sh.machine.network
    kind, reverse = "A", False
    if args and args[0] == "-x":
        if len(args) < 2:
            raise UsageError("dig: -x needs an IP address")
        reverse, name = True, args[1]
    else:
        if not args:
            raise UsageError("dig: give a name to look up, e.g.  dig shop.lab")
        name = args[0]
        if len(args) > 1:
            kind = args[1].upper()
            if kind not in ("A", "MX", "TXT"):
                raise UsageError("dig: CyberGuard Terminal supports the record types A, MX and TXT")
    if reverse:
        found = net.name_for(name)
        question, qtype = _reverse_name(name) + ".", "PTR"
        answers = [f"{found}."] if found else []
    else:
        question, qtype = name.rstrip(".") + ".", kind
        answers = net.dns_records(name, kind)
    if short:
        for answer in answers:
            io.line(answer)
        return 0
    status = "NOERROR" if answers else "NXDOMAIN"
    io.line(f"; <<>> DiG 9.18.28 (CyberGuard Terminal) <<>> {' '.join(args)}")
    io.line(";; global options: +cmd\n;; Got answer:")
    io.line(f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: {4096 + len(question) * 37}")
    io.line(f";; flags: qr aa rd ra; QUERY: 1, ANSWER: {len(answers)}, AUTHORITY: 0, ADDITIONAL: 1\n")
    io.line(";; QUESTION SECTION:")
    io.line(f";{question}\t\t\tIN\t{qtype}\n")
    if answers:
        io.line(";; ANSWER SECTION:")
        for answer in answers:
            io.line(f"{question}\t\t300\tIN\t{qtype}\t{answer}")
        io.line("")
    io.line(";; Query time: 1 msec")
    io.line(f";; SERVER: {net.dns_server}#53({net.dns_server}) (UDP)")
    now = sh.clock()
    io.line(f";; WHEN: {now:%a %b} {now.day:>2} {now:%H:%M:%S} IST {now.year}")
    if not answers and not name.lower().rstrip(".").endswith((".lab", ".arpa")) and not reverse:
        io.err(OFFLINE_NOTE)
    return 0


# ------------------------------------------------------------------ netstat

def _address(net, value: str, numeric: bool) -> str:
    if numeric or ":" not in value:
        return value
    host, port = value.rsplit(":", 1)
    name = net.name_for(host) if host not in ("0.0.0.0", "*") else None
    service = SERVICE_NAMES.get(int(port)) if port.isdigit() else None
    return f"{name or host}:{service or port}"


@command("netstat", category="network", summary="Show network connections and listening ports",
         usage="netstat [-t] [-u] [-l] [-a] [-n] [-p]",
         options=[("-t", "TCP only"), ("-u", "UDP only"), ("-l", "only ports waiting for connections (LISTEN)"),
                  ("-a", "everything: listening and connected"), ("-n", "numbers instead of names"),
                  ("-p", "show which program owns each connection")],
         examples=[("netstat -tulpn", "Which services listen on this machine"),
                   ("netstat -tnp", "Live connections and the programs that made them")],
         security="An unexpected ESTABLISHED connection, especially to an odd port like 4444, can be "
                  "malware talking to its controller (a 'command and control' channel).")
def netstat(sh, io, args):
    opts, _ = getopts("netstat", args, "tulanpe")
    net = sh.machine.network
    rows = net.data.get("sockets", [])
    want_tcp, want_udp = "-t" in opts, "-u" in opts
    if not want_tcp and not want_udp:
        want_tcp = want_udp = True
    listening, everything = "-l" in opts, "-a" in opts
    io.line("Active Internet connections (" + ("only servers" if listening else
                                               "servers and established" if everything else "w/o servers") + ")")
    show_program = "-p" in opts
    io.line(f"{'Proto':<6}{'Recv-Q':>6} {'Send-Q':>6} {'Local Address':<23} {'Foreign Address':<23} "
            f"{'State':<11}" + (" PID/Program name" if show_program else ""))
    hidden = False
    for row in rows:
        proto = row["proto"]
        if (proto.startswith("tcp") and not want_tcp) or (proto.startswith("udp") and not want_udp):
            continue
        is_listen = row["state"] in ("LISTEN", "")
        if (listening and not is_listen) or (not listening and not everything and is_listen):
            continue
        program = row.get("program", "-")
        if row.get("owner") != sh.user["name"]:
            hidden = hidden or program != "-"
            program = "-"
        io.line(f"{proto:<6}{0:>6} {0:>6} {_address(net, row['local'], '-n' in opts):<23} "
                f"{_address(net, row['remote'], '-n' in opts):<23} {row['state']:<11}"
                + (f" {program}" if show_program else ""))
    if show_program and hidden:
        io.err("(Not all processes could be identified, non-owned process info\n"
               " will not be shown, you would have to be root to see it all.)")


# ------------------------------------------------------------------ nmap

def _port_spec(spec: str) -> set[int] | None:
    if spec == "-":
        return None
    ports: set[int] = set()
    for part in spec.split(","):
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", part.strip())
        if not match:
            raise UsageError(f"nmap: invalid port specification '{spec}'")
        low, high = int(match.group(1)), int(match.group(2) or match.group(1))
        if not 1 <= low <= high <= 65535:
            raise UsageError(f"nmap: ports must be between 1 and 65535")
        ports.update(range(low, high + 1))
    return ports


def _expand_targets(sh, io, targets: list[str]) -> tuple[list[str], int]:
    net = sh.machine.network
    addresses: list[str] = []
    requested = 0
    for target in targets:
        if "/" in target:
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                io.err(f"Failed to resolve \"{target}\".")
                continue
            requested += network.num_addresses
            if not (network.subnet_of(net.subnet) if network.version == 4 else False):
                io.err(f"nmap: {target} is outside the lab network and was skipped. {OFFLINE_NOTE}\n{LEGAL_NOTE}")
                continue
            addresses += [str(a) for a in network]
            continue
        dash = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", target)
        if dash:
            prefix, low, high = dash.group(1), int(dash.group(2)), int(dash.group(3))
            for last in range(low, min(high, 255) + 1):
                candidate = f"{prefix}{last}"
                requested += 1
                if net.in_lab(candidate):
                    addresses.append(candidate)
            if not net.in_lab(f"{prefix}{low}"):
                io.err(f"nmap: {target} is outside the lab network and was skipped. {OFFLINE_NOTE}\n{LEGAL_NOTE}")
            continue
        address = net.resolve(target)
        requested += 1
        if address is None:
            io.err(f"Failed to resolve \"{target}\".")
            if not target.lower().endswith(".lab"):
                io.err(OFFLINE_NOTE)
            continue
        if not net.in_lab(address):
            io.err(f"nmap: {target} is outside the lab network and was skipped. {OFFLINE_NOTE}\n{LEGAL_NOTE}")
            continue
        addresses.append(address)
    return addresses, requested


@command("nmap", category="network", summary="Scan lab hosts for open ports and services",
         usage="nmap [-sn] [-sV] [-O] [-p PORTS] TARGET...",
         description="Finds which hosts are up and which ports (doors into a computer) are open on them.\n"
                     "TARGET can be a name (shop.lab), an address (10.10.20.10), a range (10.10.20.1-20) "
                     "or a whole network (10.10.20.0/24). Only the lab network can be scanned.",
         options=[("-sn", "host discovery only: which machines are up, no port scan"),
                  ("-sV", "also detect the software and version behind each open port"),
                  ("-O", "guess the operating system"), ("-A", "same as -sV -O"),
                  ("-p PORTS", "only these ports, e.g. -p 22,80 or -p 1-1024 or -p- (all)"),
                  ("-Pn", "skip the 'is it up?' check")],
         examples=[("nmap -sn 10.10.20.0/24", "Map the lab: which hosts are up?"),
                   ("nmap shop.lab", "Open ports on the shop server"),
                   ("nmap -sV -p 22,80,3306 shop.lab", "Versions of three services")],
         security="Every open port is a possible way in. Defenders scan their OWN network to find services "
                  "that should not be exposed, such as a database open to everyone. " + LEGAL_NOTE)
def nmap(sh, io, args):
    flags = {"-sn", "-sV", "-O", "-A", "-Pn", "-F", "-v", "-sS", "-sT", "-n"}
    targets, opts, i = [], set(), 0
    port_filter = None
    while i < len(args):
        arg = args[i]
        if arg in flags or re.fullmatch(r"-T[0-5]", arg):
            opts.add(arg)
        elif arg == "-p":
            if i + 1 >= len(args):
                raise UsageError("nmap: -p needs a port list, e.g. -p 22,80")
            port_filter = _port_spec(args[i + 1])
            i += 1
        elif arg.startswith("-p"):
            port_filter = _port_spec(arg[2:])
        elif arg.startswith("-"):
            raise UsageError(f"nmap: unknown option '{arg}'. Try -sn, -sV, -O or -p")
        else:
            targets.append(arg)
        i += 1
    if not targets:
        raise UsageError("nmap: no targets were specified. Example:  nmap shop.lab")
    versions = "-sV" in opts or "-A" in opts
    os_guess = "-O" in opts or "-A" in opts
    net = sh.machine.network
    now = sh.clock()
    io.line(f"Starting Nmap 7.94SVN ( https://nmap.org ) at {now:%Y-%m-%d %H:%M} IST")
    addresses, requested = _expand_targets(sh, io, targets)
    if "-sn" in opts and port_filter is not None:
        raise UsageError("nmap: -sn (no port scan) cannot be combined with -p")
    up = 0
    scanned_ports = 0
    for address in sorted(set(addresses), key=lambda a: ipaddress.ip_address(a)):
        sh.tick()
        host = net.host(address)
        if host is None:
            if len(addresses) == 1:
                io.line("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn")
            continue
        up += 1
        io.line(f"Nmap scan report for {net.label(address)}")
        io.line(f"Host is up ({net.latency_ms(address) / 1000:.5f}s latency).")
        if "-sn" in opts:
            continue
        ports = [p for p in host.get("ports", []) if port_filter is None or p["port"] in port_filter]
        checked = len(port_filter) if port_filter is not None else 1000
        scanned_ports += checked
        closed = checked - len(ports)
        if port_filter is not None and closed and checked <= 25:
            listed = sorted(set(port_filter) - {p["port"] for p in ports})
            ports = sorted(ports + [{"port": n, "proto": "tcp", "service": SERVICE_NAMES.get(n, "unknown"),
                                     "state": "closed"} for n in listed], key=lambda p: p["port"])
        elif closed:
            io.line(f"Not shown: {closed} closed tcp ports (conn-refused)")
        if not ports:
            io.line(f"All {checked} scanned ports on {net.label(address)} are in ignored states.")
        else:
            io.line(f"{'PORT':<9} {'STATE':<6} {'SERVICE':<9}" + (" VERSION" if versions else ""))
            for p in ports:
                state = p.get("state", "open")
                line = f"{str(p['port']) + '/' + p.get('proto', 'tcp'):<9} {state:<6} {p['service']:<9}"
                if versions and state == "open":
                    line += " " + p.get("version", "")
                io.line(line.rstrip())
        if os_guess and host.get("os"):
            io.line(f"OS details: {host['os']}")
        io.line("")
    seconds = round(0.12 + 0.0101 * max(requested, 1) + 0.00004 * scanned_ports, 2)
    if versions:
        io.line("Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .")
    noun = "address" if requested == 1 else "addresses"
    io.line(f"Nmap done: {requested} IP {noun} ({up} host{'s' if up != 1 else ''} up) scanned in {seconds:.2f} seconds")
    return 0


# ------------------------------------------------------------------ curl

CURL_LONG = ["head", "include", "silent", "verbose", "insecure", "location", "request=", "data=", "header=",
             "output=", "user-agent="]


@command("curl", category="network", summary="Talk to a web server in the lab",
         usage="curl [-I] [-i] [-v] [-L] [-k] [-X METHOD] [-d DATA] [-o FILE] URL",
         description="Sends one web request and prints the answer, exactly as a browser would receive it "
                     "(but without drawing the page).",
         options=[("-I", "headers only (a HEAD request)"), ("-i", "show headers and the page"),
                  ("-v", "show the whole conversation: request and response"),
                  ("-L", "follow redirects"), ("-k", "accept an untrusted (self-signed) certificate"),
                  ("-X METHOD", "use another method, e.g. POST"), ("-d DATA", "send form data (makes it a POST)"),
                  ("-o FILE", "save the page to a file")],
         examples=[("curl http://shop.lab/", "Fetch the shop's home page"),
                   ("curl -I http://shop.lab/", "Only the headers: which server software is it?"),
                   ("curl http://shop.lab/robots.txt", "Which paths the site asks search engines to skip")],
         security="Response headers leak a lot: server versions, missing security headers, cookies without "
                  "the Secure flag. Attackers read them first, so defenders must too.")
def curl(sh, io, args):
    opts, rest = getopts("curl", args, "IisvkLX:d:H:o:A:", CURL_LONG)
    has = lambda *names: any(n in opts for n in names)  # noqa: E731
    if not rest:
        raise UsageError("curl: no URL specified. Example:  curl http://shop.lab/")
    url = rest[0] if "://" in rest[0] else "http://" + rest[0]
    method = (opts.get("-X") or opts.get("--request") or
              ("HEAD" if has("-I", "--head") else "POST" if has("-d", "--data") else "GET")).upper()
    for _ in range(6):  # at most 5 redirects
        response = _fetch(sh, io, url, method, verbose=has("-v", "--verbose"), insecure=has("-k", "--insecure"))
        if isinstance(response, int):
            return response
        status, headers, body = response
        location = dict(headers).get("Location")
        if has("-L", "--location") and location and status in (301, 302):
            url = location if "://" in location else f"{urlsplit(url).scheme}://{urlsplit(url).netloc}{location}"
            method = "GET" if method != "HEAD" else method
            continue
        break

    head = f"HTTP/1.1 {status} {REASONS.get(status, '')}\n" + "".join(f"{k}: {v}\n" for k, v in headers)
    if has("-I", "--head"):
        io.out(head + "\n")
        return 0
    output = opts.get("-o") or opts.get("--output")
    if output:
        try:
            sh.fs.write(sh.resolve(output), body)
        except FsError as error:
            io.err(f"curl: (23) Failure writing output to destination: {output}: {error}")
            return 23
        if not has("-s", "--silent"):
            size = len(body.encode("utf-8"))
            io.err("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                   "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                   f"100 {size:>5}  100 {size:>5}    0     0   {size // 1000 + 1}k      0 --:--:-- --:--:-- --:--:--  "
                   f"{size // 1000 + 1}k")
        return 0
    io.out((head + "\n" if has("-i", "--include") else "") + body)
    return 0


def _fetch(sh, io, url: str, method: str, *, verbose: bool, insecure: bool):
    net = sh.machine.network
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        io.err(f"curl: (1) Protocol \"{parts.scheme}\" not supported")
        return 1
    hostname = parts.hostname or ""
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        io.err("curl: (3) URL rejected: Port number was not a decimal number between 0 and 65535")
        return 3
    address = net.resolve(hostname)
    if address is None:
        io.err(f"curl: (6) Could not resolve host: {hostname}" +
               ("" if hostname.endswith(".lab") else f"\n{OFFLINE_NOTE}"))
        return 6
    if not net.in_lab(address):
        io.err(f"curl: (7) Failed to connect to {hostname} port {port} after 0 ms: Network is unreachable\n{OFFLINE_NOTE}")
        return 7
    site = net.http_site(address, port)
    if verbose:
        io.err(f"*   Trying {address}:{port}...")
    if site is None:
        io.err(f"curl: (7) Failed to connect to {hostname} port {port} after 0 ms: Couldn't connect to server")
        return 7
    if verbose:
        io.err(f"* Connected to {hostname} ({address}) port {port}")
    if parts.scheme == "https" and not site.get("tls"):
        io.err("curl: (35) OpenSSL/3.0.13: error:0A00010B:SSL routines::wrong version number")
        return 35
    if parts.scheme == "https" and site.get("tls") == "self-signed" and not insecure:
        io.err("curl: (60) SSL certificate problem: self-signed certificate\n"
               "More details here: https://curl.se/docs/sslcerts.html\n\n"
               "Nobody trusted vouches for this server's certificate, so curl cannot be sure it is talking to\n"
               "the real server and not an impostor. In this lab you may add -k to continue anyway; on the\n"
               "real internet, a certificate warning on a login page is a reason to stop.")
        return 60

    path = parts.path or "/"
    if verbose:
        io.err(f"> {method} {path}{'?' + parts.query if parts.query else ''} HTTP/1.1\n> Host: {hostname}\n"
               "> User-Agent: curl/8.5.0\n> Accept: */*\n>")
    if parts.scheme == "http" and site.get("tls"):
        status, page = 400, {"type": "text/html",
                             "body": "<html><body><h1>400 Bad Request</h1>The plain HTTP request was sent to "
                                     "HTTPS port</body></html>\n"}
    else:
        pages = site.get("pages", {})
        page = pages.get(path) or pages.get(path.rstrip("/") + "/") if path != "/" else pages.get("/")
        if page is None:
            page = site.get("not_found", {"status": 404, "type": "text/html",
                                          "body": "<html><body><h1>404 Not Found</h1></body></html>\n"})
        status = page.get("status", 200)
        allowed = page.get("methods", ["GET", "HEAD"])
        if method not in allowed:
            status, page = 405, {"type": "text/html", "body": "<html><body><h1>405 Not Allowed</h1></body></html>\n"}
        elif method == "POST" and "post_body" in page:
            page = {**page, "body": page["post_body"], "status": page.get("post_status", 200)}
            status = page["status"]

    body = page.get("body", "")
    now = datetime.now(timezone.utc)
    headers = [("Server", site.get("server", "nginx")), ("Date", f"{now:%a, %d %b %Y %H:%M:%S} GMT"),
               ("Content-Type", page.get("type", "text/html; charset=UTF-8")),
               ("Content-Length", str(len(body.encode('utf-8')))), ("Connection", "keep-alive")]
    headers += list(site.get("headers", {}).items()) + list(page.get("headers", {}).items())
    if method == "HEAD":
        body = ""
    if verbose:
        io.err(f"< HTTP/1.1 {status} {REASONS.get(status, '')}\n" +
               "".join(f"< {k}: {v}\n" for k, v in headers) + "<")
    return status, headers, body
