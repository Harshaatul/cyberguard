"""
CyberGuard Terminal engine tests: the parser, the virtual filesystem, commands, limits and safety.

These run the shell directly (no web server), against the real analyst-ws machine content.
"""

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.cgos.checks import matches
from app.cgos.challenges import load_guide
from app.cgos.machines import MACHINES_DIR, compile_machine
from app.cgos.parser import ParseError, parse
from app.cgos.shell import Shell, strip_ansi
from app.cgos.vfs import VirtualFS

HOME = "/home/trainee"


@pytest.fixture(scope="module")
def machine():
    data = json.loads((MACHINES_DIR / "analyst-ws.json").read_text(encoding="utf-8"))
    row = SimpleNamespace(id=1, slug=data["slug"], hostname=data["hostname"], title=data["title"],
                          version="test", network_json=data["network"],
                          image_json={k: v for k, v in data.items() if k not in ("network", "slug", "hostname", "title")})
    return compile_machine(row)


class Box:
    """A terminal with its own overlay, like one learner's session."""

    def __init__(self, machine):
        self.machine, self.overlay, self.cwd, self.oldpwd, self.history = machine, {}, HOME, HOME, []

    def run(self, line: str):
        fs = VirtualFS(self.machine.image, self.overlay, user="trainee", groups=["trainee", "adm"])
        self.history.append(line)
        shell = Shell(fs=fs, machine=self.machine, cwd=self.cwd, history=self.history, oldpwd=self.oldpwd)
        result = shell.run_line(line)
        self.cwd, self.oldpwd = shell.cwd, shell.env["OLDPWD"]
        if result.reset_requested:
            self.overlay.clear()
        result.text = strip_ansi(result.output)
        return result


@pytest.fixture()
def box(machine):
    return Box(machine)


# ------------------------------------------------------------------ parser

def test_parser_quotes_pipes_and_redirects():
    env = {"HOME": HOME, "USER": "trainee"}
    pipelines = parse("grep \"Failed password\" 'a b' $USER ~ | wc -l > out.txt ; ls && pwd", env)
    assert [p.connector for p in pipelines] == [";", ";", "&&"]
    grep, wc = pipelines[0].commands
    assert [w.text for w in grep.words] == ["grep", "Failed password", "a b", "trainee", HOME]
    assert wc.stdout.text == "out.txt" and not wc.stdout_append


@pytest.mark.parametrize("line, message", [
    ("echo 'oops", "matching '"), ("ls |", "newline"), ("| ls", "'|'"),
    ("echo $(whoami)", "not available"), ("sleep 5 &", "not available"), ("cat <<EOF", "not available"),
])
def test_parser_rejects_bad_or_unsupported_syntax(line, message):
    with pytest.raises(ParseError, match=re.escape(message)):
        parse(line, {})


def test_quoted_wildcards_are_not_expanded(box):
    assert box.run("echo '*'").text == "*\n"
    assert "README.txt" in box.run("echo *").text


# ------------------------------------------------------------------ files and permissions

def test_navigation_and_reading(box):
    assert box.run("pwd").text == f"{HOME}\n"
    box.run("cd notes")
    assert box.run("pwd").text == f"{HOME}/notes\n"
    assert "CASE CG-1123" in box.run("cat case-CG-1123.txt").text
    box.run("cd ..")
    assert box.run("cd -").text == f"{HOME}/notes\n"


def test_hidden_files_need_dash_a(box):
    assert ".analyst_notes" not in box.run("ls").text
    assert ".analyst_notes" in box.run("ls -a").text


def test_permissions_are_enforced(box):
    assert "Permission denied" in box.run("cat /etc/shadow").text
    assert "Permission denied" in box.run("ls /root").text
    assert "Permission denied" in box.run("echo hacked > /etc/hosts").text
    assert "Operation not permitted" in box.run("chmod 777 /etc/passwd").text
    assert "sudoers" in box.run("sudo cat /etc/shadow").text
    assert "localhost" in box.run("cat /etc/hosts").text  # unchanged


def test_learner_files_live_in_the_overlay_only(box, machine):
    box.run("mkdir -p cases/CG-1123 && echo 'attacker: 203.0.113.77' > cases/CG-1123/findings.txt")
    box.run("echo 'second line' >> cases/CG-1123/findings.txt")
    assert box.run("cat cases/CG-1123/findings.txt").text == "attacker: 203.0.113.77\nsecond line\n"
    assert f"{HOME}/cases/CG-1123/findings.txt" in box.overlay
    assert f"{HOME}/cases" not in machine.image  # the shared image never changes


def test_rm_rf_root_has_a_failsafe_and_cg_reset_restores(box):
    assert "failsafe" in box.run("rm -rf /").text
    result = box.run("rm -rf --no-preserve-root /")
    assert "Permission denied" in result.text  # system files are protected
    assert "No such file" in box.run("cat README.txt").text  # but your own files are gone
    assert "cat README.txt" not in box.run("cat /etc/hostname").text
    assert "--confirm" in box.run("cg reset").text  # asks first
    box.run("cg reset --confirm")
    assert "Welcome to the CyberGuard Terminal" in box.run("cat ~/README.txt").text


def test_cp_mv_and_file_types(box):
    box.run("cp evidence/Invoice_Nov.pdf /tmp/copy.pdf && mv /tmp/copy.pdf /tmp/renamed.pdf")
    assert "PE32 executable" in box.run("file /tmp/renamed.pdf").text
    assert "No such file" in box.run("ls /tmp/copy.pdf").text


def test_overlay_quota(box):
    box.run("cat /var/log/auth.log > big1")
    for i in range(30):
        result = box.run(f"cat big1 big1 > big{i + 2}")
        if "No space left" in result.text:
            break
    else:
        pytest.fail("the 1 MB quota was never reached")


# ------------------------------------------------------------------ text tools

def test_log_investigation_pipeline(box):
    count = box.run('grep "Failed password" /var/log/auth.log | wc -l').text.strip()
    assert count == box.run('grep -c "Failed password" /var/log/auth.log').text.strip()
    ranking = box.run("grep \"Failed password\" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn")
    first = ranking.text.splitlines()[0].split()
    assert first == ["412", "203.0.113.77"]
    assert ranking.pipelines[0].commands == ["grep", "awk", "sort", "uniq", "sort"]
    assert "/var/log/auth.log" in ranking.pipelines[0].files_read


def test_grep_options(box):
    assert box.run("grep -i UNION /var/log/shop/access.log | wc -l").text.strip() == "2"
    assert box.run("grep -o 'from [0-9.]*' /var/log/auth.log | head -1").text.startswith("from ")
    assert "No such file" in box.run("grep x nope.txt").text
    assert box.run("grep -E 'Failed|Accepted' /var/log/auth.log | wc -l").exit_code == 0


def test_dangerous_regex_is_stopped_quickly(box):
    box.run("echo " + "a" * 60 + "! > /tmp/evil")
    result = box.run("grep -E '(a|aa)+$' /tmp/evil")
    assert "pattern stopped" in result.text and result.exit_code == 2


def test_cut_sort_uniq_tr_diff(box):
    assert box.run("cut -d: -f1 /etc/passwd | sort | head -1").text == "daemon\n"
    assert box.run("echo HELLO | tr A-Z a-z").text == "hello\n"
    diff = box.run("diff evidence/hosts.original evidence/portal-hosts")
    assert diff.exit_code == 1 and "> 10.10.20.66" in diff.text


def test_hash_and_base64(box):
    result = box.run("cd evidence && sha256sum -c SHA256SUMS")
    assert "installer.bin: FAILED" in result.text and result.exit_code == 1
    assert "host=portal.lab" in box.run("base64 -d ~/evidence/message.b64").text
    assert box.run("echo -n hi | base64").text == "aGk=\n"


def test_command_errors_are_friendly(box):
    assert "command not found" in box.run("hackertool").text
    assert "no text editor" in box.run("nano notes.txt").text
    assert "man ls" in box.run("ls --nope").text
    assert "never runs programs" in box.run("./evidence/Invoice_Nov.pdf").text


# ------------------------------------------------------------------ the lab network

def test_network_is_lab_only(box):
    assert "7 hosts up" in box.run("nmap -sn 10.10.20.0/24").text
    assert re.search(r"3306/tcp\s+open\s+mysql", box.run("nmap shop.lab").text)
    for line in ("ping 8.8.8.8", "curl http://example.com", "nmap 1.1.1.1", "nslookup google.com"):
        assert "offline" in box.run(line).text, line
    assert "IT Act" in box.run("nmap 8.8.8.0/24").text


def test_curl_pages_headers_and_tls(box):
    assert "admin-backup" in box.run("curl http://shop.lab/robots.txt").text
    assert "X-Powered-By: PHP/7.4.3" in box.run("curl -I http://shop.lab/").text
    assert "self-signed" in box.run("curl https://portal.lab/").text
    assert "Staff portal" in box.run("curl -k https://portal.lab/").text
    assert "Connection refused" in box.run("curl http://shop.lab:8080/").text or \
        "Couldn't connect" in box.run("curl http://shop.lab:8080/").text


# ------------------------------------------------------------------ limits and safety

def test_line_and_pipe_limits(box):
    assert "too long" in box.run("echo " + "x" * 600).text
    assert "pipe too long" in box.run(" | ".join(["echo a"] + ["sort"] * 10)).text


def test_output_sent_to_the_screen_is_capped(box):
    box.run("cat /var/log/auth.log /var/log/auth.log /var/log/auth.log > /tmp/a")
    result = box.run("cat /tmp/a /tmp/a /tmp/a /tmp/a")
    assert len(result.output) < 205_000 and "output cut" in result.output


def test_engine_never_imports_dangerous_modules():
    """CyberGuard Terminal must never run real programs, touch real files or open sockets."""
    banned = re.compile(r"^\s*(import|from)\s+(os|subprocess|socket|shutil|pty|ctypes|multiprocessing)\b|"
                        r"(?<![\w.])(eval|exec|compile|__import__|open)\(", re.M)
    for path in Path("app/cgos").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert not banned.search(source), f"{path} uses a forbidden module or function"


# ------------------------------------------------------------------ challenge checks

def test_every_challenge_can_be_solved_with_its_last_hint(machine):
    """The last hint of each challenge is a full command: running it must complete the challenge."""
    for challenge in load_guide().challenges:
        box = Box(machine)
        command = challenge.hints[-1].split("Run:", 1)[1].split("   (")[0].strip()
        result = box.run(command)
        assert any(matches(challenge.check, p) for p in result.pipelines), (challenge.key, command, result.text[:500])


def test_challenges_are_not_solved_by_shortcuts(machine):
    box = Box(machine)
    guide = load_guide()
    # Printing the right number without reading the log does not count.
    count = box.run('grep -c "Failed password" /var/log/auth.log').text.strip()
    fake = box.run(f"echo {count}")
    assert not matches(guide.by_key("count-failures").check, fake.pipelines[0])
    # Dumping the whole web log is not a targeted search.
    dump = box.run("grep . /var/log/shop/access.log")
    assert not matches(guide.by_key("sqli-hunt").check, dump.pipelines[0])
