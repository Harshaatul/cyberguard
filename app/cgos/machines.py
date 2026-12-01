"""
Practice machines: load them from content/cgos/machines/*.json into the database, and turn a
database row into a ready-to-use Machine (cached in memory, rebuilt only when the file changes).

A machine file looks like:
    {"slug": "analyst-ws", "hostname": "analyst-ws", "title": "...",
     "user": {"name": "trainee", "uid": 1000, "gid": 1000, "home": "/home/trainee",
              "groups": [["trainee", 1000], ["adm", 4]]},
     "os": {"name": "CyberGuard Linux", "version": "1.0", "kernel": "6.8.0-cgos"},
     "motd": "welcome text shown when the terminal opens",
     "processes": [...], "files": {"/path": {node}, ...}, "network": {...}}
"""

import hashlib
import json
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cgos.commands import REGISTRY
from app.cgos.network import Network
from app.config import BASE_DIR
from app.models.cgos import OsMachine

MACHINES_DIR = BASE_DIR / "content" / "cgos" / "machines"
DEFAULT_MACHINE = "analyst-ws"


class MachineError(ValueError):
    pass


@dataclass
class Machine:
    id: int
    slug: str
    hostname: str
    title: str
    version: str
    user: dict
    os: dict
    motd: str
    image: dict
    network: Network
    processes: list = field(default_factory=list)
    uids: dict = field(default_factory=dict)
    gids: dict = field(default_factory=dict)


_cache: dict[tuple[str, str], Machine] = {}


def _ids(text: str, column: int) -> dict[str, int]:
    """Read names -> ids from /etc/passwd (column 2) or /etc/group (column 2)."""
    ids = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) > column and parts[column].isdigit():
            ids[parts[0]] = int(parts[column])
    return ids


def _builtin_programs(files: dict) -> dict:
    """Every command appears as a program in /usr/bin, so `ls /usr/bin` and `which` look real."""
    programs = {}
    for name, spec in REGISTRY.items():
        digest = hashlib.sha256(name.encode()).digest()
        programs[f"/usr/bin/{name}"] = {
            "type": "file", "mode": "755", "owner": "root", "group": "root", "binary": True,
            "kind": "ELF 64-bit LSB pie executable, x86-64, dynamically linked (CyberGuard Terminal built-in)",
            "size": 18_000 + int.from_bytes(digest[:3], "big") % 260_000,
            "content": f"\x7fELF CyberGuard Terminal built-in program: {spec.alias_of or name}\n",
            "mtime": "2026-11-01T09:00:00",
        }
    for folder in ("/usr", "/usr/bin"):
        programs.setdefault(folder, {"type": "dir", "mode": "755", "owner": "root", "group": "root",
                                     "mtime": "2026-11-01T09:00:00"})
    return {**programs, **files}


def compile_machine(row: OsMachine) -> Machine:
    key = (row.slug, row.version)
    if key not in _cache:
        image = row.image_json
        files = _builtin_programs(image["files"])
        passwd = files.get("/etc/passwd", {}).get("content", "")
        groups = files.get("/etc/group", {}).get("content", "")
        _cache[key] = Machine(
            id=row.id, slug=row.slug, hostname=row.hostname, title=row.title, version=row.version,
            user=image["user"], os=image.get("os", {}), motd=image.get("motd", ""), image=files,
            network=Network(row.network_json, row.hostname), processes=image.get("processes", []),
            uids=_ids(passwd, 2), gids=_ids(groups, 2),
        )
    return _cache[key]


def get_machine(db: Session, slug: str = DEFAULT_MACHINE) -> Machine:
    row = db.scalar(select(OsMachine).where(OsMachine.slug == slug))
    if row is None:
        raise MachineError(f"Practice machine '{slug}' is not installed. Restart the server to load it.")
    return compile_machine(row)


def _validate(data: dict, name: str) -> None:
    for key in ("slug", "hostname", "title", "user", "files", "network"):
        if key not in data:
            raise MachineError(f"{name}: missing '{key}'")
    files = data["files"]
    for path, node in files.items():
        if not path.startswith("/") or (path != "/" and path.endswith("/")):
            raise MachineError(f"{name}: bad path '{path}'")
        if node.get("type") not in ("file", "dir"):
            raise MachineError(f"{name}: '{path}' needs type file or dir")
        parent = path.rsplit("/", 1)[0] or "/"
        if path != "/" and files.get(parent, {}).get("type") != "dir":
            raise MachineError(f"{name}: the folder holding '{path}' is missing")
    if data["user"]["home"] not in files:
        raise MachineError(f"{name}: the home folder {data['user']['home']} is missing")


def sync_machines(db: Session) -> int:
    count = 0
    for path in sorted(MACHINES_DIR.glob("*.json")):
        text = path.read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise MachineError(f"{path.name} is not valid JSON: {error}") from error
        _validate(data, path.name)
        version = hashlib.sha256(text.encode()).hexdigest()[:16]
        row = db.scalar(select(OsMachine).where(OsMachine.slug == data["slug"]))
        if row is None:
            row = OsMachine(slug=data["slug"])
            db.add(row)
        if row.version != version:
            row.hostname, row.title, row.version = data["hostname"], data["title"], version
            row.image_json = {k: v for k, v in data.items() if k not in ("network", "slug", "hostname", "title")}
            row.network_json = data["network"]
        count += 1
    db.commit()
    return count
