"""
The virtual filesystem (VFS) of the CyberGuard Terminal.

A machine IMAGE is a flat dictionary of path -> node, loaded from content/cgos/machines/.
A node is a small dictionary:

    {"type": "dir",  "mode": "755", "owner": "root", "group": "root"}
    {"type": "file", "mode": "640", "owner": "root", "group": "adm", "content": "...",
     "mtime": "2026-11-20T08:00:00"}

Optional file keys: "binary": true (not readable text), "kind": what `file` reports,
"size": the size `ls -l` shows for files whose real bytes we do not store.

Each learner's changes live in a separate OVERLAY:  path -> node (created/changed) or
path -> None (deleted). The image is never modified, so `cg reset` just empties the overlay.

Permissions work like Linux: owner / group / others, each with read (4), write (2) and
execute (1). The learner is the ordinary user "trainee", so /etc/shadow or /root are
off limits, exactly as on a real server.
"""

import posixpath
from collections.abc import Callable, Iterator
from datetime import datetime

NOT_FOUND = "No such file or directory"
DENIED = "Permission denied"
NOT_PERMITTED = "Operation not permitted"
NOT_DIR = "Not a directory"
IS_DIR = "Is a directory"
EXISTS = "File exists"
NOT_EMPTY = "Directory not empty"
NO_SPACE = "No space left on device (your CyberGuard Terminal storage is full: 1 MB)"

R, W, X = 4, 2, 1
STICKY = 0o1000
ENTRY_COST = 64  # bytes counted per overlay entry, so endless empty files also fill the quota


class FsError(Exception):
    """A filesystem problem, worded like Linux ("No such file or directory")."""


def mode_bits(node: dict) -> int:
    return int(node.get("mode", "644"), 8)


def node_size(node: dict) -> int:
    if node["type"] == "dir":
        return 4096
    if "size" in node:
        return int(node["size"])
    return len(node.get("content", "").encode("utf-8"))


def mode_string(node: dict) -> str:
    """644 -> '-rw-r--r--', 1777 dir -> 'drwxrwxrwt'."""
    bits = mode_bits(node)
    chars = ["d" if node["type"] == "dir" else "-"]
    for shift in (6, 3, 0):
        part = bits >> shift
        chars += ["r" if part & R else "-", "w" if part & W else "-", "x" if part & X else "-"]
    if bits & STICKY:
        chars[9] = "t" if chars[9] == "x" else "T"
    return "".join(chars)


class VirtualFS:
    def __init__(self, image: dict, overlay: dict, *, user: str, groups: list[str],
                 max_overlay_bytes: int = 1_000_000, clock: Callable[[], datetime] | None = None):
        self.image = image          # shared and read-only: never changed here
        self.overlay = overlay      # this learner's changes: changed in place
        self.user = user
        self.groups = set(groups)
        self.max_overlay_bytes = max_overlay_bytes
        self.clock = clock or datetime.now
        self.files_read: set[str] = set()   # used by challenge checks ("did they read auth.log?")
        self.changed = False
        self._children: dict[str, set[str]] | None = None
        self._overlay_bytes: int | None = None

    # ------------------------------------------------------------------ paths and lookups

    @staticmethod
    def resolve(path: str, cwd: str) -> str:
        """Turn a relative path into an absolute one: ('../etc', '/home/trainee') -> '/home/etc'."""
        norm = posixpath.normpath(posixpath.join(cwd, path) if path else cwd)
        return "/" + norm.lstrip("/") if norm.startswith("//") else norm

    def _index(self) -> dict[str, set[str]]:
        """parent folder -> names inside it (built once, then kept up to date)."""
        if self._children is None:
            children: dict[str, set[str]] = {}
            for path in [*self.image, *self.overlay]:
                if path != "/":
                    parent, name = posixpath.split(path)
                    children.setdefault(parent, set()).add(name)
            self._children = children
        return self._children

    def get(self, path: str) -> dict | None:
        """The node at `path`, or None. No permission checks."""
        if path in self.overlay:
            return self.overlay[path]
        return self.image.get(path)

    def can(self, node: dict, bit: int) -> bool:
        bits = mode_bits(node)
        if node.get("owner") == self.user:
            return bool((bits >> 6) & bit)
        if node.get("group") in self.groups:
            return bool((bits >> 3) & bit)
        return bool(bits & bit)

    def _enter_parents(self, path: str) -> str:
        """Walk from / down to the folder holding `path`, like the kernel does. Returns that folder."""
        parent = posixpath.dirname(path)
        chain = []
        current = parent
        while True:
            chain.append(current)
            if current == "/":
                break
            current = posixpath.dirname(current)
        for folder in reversed(chain):
            node = self.get(folder)
            if node is None:
                raise FsError(NOT_FOUND)
            if node["type"] != "dir":
                raise FsError(NOT_DIR)
            if not self.can(node, X):
                raise FsError(DENIED)
        return parent

    def stat(self, path: str) -> dict:
        if path != "/":
            self._enter_parents(path)
        node = self.get(path)
        if node is None:
            raise FsError(NOT_FOUND)
        return node

    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
            return True
        except FsError:
            return False

    def is_dir(self, path: str) -> bool:
        try:
            return self.stat(path)["type"] == "dir"
        except FsError:
            return False

    # ------------------------------------------------------------------ reading

    def read(self, path: str) -> dict:
        """Open a file for reading. Returns its node; records that the learner read it."""
        node = self.stat(path)
        if node["type"] == "dir":
            raise FsError(IS_DIR)
        if not self.can(node, R):
            raise FsError(DENIED)
        self.files_read.add(path)
        return node

    def read_text(self, path: str) -> str:
        return self.read(path).get("content", "")

    def list_dir(self, path: str) -> list[str]:
        node = self.stat(path)
        if node["type"] != "dir":
            raise FsError(NOT_DIR)
        if not self.can(node, R):
            raise FsError(DENIED)
        names = self._index().get(path, set())
        return sorted(n for n in names if self.get(posixpath.join(path, n)) is not None)

    def enter(self, path: str) -> None:
        """What `cd` needs: the folder exists and we may enter it (execute permission)."""
        node = self.stat(path)
        if node["type"] != "dir":
            raise FsError(NOT_DIR)
        if not self.can(node, X):
            raise FsError(DENIED)

    def walk(self, path: str, errors: list | None = None, max_depth: int = 64
             ) -> Iterator[tuple[str, dict, int]]:
        """Yield (path, node, depth) for `path` and everything under it, sorted by name."""
        node = self.stat(path)
        yield path, node, 0
        if node["type"] == "dir":
            yield from self._walk_children(path, node, 1, errors, max_depth)

    def _walk_children(self, path, node, depth, errors, max_depth):
        if depth > max_depth:
            return
        if not (self.can(node, R) and self.can(node, X)):
            if errors is not None:
                errors.append((path, DENIED))
            return
        for name in self.list_dir(path):
            child = posixpath.join(path, name)
            child_node = self.get(child)
            yield child, child_node, depth
            if child_node["type"] == "dir":
                yield from self._walk_children(child, child_node, depth + 1, errors, max_depth)

    # ------------------------------------------------------------------ writing

    def now(self) -> str:
        return self.clock().replace(microsecond=0).isoformat()

    def overlay_bytes(self) -> int:
        if self._overlay_bytes is None:
            self._overlay_bytes = sum(self._cost(n) for n in self.overlay.values())
        return self._overlay_bytes

    @staticmethod
    def _cost(node: dict | None) -> int:
        if node is None or node["type"] == "dir":
            return ENTRY_COST
        return ENTRY_COST + len(node.get("content", "").encode("utf-8"))

    def _put(self, path: str, node: dict | None) -> None:
        """Record a change in the overlay (node=None means deleted), keeping the size quota."""
        old_cost = self._cost(self.overlay[path]) if path in self.overlay else 0
        if node is None and path not in self.image:
            new_cost = 0  # it only ever existed in the overlay: simply forget it
        else:
            new_cost = self._cost(node)
        total = self.overlay_bytes() - old_cost + new_cost
        if new_cost > old_cost and total > self.max_overlay_bytes:
            raise FsError(NO_SPACE)
        if node is None and path not in self.image:
            self.overlay.pop(path, None)
        else:
            self.overlay[path] = node
        self._overlay_bytes = total
        if node is not None and path != "/":
            parent, name = posixpath.split(path)
            self._index().setdefault(parent, set()).add(name)
        self.changed = True

    def _writable_parent(self, path: str) -> dict:
        parent = self._enter_parents(path)
        parent_node = self.get(parent)
        if not self.can(parent_node, W):
            raise FsError(DENIED)
        return parent_node

    def write(self, path: str, content: str, *, append: bool = False, extra: dict | None = None) -> None:
        """Create or overwrite (or append to) a text file."""
        if path == "/":
            raise FsError(IS_DIR)
        self._enter_parents(path)
        node = self.get(path)
        if node is not None:
            if node["type"] == "dir":
                raise FsError(IS_DIR)
            if node.get("kind") == "null":
                return  # /dev/null swallows everything
            if not self.can(node, W):
                raise FsError(DENIED)
            new = {k: v for k, v in node.items() if k not in ("size", "binary", "kind")}
            new["content"] = (node.get("content", "") + content) if append else content
        else:
            self._writable_parent(path)
            new = {"type": "file", "mode": "664", "owner": self.user, "group": self.user,
                   "content": content}
        if extra:
            new.update(extra)
        new["mtime"] = self.now()
        self._put(path, new)

    def touch(self, path: str) -> None:
        node = self.stat(path) if self.exists(path) else None
        if node is None:
            self.write(path, "")
            return
        if node.get("kind") == "null":
            return
        if node["owner"] != self.user and not self.can(node, W):
            raise FsError(DENIED)
        self._put(path, {**node, "mtime": self.now()})

    def mkdir(self, path: str) -> None:
        if self.get(path) is not None and self.exists(path):
            raise FsError(EXISTS)
        self._writable_parent(path)
        self._put(path, {"type": "dir", "mode": "775", "owner": self.user, "group": self.user,
                         "mtime": self.now()})

    def _check_can_remove(self, path: str, node: dict) -> None:
        parent_node = self._writable_parent(path)
        sticky = mode_bits(parent_node) & STICKY
        if sticky and self.user not in (node.get("owner"), parent_node.get("owner")):
            raise FsError(NOT_PERMITTED)

    def remove(self, path: str) -> None:
        """Delete one file, or one EMPTY folder."""
        if path == "/":
            raise FsError(DENIED)
        node = self.stat(path)
        if node["type"] == "dir" and self.list_dir(path):
            raise FsError(NOT_EMPTY)
        self._check_can_remove(path, node)
        self._put(path, None)

    def remove_tree(self, path: str, errors: list) -> bool:
        """`rm -r`: delete everything we are allowed to; collect (path, reason) for the rest."""
        node = self.stat(path)
        if node["type"] == "dir":
            if not (self.can(node, R) and self.can(node, X)):
                errors.append((path, DENIED))
                return False
            for name in self.list_dir(path):
                self.remove_tree(posixpath.join(path, name), errors)
            if self.list_dir(path):
                return False  # something inside could not be removed, so the folder stays
        try:
            self._check_can_remove(path, node)
        except FsError as error:
            errors.append((path, str(error)))
            return False
        self._put(path, None)
        return True

    def chmod(self, path: str, mode: int) -> None:
        node = self.stat(path)
        if node.get("owner") != self.user:
            raise FsError(NOT_PERMITTED)
        self._put(path, {**node, "mode": format(mode, "o")})

    def copy_node(self, src: str, dst: str) -> None:
        """Copy one file (content and what it is), like `cp`."""
        node = self.read(src)
        extra = {k: node[k] for k in ("binary", "kind", "size") if k in node}
        self.write(dst, node.get("content", ""), extra=extra)
