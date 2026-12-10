"""
Configurable logging (report: "configurable logging", "log management").

Everything CyberGuard logs under the name "cyberguard" (and Uvicorn's own error messages) also
goes to data/logs/cyberguard.log. When that file reaches 1 MB it is renamed cyberguard.log.1
and a new one starts; 5 old files are kept, so the logs can never fill the disk.

How much detail is written is the "Application log detail" setting on the Admin Panel.
The Logs tab reads this file back, so administrators never need to open a terminal.
"""

import logging
import os
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

from app.config import BASE_DIR

LOG_FILE = Path(os.environ.get("CG_LOG_FILE") or BASE_DIR / "data" / "logs" / "cyberguard.log")
FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
LINE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ (\w+)\s+([\w.]+): (.*)$")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_LOGGERS = ("cyberguard", "uvicorn.error")
_handler: RotatingFileHandler | None = None


def setup(level: str = "INFO") -> None:
    """Start writing the log file. Safe to call more than once."""
    global _handler
    if _handler is None:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        _handler = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
        _handler.setFormatter(logging.Formatter(FORMAT))
        for name in _LOGGERS:
            logging.getLogger(name).addHandler(_handler)
    set_level(level)


def set_level(level: str) -> None:
    level = level if level in LEVELS else "INFO"
    logging.getLogger("cyberguard").setLevel(level)
    if _handler is not None:
        _handler.setLevel(level)


def read(limit: int = 300, minimum: str = "DEBUG", contains: str = "") -> dict:
    """The newest `limit` log entries (newest first), at `minimum` level or above.

    A Python error prints several lines (the traceback): they are kept with their entry."""
    if not LOG_FILE.exists():
        return {"file": LOG_FILE.name, "size_bytes": 0, "entries": [], "rotated_files": 0}
    lowest = LEVELS.index(minimum) if minimum in LEVELS else 0
    # Read at most the last 2 MB: the file rotates at 1 MB, so this is always the whole file.
    with LOG_FILE.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        handle.seek(max(0, size - 2_000_000))
        text = handle.read().decode("utf-8", errors="replace")
    entries: list[dict] = []
    for line in text.splitlines():
        match = LINE.match(line)
        if match:
            # Uvicorn logs ordinary messages under the name "uvicorn.error": call it "server".
            source = "server" if match.group(3) == "uvicorn.error" else match.group(3)
            entries.append({"time": match.group(1), "level": match.group(2), "source": source,
                            "message": match.group(4)})
        elif entries and line.strip():
            entries[-1]["message"] += "\n" + line  # a traceback line belongs to the entry above
    needle = contains.strip().lower()
    chosen = [e for e in entries if e["level"] in LEVELS and LEVELS.index(e["level"]) >= lowest
              and (not needle or needle in e["message"].lower() or needle in e["source"].lower())]
    rotated = sum(1 for n in range(1, 6) if LOG_FILE.with_name(f"{LOG_FILE.name}.{n}").exists())
    return {"file": LOG_FILE.name, "size_bytes": size, "rotated_files": rotated,
            "entries": list(reversed(chosen[-limit:])), "total_matching": len(chosen)}
