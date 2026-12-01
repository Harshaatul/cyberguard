"""
Field Guide challenges for the free CyberGuard Terminal lab (content/cgos/challenges.json).

Each challenge teaches one skill and is completed by DOING it in the terminal: the server
watches the commands you run and checks them with app/cgos/checks.py. There is no answer
box to type a flag into. The checks stay on the server; the browser only gets the brief and hints.
"""

import json
from dataclasses import dataclass
from functools import lru_cache

from app.cgos.checks import validate
from app.cgos.commands import REGISTRY
from app.config import BASE_DIR

CHALLENGES_FILE = BASE_DIR / "content" / "cgos" / "challenges.json"


@dataclass(frozen=True)
class Challenge:
    key: str
    number: int
    title: str
    category: str
    difficulty: str
    brief: str
    why: str
    learn: tuple[str, ...]
    hints: tuple[str, ...]
    check: dict
    xp: int
    coins: int

    @property
    def source_key(self) -> str:
        return f"terminal:{self.key}"

    def public(self) -> dict:
        """What the browser may see (never the check)."""
        return {"key": self.key, "number": self.number, "title": self.title, "category": self.category,
                "difficulty": self.difficulty, "brief": self.brief, "why": self.why,
                "learn": list(self.learn), "hints": list(self.hints), "xp": self.xp, "coins": self.coins}


@dataclass(frozen=True)
class Guide:
    categories: tuple[tuple[str, str, str], ...]  # (key, title, description)
    challenges: tuple[Challenge, ...]
    log_category: str

    def by_key(self, key: str) -> Challenge | None:
        return next((c for c in self.challenges if c.key == key), None)

    def log_challenges(self) -> list[Challenge]:
        return [c for c in self.challenges if c.category == self.log_category]


@lru_cache(maxsize=1)
def load_guide() -> Guide:
    data = json.loads(CHALLENGES_FILE.read_text(encoding="utf-8"))
    categories = tuple((c["key"], c["title"], c.get("description", "")) for c in data["categories"])
    known = {c[0] for c in categories}
    challenges, seen = [], set()
    for number, item in enumerate(data["challenges"], start=1):
        where = f"challenges.json '{item.get('key')}'"
        if item["key"] in seen:
            raise ValueError(f"{where}: duplicate key")
        seen.add(item["key"])
        if item["category"] not in known:
            raise ValueError(f"{where}: unknown category '{item['category']}'")
        for name in item.get("learn", []) + item["check"].get("commands", []):
            if name not in REGISTRY:
                raise ValueError(f"{where}: unknown command '{name}'")
        validate(item["check"], where)
        challenges.append(Challenge(
            key=item["key"], number=number, title=item["title"], category=item["category"],
            difficulty=item.get("difficulty", "beginner"), brief=item["brief"], why=item.get("why", ""),
            learn=tuple(item.get("learn", [])), hints=tuple(item.get("hints", [])), check=item["check"],
            xp=item.get("xp", 40), coins=item.get("coins", 10)))
    return Guide(categories, tuple(challenges), data.get("log_category", "logs"))
