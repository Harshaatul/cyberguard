"""
Load the badge catalogue from content/badges.json into the database.

It runs automatically when the server starts, and it is safe to run many times:
existing badges are updated, new ones are added, nothing is duplicated.
You can also run it by hand:  python -m app.gamification.seed
"""

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import BASE_DIR
from app.models.gamification import Badge

BADGES_FILE = BASE_DIR / "content" / "badges.json"


def sync_badges(db: Session) -> int:
    data = json.loads(BADGES_FILE.read_text(encoding="utf-8"))
    existing = {badge.code: badge for badge in db.scalars(select(Badge))}
    for order, item in enumerate(data["badges"]):
        badge = existing.get(item["code"]) or Badge(code=item["code"])
        badge.name = item["name"]
        badge.description = item["description"]
        badge.rarity = item["rarity"]
        badge.icon = item["icon"]
        badge.criteria_type = item["criteria_type"]
        badge.criteria_params_json = item.get("criteria_params", {})
        badge.xp_reward = item.get("xp_reward", 0)
        badge.coin_reward = item.get("coin_reward", 0)
        badge.sort_order = order
        db.add(badge)
    db.commit()
    return len(data["badges"])


if __name__ == "__main__":
    from app.database import SessionLocal

    with SessionLocal() as session:
        print(f"Synced {sync_badges(session)} badges.")
