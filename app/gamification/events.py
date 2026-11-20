"""
A tiny in-process event bus.

Services announce what happened ("onboarding.completed", later "lesson.completed",
"triage.correct" ...). Engines that care - badges now, missions in Phase 4 - subscribe.
The service does not need to know who is listening, which keeps modules independent.

    @on("onboarding.completed")
    def give_badge(db, user, **data): ...

    summary = emit(db, user, "onboarding.completed")
"""

from collections import defaultdict
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.gamification.rewards import RewardSummary
from app.models.user import User

Handler = Callable[..., RewardSummary | None]
_handlers: dict[str, list[Handler]] = defaultdict(list)


def on(event_name: str):
    """Decorator: register a function to run whenever `event_name` is emitted."""
    def register(func: Handler) -> Handler:
        _handlers[event_name].append(func)
        return func
    return register


def emit(db: Session, user: User, event_name: str, **data) -> RewardSummary:
    """Run every handler for this event and combine the rewards they gave."""
    summary = RewardSummary()
    for handler in _handlers[event_name]:
        result = handler(db, user, **data)
        if result is not None:
            summary.merge(result)
    return summary
