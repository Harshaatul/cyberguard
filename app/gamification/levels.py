"""
Level and rank rules (blueprint section 6).

The XP needed to go from level n to n+1 is 150 * n + 150, so:
    L1 0, L2 300, L3 750, L4 1350, L5 2100, L6 3000, L7 4050, L8 5250, L9 6600, L10 8100

This file is pure logic (no database, no web code), so it is easy to unit-test.
"""

from dataclasses import dataclass

RANK_TITLES = (
    "Cyber Rookie",
    "Digital Explorer",
    "Security Apprentice",
    "Threat Hunter",
    "Cyber Analyst",
    "Security Specialist",
    "SOC Operator",
    "Cyber Guardian",
    "Elite Defender",
    "Cyber Legend",
)
MAX_LEVEL = len(RANK_TITLES)


def xp_to_advance(level: int) -> int:
    """XP needed to go from `level` to `level + 1`."""
    return 150 * level + 150


def _build_thresholds() -> tuple[int, ...]:
    totals = [0]
    for level in range(1, MAX_LEVEL):
        totals.append(totals[-1] + xp_to_advance(level))
    return tuple(totals)


# LEVEL_THRESHOLDS[i] = total XP needed to reach level i + 1
LEVEL_THRESHOLDS = _build_thresholds()


@dataclass(frozen=True)
class LevelProgress:
    level: int
    rank_title: str
    total_xp: int
    xp_into_level: int  # XP earned since reaching the current level
    xp_for_next: int    # size of the current level (0 at max level)
    next_rank_title: str | None

    @property
    def percent(self) -> int:
        if self.xp_for_next == 0:
            return 100
        return min(100, round(100 * self.xp_into_level / self.xp_for_next))


def level_for_xp(total_xp: int) -> int:
    level = 1
    for index, needed in enumerate(LEVEL_THRESHOLDS):
        if total_xp >= needed:
            level = index + 1
    return level


def progress_for_xp(total_xp: int) -> LevelProgress:
    total_xp = max(0, total_xp)
    level = level_for_xp(total_xp)
    start = LEVEL_THRESHOLDS[level - 1]
    if level >= MAX_LEVEL:
        return LevelProgress(level, RANK_TITLES[level - 1], total_xp, total_xp - start, 0, None)
    return LevelProgress(
        level=level,
        rank_title=RANK_TITLES[level - 1],
        total_xp=total_xp,
        xp_into_level=total_xp - start,
        xp_for_next=LEVEL_THRESHOLDS[level] - start,
        next_rank_title=RANK_TITLES[level],
    )
