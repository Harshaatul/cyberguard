"""
The avatars a player can choose during onboarding.

Each avatar is an original emblem: a Lucide icon on a coloured disc. Colours live in
components.css (.avatar--<key>), because our Content-Security-Policy forbids inline styles.
Avatar frames bought in the shop (Phase 8) will be drawn around these.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Avatar:
    key: str
    name: str
    icon: str
    tagline: str


AVATARS: tuple[Avatar, ...] = (
    Avatar("sentinel", "Sentinel", "shield", "Holds the line"),
    Avatar("netrunner", "Netrunner", "terminal", "Lives in the shell"),
    Avatar("analyst", "Analyst", "scan-eye", "Sees every pattern"),
    Avatar("cipher", "Cipher", "binary", "Speaks in code"),
    Avatar("hunter", "Hunter", "crosshair", "Tracks every threat"),
    Avatar("guardian", "Guardian", "shield-half", "Protects the network"),
    Avatar("oracle", "Oracle", "brain-circuit", "Trusts the model"),
    Avatar("ghost", "Ghost", "ghost", "Leaves no trace"),
)

AVATARS_BY_KEY = {avatar.key: avatar for avatar in AVATARS}
DEFAULT_AVATAR = AVATARS[0]


def get_avatar(key: str | None) -> Avatar:
    """Return the avatar for a key, falling back to the default for unknown keys."""
    return AVATARS_BY_KEY.get(key or "", DEFAULT_AVATAR)
