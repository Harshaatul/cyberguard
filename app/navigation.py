"""
The sidebar menu, defined as data.

The template loops over this list, so adding a page later means adding one line here.
`phase` says when a module is built. Until then it is shown as locked with a "SOON" tag
instead of being a button that does nothing.
"""

from dataclasses import dataclass

# Change this number as each phase is finished; modules with phase <= it become live links.
CURRENT_PHASE = 5


@dataclass(frozen=True)
class NavItem:
    key: str
    label: str
    icon: str  # a Lucide icon name, see https://lucide.dev/icons
    url: str
    group: str
    phase: int
    admin_only: bool = False

    @property
    def is_live(self) -> bool:
        return self.phase <= CURRENT_PHASE


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem("home", "Command Center", "layout-dashboard", "/", "Learn", 1),
    NavItem("academy", "Training Academy", "graduation-cap", "/academy", "Learn", 3),
    NavItem("missions", "Mission Center", "target", "/missions", "Learn", 4),
    NavItem("simulation", "Live Simulation Lab", "radar", "/lab/simulation", "Practice", 6),
    NavItem("terminal", "CyberGuard Terminal", "terminal", "/lab/terminal", "Practice", 3),
    NavItem("website", "Website Security Lab", "globe", "/lab/website", "Practice", 7),
    NavItem("intel", "AI Threat Intelligence", "brain-circuit", "/intel", "Operate", 5),
    NavItem("events", "Security Events", "shield-alert", "/events", "Operate", 7),
    NavItem("reports", "Reports", "file-text", "/reports", "Operate", 7),
    NavItem("achievements", "Achievements", "trophy", "/achievements", "Compete", 8),
    NavItem("leaderboard", "Leaderboard", "medal", "/leaderboard", "Compete", 8),
    NavItem("mentor", "AI Cyber Mentor", "bot", "/mentor", "Assist", 9),
    NavItem("account", "Account & Security", "user", "/account", "Assist", 1),
    NavItem("admin", "Admin Panel", "settings", "/admin", "Admin", 9, admin_only=True),
)

NAV_GROUPS = ("Learn", "Practice", "Operate", "Compete", "Assist", "Admin")


def nav_for(is_admin: bool) -> list[tuple[str, list[NavItem]]]:
    """Return [(group name, [items])], hiding admin-only items from non-admins."""
    grouped = []
    for group in NAV_GROUPS:
        items = [i for i in NAV_ITEMS if i.group == group and (is_admin or not i.admin_only)]
        if items:
            grouped.append((group, items))
    return grouped
