/**
 * shell.js - behaviour shared by every page: icons, progress bars, dropdowns,
 * notifications, mobile sidebar and logout. Loaded by base.html.
 */

import { api } from "./api.js";
import { el, icon, mount, timeAgo } from "./dom.js";
import {
  applyProgressBars, formatLocalTimes, refreshIcons, setupPasswordToggles, toast,
} from "./ui.js";

const NOTIFICATION_ICONS = { level_up: "chevrons-up", badge: "award", mission: "target", streak: "flame", alert: "shield-alert" };

function setupDropdowns() {
  const buttons = document.querySelectorAll("[data-dropdown]");
  const closeAll = (except) => {
    buttons.forEach((button) => {
      const panel = document.getElementById(`dropdown-${button.dataset.dropdown}`);
      if (panel && panel !== except) {
        panel.hidden = true;
        button.setAttribute("aria-expanded", "false");
      }
    });
  };

  buttons.forEach((button) => {
    const panel = document.getElementById(`dropdown-${button.dataset.dropdown}`);
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      const opening = panel.hidden;
      closeAll(panel);
      panel.hidden = !opening;
      button.setAttribute("aria-expanded", String(opening));
      if (opening) panel.dispatchEvent(new CustomEvent("dropdown:open"));
    });
  });

  document.addEventListener("click", (event) => {
    if (!event.target.closest(".dropdown-panel")) closeAll();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeAll();
  });
}

function setupNotifications() {
  const panel = document.getElementById("dropdown-notifications");
  const list = document.getElementById("notif-list");
  if (!panel || !list) return;
  const dot = document.querySelector(".notif-dot");
  const count = document.getElementById("notif-count");

  panel.addEventListener("dropdown:open", async () => {
    try {
      const data = await api("/api/notifications");
      if (data.items.length === 0) {
        mount(list, el("li", { class: "dropdown-empty" },
          "No notifications yet. Level-ups, badges and missions will appear here."));
      } else {
        mount(list, data.items.map((item) => el("li", { class: `notif-item${item.read ? "" : " is-unread"}` }, [
          icon(NOTIFICATION_ICONS[item.kind] || "bell"),
          el("div", {}, [
            el("strong", {}, item.title),
            item.body ? el("span", {}, item.body) : null,
            el("time", { datetime: item.created_at }, timeAgo(item.created_at)),
          ]),
        ])));
        refreshIcons();
      }
      if (data.unread > 0) {
        await api("/api/notifications/read-all", { method: "POST" });
        if (dot) dot.hidden = true;
        if (count) count.textContent = "0 new";
      }
    } catch (error) {
      mount(list, el("li", { class: "dropdown-empty" }, error.message));
    }
  });
}

function setupSidebar() {
  document.querySelectorAll("[data-action='open-sidebar']").forEach((button) =>
    button.addEventListener("click", () => document.body.classList.add("sidebar-open")));
  document.querySelectorAll("[data-action='close-sidebar']").forEach((node) =>
    node.addEventListener("click", () => document.body.classList.remove("sidebar-open")));
}

function setupLogout() {
  document.querySelectorAll("[data-action='logout']").forEach((button) => {
    button.addEventListener("click", async () => {
      try {
        await api("/api/auth/logout", { method: "POST" });
        window.location.href = "/login";
      } catch (error) {
        toast(error.message, "error");
      }
    });
  });
}

/**
 * Pages announce "the player's numbers changed" with  window.dispatchEvent(new Event("cg:progress")).
 * The top bar then asks the server for the real numbers (it never adds XP up by itself).
 */
function setupHud() {
  const set = (name, text) => document.querySelectorAll(`[data-hud="${name}"]`).forEach((node) => { node.textContent = text; });
  window.addEventListener("cg:progress", async () => {
    try {
      const hud = await api("/api/hud");
      set("level", hud.level);
      set("rank", hud.rank_title);
      set("coins", hud.coins);
      set("streak", `${hud.streak} ${hud.streak === 1 ? "day" : "days"}`);
      set("xp", hud.xp_for_next ? `${hud.xp_into_level} / ${hud.xp_for_next}` : "MAX");
      document.querySelectorAll('[data-hud="xp-fill"]').forEach((bar) => {
        bar.dataset.progress = hud.percent;
        bar.parentElement.setAttribute("aria-valuenow", hud.percent);
      });
      applyProgressBars(document.querySelector(".topbar"));
    } catch {
      /* the top bar simply keeps its old numbers */
    }
  });
}

refreshIcons();
applyProgressBars();
setupHud();
formatLocalTimes();
setupPasswordToggles();
setupDropdowns();
setupNotifications();
setupSidebar();
setupLogout();
