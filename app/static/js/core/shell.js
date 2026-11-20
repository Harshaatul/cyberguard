/**
 * shell.js - behaviour shared by every page: icons, progress bars, dropdowns,
 * mobile sidebar and logout. Loaded by base.html.
 */

import { api } from "./api.js";
import {
  applyProgressBars, formatLocalTimes, refreshIcons, setupPasswordToggles, toast,
} from "./ui.js";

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
    });
  });

  document.addEventListener("click", (event) => {
    if (!event.target.closest(".dropdown-panel")) closeAll();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeAll();
  });
}

function setupSidebar() {
  document.querySelectorAll("[data-action='open-sidebar']").forEach((button) =>
    button.addEventListener("click", () => document.body.classList.add("sidebar-open")));
  document.querySelectorAll("[data-action='close-sidebar']").forEach((el) =>
    el.addEventListener("click", () => document.body.classList.remove("sidebar-open")));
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

refreshIcons();
applyProgressBars();
formatLocalTimes();
setupPasswordToggles();
setupDropdowns();
setupSidebar();
setupLogout();
