/**
 * Pieces shared by the Mission Center, the mission page and the Command Center:
 * daily/weekly mission cards, difficulty stars, reward chips and the "resets in" text.
 * Everything shown here comes from the server; the browser never decides progress.
 */

import { el, icon } from "../core/dom.js";

export const DIFFICULTY = { beginner: 1, intermediate: 2, advanced: 3, expert: 4 };

export function stars(difficulty) {
  const filled = DIFFICULTY[difficulty] || 1;
  return el("span", { class: "mission-stars", title: `Difficulty: ${difficulty}`, "aria-label": `Difficulty: ${difficulty}` },
    [1, 2, 3, 4].map((n) => icon("star", n <= filled ? "is-on" : "")));
}

export function rewardChips(mission, compact = false) {
  return el("div", { class: `mission-rewards${compact ? " is-compact" : ""}` }, [
    el("span", { class: "xp-chip" }, `+${mission.xp} XP`),
    el("span", { class: "coin-chip" }, [icon("coins"), `+${mission.coins}`]),
    mission.badge ? el("span", { class: `tag tag--purple mission-badge-tag` }, [icon(mission.badge.icon), mission.badge.name]) : null,
  ]);
}

/** "resets in 5 h 12 min" from an ISO time sent by the server. */
export function resetsIn(iso) {
  const ms = new Date(iso).getTime() - Date.now();
  if (!(ms > 0)) return "resets soon";
  const minutes = Math.floor(ms / 60000);
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  if (days) return `resets in ${days} d ${hours} h`;
  return hours ? `resets in ${hours} h ${minutes % 60} min` : `resets in ${minutes % 60} min`;
}

export function periodicCard(item) {
  const done = item.status === "completed";
  const percent = Math.round((100 * Math.min(item.progress, item.target)) / item.target);
  const body = [
    el("span", { class: "periodic-icon" }, icon(done ? "circle-check" : item.icon)),
    el("div", { class: "periodic-main" }, [
      el("div", { class: "periodic-head" }, [el("strong", {}, item.title), el("span", { class: "xp-chip" }, `+${item.xp} XP`)]),
      el("p", {}, item.summary),
      el("div", { class: "periodic-progress" }, [
        el("div", { class: "progress", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": item.target,
          "aria-valuenow": Math.min(item.progress, item.target), "aria-label": item.step },
          el("div", { class: "progress-fill", "data-progress": String(percent) })),
        el("span", { class: "mono" }, done ? "Done" : `${Math.min(item.progress, item.target)}/${item.target}`),
      ]),
    ]),
  ];
  const href = !done && item.link ? item.link.href : null;
  return el(href ? "a" : "div", { class: `periodic-card${done ? " is-done" : ""}`, href,
    title: href ? item.link.label : null }, body);
}
