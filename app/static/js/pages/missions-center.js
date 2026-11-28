/**
 * Mission Center: the story map (M-001 to M-007), the featured mission, and today's daily
 * and this week's weekly missions. All data comes from GET /api/missions.
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { applyProgressBars, refreshIcons, toast } from "../core/ui.js";
import { showReward } from "../components/reward-reveal.js";
import { periodicCard, resetsIn, rewardChips, stars } from "../components/missions.js";

const root = document.getElementById("missions-root");

// Node positions on the map, in percent of its width and height (a zig-zag path).
const POINTS = [[7, 70], [21, 30], [36, 70], [50, 30], [64, 70], [79, 30], [93, 62]];
const NODE_ICON = { completed: "check", active: "crosshair", available: null, locked: "lock" };
const STATUS_TEXT = { completed: "Completed", active: "In progress", available: "Ready", locked: "Locked" };

function mapNode(mission, index) {
  const [x, y] = POINTS[index] || [50, 50];
  const open = mission.status !== "locked";
  const node = el(open ? "a" : "div", {
    class: `map-node is-${mission.status}`, href: open ? `/missions/${mission.code}` : null,
    "aria-label": `${mission.code} ${mission.title}: ${STATUS_TEXT[mission.status]}`,
  }, [
    el("span", { class: "map-dot" }, icon(NODE_ICON[mission.status] || mission.icon)),
    el("span", { class: "map-label" }, [el("span", { class: "map-code" }, mission.code), el("span", { class: "map-title" }, mission.title)]),
  ]);
  // Set through the CSS object model: inline style="" attributes are blocked by our CSP.
  node.style.setProperty("--x", `${x}%`);
  node.style.setProperty("--y", `${y}%`);
  return node;
}

function mapLines(story) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 100 100");
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", "map-lines");
  svg.setAttribute("aria-hidden", "true");
  for (let i = 0; i < story.length - 1; i += 1) {
    const [x1, y1] = POINTS[i];
    const [x2, y2] = POINTS[i + 1];
    const line = document.createElementNS(ns, "line");
    Object.entries({ x1, y1, x2, y2 }).forEach(([k, v]) => line.setAttribute(k, v));
    line.setAttribute("class", story[i].status === "completed" ? "is-done" : story[i + 1].status !== "locked" ? "is-open" : "");
    line.setAttribute("vector-effect", "non-scaling-stroke");
    svg.append(line);
  }
  return svg;
}

function featured(story) {
  const mission = story.find((m) => m.status === "active") || story.find((m) => m.status === "available");
  if (!mission) {
    return el("div", { class: "card featured-mission is-all-done" }, [
      el("span", { class: "eyebrow" }, "Case CG-1123"),
      el("h2", {}, "Every story mission is complete"),
      el("p", { class: "muted" }, "You worked the whole case, from the first failed login to the final report. Daily and weekly missions keep coming."),
    ]);
  }
  const action = mission.status === "active" ? "Continue mission" : "Open briefing";
  return el("div", { class: "card featured-mission" }, [
    el("div", { class: "featured-top" }, [
      el("span", { class: "featured-icon" }, icon(mission.icon)),
      el("div", {}, [
        el("div", { class: "featured-kicker" }, [el("span", { class: "mono" }, mission.code), stars(mission.difficulty),
          el("span", { class: `tag ${mission.status === "active" ? "tag--lime" : "tag--cyan"}` }, mission.status === "active" ? "In progress" : "Next mission")]),
        el("h2", {}, mission.title),
      ]),
    ]),
    el("p", {}, mission.summary),
    mission.status === "active" ? el("div", { class: "featured-progress" }, [
      el("div", { class: "progress" }, el("div", { class: "progress-fill", "data-progress": String(Math.round(100 * mission.steps_done / mission.steps_total)) })),
      el("span", { class: "mono" }, `${mission.steps_done}/${mission.steps_total} objectives`)]) : null,
    el("div", { class: "featured-foot" }, [rewardChips(mission),
      el("a", { class: "btn btn--primary", href: `/missions/${mission.code}` }, [icon("arrow-right"), action])]),
  ]);
}

function periodicSection(title, iconName, items, resets, empty) {
  return el("section", { class: "card periodic-section", "aria-label": title }, [
    el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon(iconName), title]),
      el("span", { class: "tag tag--muted" }, resetsIn(resets))]),
    items.length ? el("div", { class: "periodic-list" }, items.map(periodicCard)) : el("p", { class: "muted" }, empty),
  ]);
}

function render(data) {
  const { story, stats } = data;
  mount(root, [
    el("div", { class: "missions-hero" }, [
      el("div", {}, [el("span", { class: "eyebrow" }, "Operations"), el("h1", {}, "Mission Center"),
        el("p", { class: "muted" }, "Story missions follow case CG-1123 from the first alert to the final report. Daily and weekly missions keep your skills sharp.")]),
      el("div", { class: "academy-stats" }, [
        el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Story missions"), el("span", { class: "stat-value" }, `${stats.story_done}/${stats.story_total}`)]),
        el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Missions completed"), el("span", { class: "stat-value" }, String(stats.completed_total))]),
      ]),
    ]),
    el("section", { class: "card mission-map-card", "aria-label": "Story mission map" }, [
      el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("map"), "Case CG-1123: story missions"]),
        data.full_access ? el("span", { class: "tag tag--purple" }, [icon("key-round"), "Admin: all missions open"]) : null]),
      el("div", { class: "mission-map" }, [mapLines(story), ...story.map(mapNode)]),
      el("ul", { class: "map-legend" }, [["is-completed", "Completed"], ["is-active", "In progress"], ["is-available", "Ready to start"], ["is-locked", "Locked"]]
        .map(([cls, text]) => el("li", {}, [el("span", { class: `legend-dot ${cls}` }), text]))),
    ]),
    el("div", { class: "missions-grid" }, [
      featured(story),
      periodicSection("Daily missions", "calendar-check", data.daily, data.resets.daily, "Nothing to do today: every daily task is already finished."),
    ]),
    periodicSection(`Weekly missions · ${data.resets.week}`, "calendar-range", data.weekly, data.resets.weekly, "No weekly missions left for you this week."),
  ]);
  refreshIcons();
  applyProgressBars(root);
}

async function load() {
  try {
    const data = await api("/api/missions");
    render(data);
    root.removeAttribute("aria-busy");
    if (data.reward && data.reward.missions && data.reward.missions.length) await showReward(data.reward);
  } catch (error) {
    mount(root, el("div", { class: "card" }, el("p", {}, error.message)));
    toast(error.message, "error");
  }
}

load();
