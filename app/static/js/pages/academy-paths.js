/** Training Academy home: one card per learning path, built from GET /api/academy/paths. */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { applyProgressBars, refreshIcons } from "../core/ui.js";

function progress(percent) {
  return el("div", { class: "progress" }, el("div", { class: "progress-fill", dataset: { progress: percent } }));
}

function pathCard(path, isNext) {
  const course = path.courses[0];
  const done = course.complete;
  const state = !path.unlocked ? "is-locked" : done ? "is-done" : isNext ? "is-next" : "";
  const cta = !path.unlocked
    ? el("span", { class: "path-lock" }, [icon("lock"), path.unlock_text])
    : course.lessons_written === 0
      ? el("span", { class: "path-lock" }, [icon("hourglass"), "Lessons coming soon"])
      : el("span", { class: "path-cta" }, [done ? "Review" : course.lessons_completed ? "Continue" : "Start", icon("arrow-right")]);

  const tag = path.unlocked && course.lessons_written > 0 ? "a" : "div";
  return el(tag, { class: `card path-card ${state}`, href: tag === "a" ? `/academy/course/${course.slug}` : null }, [
    el("div", { class: "path-top" }, [
      el("span", { class: "path-icon" }, icon(done ? "circle-check" : path.icon)),
      el("div", { class: "path-meta" }, [el("span", { class: "path-kicker" }, `PATH ${path.number} · ${course.difficulty.toUpperCase()}`),
        el("h3", {}, path.title)]),
    ]),
    el("p", {}, path.description),
    progress(course.percent),
    el("div", { class: "path-foot" }, [
      el("span", { class: "mono" }, `${course.lessons_completed}/${course.lessons_total} lessons${course.lessons_written < course.lessons_total ? ` · ${course.lessons_written} available` : ""}`),
      cta,
    ]),
  ]);
}

async function load() {
  const paths = await api("/api/academy/paths");
  const all = paths.flatMap((p) => p.courses);
  const completed = all.reduce((n, c) => n + c.lessons_completed, 0);
  const written = all.reduce((n, c) => n + c.lessons_written, 0);
  const nextPath = paths.find((p) => p.unlocked && !p.courses[0].complete && p.courses[0].lessons_written > 0);

  mount(document.getElementById("academy-stats"), [
    el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Lessons completed"), el("span", { class: "stat-value" }, `${completed}/${written}`)]),
    el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Paths unlocked"), el("span", { class: "stat-value" }, `${paths.filter((p) => p.unlocked).length}/${paths.length}`)]),
  ]);
  const grid = document.getElementById("path-grid");
  mount(grid, paths.map((p) => pathCard(p, p === nextPath)));
  grid.setAttribute("aria-busy", "false");
  refreshIcons();
  applyProgressBars();
}

load();
