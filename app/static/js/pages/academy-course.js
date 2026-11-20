/** Course page: chapters, lessons with their lock state, and optional self-checks. */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

const root = document.getElementById("course-app");
const STATE = {
  completed: ["circle-check", "is-done", "Review"],
  in_progress: ["play", "is-next", "Continue"],
  available: ["play", "is-next", "Start"],
  locked: ["lock", "is-locked", ""],
};

function lessonRow(lesson) {
  const [iconName, cls, action] = STATE[lesson.status];
  const open = lesson.status !== "locked";
  return el(open ? "a" : "div", { class: `lesson-row ${cls}`, href: open ? `/academy/lesson/${lesson.slug}` : null }, [
    el("span", { class: "lesson-state" }, icon(iconName)),
    el("div", {}, [el("h3", {}, lesson.title), el("p", {}, lesson.summary)]),
    el("div", { class: "lesson-facts" }, [el("span", {}, `${lesson.est_minutes} min`), el("span", {}, `${lesson.xp} XP`)]),
    el("span", { class: "lesson-action" }, open ? [action, " ", icon("arrow-right")] : "Locked"),
  ]);
}

function plannedRow(title) {
  return el("div", { class: "lesson-row is-planned" }, [
    el("span", { class: "lesson-state" }, icon("hourglass")),
    el("div", {}, [el("h3", {}, title), el("p", {}, "This lesson is being written.")]),
    el("div", { class: "lesson-facts" }), el("span", { class: "tag tag--muted" }, "Coming soon"),
  ]);
}

async function load() {
  const paths = await api("/api/academy/paths");
  const path = paths.find((p) => p.courses.some((c) => c.slug === root.dataset.slug));
  if (!path) { mount(root, el("p", {}, "Course not found.")); return; }
  const course = path.courses.find((c) => c.slug === root.dataset.slug);
  document.title = `${course.title} · CyberGuard`;

  const ring = el("div", { class: "ring" }, el("div", { class: "ring-inner" },
    el("div", {}, [el("div", { class: "ring-value" }, `${course.percent}%`), el("div", { class: "ring-label" }, "complete")])));
  ring.style.setProperty("--value", course.percent);

  mount(root, [
    el("nav", { class: "breadcrumbs" }, [el("a", { href: "/academy" }, "Academy"), icon("chevron-right"), el("span", {}, path.title)]),
    el("div", { class: "card course-hero" }, [
      el("div", {}, [
        el("span", { class: "eyebrow" }, `Path ${path.number} · ${path.title}`),
        el("h1", {}, course.title),
        el("p", {}, course.description),
        el("div", { class: "course-tags" }, [
          el("span", { class: "tag tag--cyan" }, course.difficulty),
          el("span", { class: "tag tag--muted" }, `${course.lessons_completed}/${course.lessons_total} lessons`),
          el("span", { class: "tag tag--lime" }, `+${course.xp_reward} XP on completion`),
          course.badge ? el("span", { class: "tag tag--purple" }, [icon("award"), "Course badge"]) : null,
        ]),
        !path.unlocked ? el("p", { class: "path-lock" }, [icon("lock"), path.unlock_text]) : null,
      ]),
      ring,
    ]),
    ...course.chapters.map((chapter, i) => el("section", { class: "chapter" }, [
      el("div", { class: "chapter-head" }, [el("h2", {}, [el("span", { class: "chapter-num" }, `CH ${i + 1}`), chapter.title])]),
      ...chapter.lessons.map(lessonRow),
      ...chapter.planned.map(plannedRow),
      chapter.quiz ? el("a", { class: "selfcheck-row", href: `/academy/self-check/${chapter.slug}` }, [
        icon("clipboard-check"),
        el("span", {}, `Optional self-check: ${chapter.quiz.title}`),
        el("span", { class: "mono muted" }, chapter.quiz.best === null ? "not taken" : `best ${chapter.quiz.best}%`),
        icon("arrow-right")]) : null,
    ])),
  ]);
  root.setAttribute("aria-busy", "false");
  refreshIcons();
}

load().catch((error) => mount(root, el("div", { class: "alert alert--error" }, error.message)));
