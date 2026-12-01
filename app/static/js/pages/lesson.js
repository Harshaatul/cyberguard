/**
 * The lesson room.
 *
 * Loads GET /api/academy/lessons/<slug>, then shows one step at a time with the stage tracker.
 * How each step is completed depends on its check_type:
 *   none            -> pressing Next tells the server the step was read
 *   replay_watched  -> reaching the last replay frame tells the server
 *   sandbox_result  -> the server runs the sandbox and decides
 *   sort / ip_block -> the server marks the answer
 *   command_output  -> the learner types commands in a CyberGuard Terminal; the server
 *                      watches them and completes the step when the investigation is done
 * The browser never sees the answers, and the server refuses steps done out of order.
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { refreshIcons, toast } from "../core/ui.js";
import { renderBlocks } from "../components/blocks.js";
import { createReplay } from "../components/replay.js";
import { createSandbox } from "../components/sandboxes.js";
import { createLogHunt, createSort } from "../components/exercises.js";
import { announceProgress, showReward } from "../components/reward-reveal.js";
import { createTerminal } from "../components/terminal.js";

const root = document.getElementById("lesson-app");
const slug = root.dataset.slug;
const STAGE_NAMES = { story: "Story", how: "How it works", watch: "Watch it", try: "Try it", detect: "Detect it", defend: "Defend it" };
const STAGE_ICONS = { story: "book-open", how: "lightbulb", watch: "play", try: "crosshair", detect: "search", defend: "shield-check" };
const PANEL_DEFAULTS = { replay: ["clapperboard", "Attack replay"], sandbox: ["flask-conical", "Sandbox"],
  sort: ["layout-grid", "Exercise"], log_hunt: ["file-search", "Log analysis"], terminal: ["terminal", "CyberGuard Terminal"] };

let lesson;
let index = 0;
let replay = null;
let terminal = null; // the live terminal of the current step, closed when the step changes
let courseCompleted = false;
const chrome = { header: null, tracker: null, footer: null }; // parts redrawn after a step completes

const firstOpenIndex = () => {
  const i = lesson.steps.findIndex((s) => !s.completed);
  return i === -1 ? lesson.steps.length - 1 : i;
};

function savePosition() {
  api(`/api/academy/lessons/${slug}/position`, { method: "POST", body: { step_index: index } }).catch(() => {});
}

/** Redraw only the header, stage tracker and footer, so a sandbox result stays on screen. */
function refreshChrome() {
  const step = lesson.steps[index];
  const fresh = { header: header(), tracker: tracker(), footer: footer(step) };
  Object.keys(chrome).forEach((key) => { chrome[key].replaceWith(fresh[key]); chrome[key] = fresh[key]; });
  refreshIcons();
}

async function handleCompletion(step, response) {
  if (!response.step_completed) return;
  const firstTime = !step.completed;
  step.completed = true;
  const reward = response.reward;
  if (response.lesson_completed) {
    lesson.status = "completed";
    courseCompleted = Boolean(response.course_completed);
    await showReward(reward);
  } else if (firstTime && reward && reward.xp) {
    toast(`+${reward.xp} XP${reward.coins ? `, +${reward.coins} coins` : ""}`);
    announceProgress();
    if (reward.badges.length || reward.leveled_up) await showReward(reward);
  }
  refreshChrome();
}

function buildPanel(step) {
  const panel = step.panel;
  if (!panel) return null;
  let body;
  if (panel.type === "replay") {
    replay = createReplay(panel, {
      onFinished: async () => {
        if (step.completed) return;
        try {
          await handleCompletion(step, await api(`/api/academy/steps/${step.id}/done`, { method: "POST" }));
        } catch (error) { toast(error.message, "error"); }
      },
    });
    body = replay.root;
  } else if (panel.type === "sandbox") {
    body = createSandbox(panel, async (inputs) => {
      const response = await api(`/api/academy/steps/${step.id}/run`, { method: "POST", body: { inputs } }).catch((error) => {
        toast(error.message, "error");
        throw error;
      });
      if (response.note) toast(response.note, "error");
      // Let the sandbox draw its result first, then celebrate.
      setTimeout(() => handleCompletion(step, response), panel.sandbox === "brute_force" ? 2600 : 600);
      return response;
    });
  } else if (panel.type === "sort" || panel.type === "log_hunt") {
    const submit = async (answer) => {
      const response = await api(`/api/academy/steps/${step.id}/submit`, { method: "POST", body: { answer } })
        .catch((error) => { toast(error.message, "error"); throw error; });
      setTimeout(() => handleCompletion(step, response), 700);
      return response;
    };
    body = panel.type === "sort" ? createSort(panel, submit) : createLogHunt(panel, submit);
  } else if (panel.type === "terminal") {
    body = terminalPanel(step, panel);
  }
  const [iconName, fallbackTitle] = PANEL_DEFAULTS[panel.type];
  return el("section", { class: "card panel", "aria-label": panel.title || fallbackTitle }, [
    el("div", { class: "panel-head" }, [
      el("span", { class: "panel-title" }, [icon(iconName), panel.title || fallbackTitle]),
      step.xp ? el("span", { class: "xp-chip" }, `+${step.xp} XP`) : null,
    ]),
    el("div", { class: `panel-body${panel.type === "terminal" ? " panel-body--terminal" : ""}` }, body),
  ]);
}

function terminalPanel(step, panel) {
  const done = el("div", { class: "terminal-done", hidden: !step.completed }, [icon("shield-check"),
    el("div", {}, [el("strong", {}, "Investigation complete"),
      el("p", { "data-role": "text" }, "You found it in the log. Continue to the next stage.")])]);
  terminal = createTerminal({
    url: `/ws/terminal?lesson=${encodeURIComponent(slug)}&step=${step.id}`,
    title: "CyberGuard Terminal", compact: true,
    onResult: (reply) => {
      if (!reply.step) return;
      if (reply.step.note) { toast(reply.step.note, "error"); return; }
      if (!reply.step.step_completed) return;
      if (reply.step.success_text) done.querySelector("[data-role=text]").textContent = reply.step.success_text;
      done.hidden = false;
      setTimeout(() => handleCompletion(step, reply.step), 700);
    },
  });
  return [
    panel.task ? el("div", { class: "terminal-task" }, [icon("crosshair"),
      el("p", {}, [el("strong", {}, "Your task: "), panel.task])]) : null,
    terminal.root,
    done,
  ];
}

function tracker() {
  const reachable = firstOpenIndex();
  return el("ol", { class: "stages", "aria-label": "Lesson stages" }, lesson.steps.map((step, i) => {
    const state = i === index ? "is-current" : step.completed ? "is-done" : i <= reachable ? "is-reachable" : "";
    const canGo = lesson.full_access || i <= reachable || step.completed;
    return el("li", {}, el("button", {
      class: `stage ${state}`, type: "button", disabled: !canGo, "aria-current": i === index ? "step" : null,
      onclick: () => { if (canGo) { index = i; savePosition(); render(); } },
    }, [icon(step.completed ? "circle-check" : canGo ? STAGE_ICONS[step.stage] : "lock"),
      el("span", { class: "stage-index" }, String(i + 1)), el("span", { class: "stage-name" }, STAGE_NAMES[step.stage])]));
  }));
}

function footer(step) {
  const isLast = index === lesson.steps.length - 1;
  const back = el("button", { class: "btn btn--ghost", type: "button", disabled: index === 0 }, [icon("arrow-left"), "Back"]);
  back.addEventListener("click", () => { index -= 1; savePosition(); render(); });

  const needsTask = !["none", "replay_watched"].includes(step.check_type);
  const canAdvance = step.completed || step.check_type === "none" || lesson.full_access;
  const status = step.completed
    ? el("span", { class: "step-status is-done" }, [icon("circle-check"), "Step complete"])
    : lesson.full_access && step.check_type !== "none"
      ? el("span", { class: "step-status is-admin" }, [icon("key-round"), "Admin access: you may skip this task"])
    : step.check_type === "replay_watched"
      ? el("span", { class: "step-status is-waiting" }, [icon("play"), "Play the replay to the end"])
      : needsTask
        ? el("span", { class: "step-status is-waiting" }, [icon("crosshair"), "Complete the task to continue"])
        : el("span", { class: "step-status" }, "");

  const next = el("button", { class: "btn btn--primary", type: "button", disabled: !canAdvance },
    [isLast ? "Finish lesson" : "Next", icon(isLast ? "flag" : "arrow-right")]);
  next.addEventListener("click", async () => {
    next.disabled = true;
    try {
      if (!step.completed && step.check_type === "none") {
        const response = await api(`/api/academy/steps/${step.id}/done`, { method: "POST" });
        step.completed = true;
        if (response.lesson_completed) {
          lesson.status = "completed";
          courseCompleted = Boolean(response.course_completed);
          await showReward(response.reward);
          renderFinished(courseCompleted);
          return;
        }
        if (response.reward && response.reward.xp) { toast(`+${response.reward.xp} XP`); announceProgress(); }
      }
      if (isLast) {
        // An administrator who skipped tasks has previewed the lesson, not completed it.
        if (lesson.status !== "completed") { window.location.href = `/academy/course/${lesson.course.slug}`; return; }
        renderFinished(courseCompleted);
        return;
      }
      index += 1;
      savePosition();
      render();
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (error) {
      toast(error.message, "error");
      next.disabled = false;
    }
  });
  return el("div", { class: "step-footer" }, [back, status, next]);
}

function header() {
  const done = lesson.steps.filter((s) => s.completed).length;
  return el("div", { class: "lesson-head" }, [
    el("nav", { class: "breadcrumbs", "aria-label": "Breadcrumb" }, [
      el("a", { href: "/academy" }, "Academy"), icon("chevron-right"),
      el("a", { href: `/academy/course/${lesson.course.slug}` }, lesson.course.title), icon("chevron-right"),
      el("span", {}, lesson.chapter)]),
    el("div", { class: "lesson-title-row" }, [
      el("h1", {}, lesson.title),
      el("div", { class: "lesson-tags" }, [
        el("span", { class: "tag tag--cyan" }, lesson.difficulty),
        el("span", { class: "tag tag--muted" }, [icon("clock"), `${lesson.est_minutes} min`]),
        el("span", { class: `tag ${lesson.status === "completed" ? "tag--lime" : "tag--muted"}` },
          lesson.status === "completed" ? "Completed" : `${done}/${lesson.steps.length} steps`),
      ]),
    ]),
  ]);
}

function closePanels() {
  if (replay) { replay.destroy(); replay = null; }
  if (terminal) { terminal.destroy(); terminal = null; }
}

function render() {
  closePanels();
  const step = lesson.steps[index];
  const panel = buildPanel(step);
  chrome.header = header();
  chrome.tracker = tracker();
  chrome.footer = footer(step);
  mount(root, [
    chrome.header, chrome.tracker,
    el("article", { class: `step${panel ? " has-panel" : ""}` }, [
      el("div", { class: "step-copy" }, [
        el("span", { class: "step-stage-tag" }, `Stage ${index + 1} · ${STAGE_NAMES[step.stage]}`),
        el("h2", {}, step.title),
        ...renderBlocks(step.blocks),
        index === 0 && lesson.objectives.length ? el("div", { class: "block block-callout block-callout--tip" }, [
          icon("target"), el("div", {}, [el("strong", {}, "By the end of this lesson you will"),
            el("ul", { class: "block-list" }, lesson.objectives.map((o) => el("li", {}, o)))])]) : null,
      ]),
      panel,
    ]),
    chrome.footer,
  ]);
  refreshIcons();
}

function renderFinished(courseCompleted) {
  closePanels();
  mount(root, [
    header(),
    el("div", { class: "lesson-done card" }, [
      icon("circle-check", "big"),
      el("h2", {}, "Lesson complete"),
      el("p", { class: "muted" }, courseCompleted
        ? "You finished the whole course. The course badge is in your Achievements."
        : `You worked through every stage of "${lesson.title}".`),
      el("ul", { class: "block-list" }, lesson.objectives.map((o) => el("li", {}, o))),
      el("div", { class: "lesson-done-actions" }, [
        el("a", { class: "btn btn--secondary", href: `/academy/course/${lesson.course.slug}` }, [icon("list"), "Course overview"]),
        lesson.next_lesson
          ? el("a", { class: "btn btn--primary", href: `/academy/lesson/${lesson.next_lesson.slug}` },
            ["Next: ", lesson.next_lesson.title, icon("arrow-right")])
          : el("a", { class: "btn btn--primary", href: "/academy" }, ["Back to the Academy", icon("arrow-right")]),
      ]),
    ]),
  ]);
  refreshIcons();
}

async function load() {
  try {
    lesson = await api(`/api/academy/lessons/${slug}`);
    index = Math.min(lesson.current_step || 0, firstOpenIndex());
    render();
  } catch (error) {
    mount(root, el("div", { class: "locked-panel" }, [icon("lock"), el("strong", {}, error.message),
      el("a", { class: "btn btn--secondary btn--sm", href: "/academy" }, "Back to the Academy")]));
    refreshIcons();
  }
}

load();
