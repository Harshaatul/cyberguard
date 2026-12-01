/**
 * One story mission: briefing, objectives, the mission's own CyberGuard Terminal,
 * the findings report, and the debrief.
 *
 * The server decides everything: when a step is done (GET /api/missions/{code}), whether a
 * terminal command completed a task (the WebSocket reply's "mission" field) and whether the
 * reported findings are right (POST /api/missions/{code}/findings/{step}).
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { applyProgressBars, refreshIcons, setBusy, toast } from "../core/ui.js";
import { announceProgress, showReward } from "../components/reward-reveal.js";
import { createTerminal } from "../components/terminal.js";
import { rewardChips, stars } from "../components/missions.js";

const root = document.getElementById("missions-root");
const code = root.dataset.code;
let mission = null;
let terminal = null;
const revealed = {}; // how many hints are open per terminal step
const drafts = {};   // what the player typed in each report, kept when the page redraws

const TYPE_LABEL = {
  LESSON_COMPLETED: ["graduation-cap", "Academy"], STEP_COMPLETED: ["flask-conical", "Academy"],
  QUIZ_PASSED: ["list-checks", "Self-check"], CHALLENGE_SOLVED: ["terminal", "Field Guide"],
  AVATAR_CHOSEN: ["user", "Profile"], COMMAND_OUTPUT: ["terminal", "Mission terminal"], FINDINGS: ["file-text", "Report"],
};

async function celebrate(reward) {
  if (!reward) return;
  announceProgress();
  if (reward.xp || reward.badges.length) await showReward(reward);
}

// ----------------------------------------------------------------------------- objectives

function hintsBlock(step) {
  if (step.done || !step.hints || !step.hints.length) return null;
  const shown = revealed[step.key] || 0;
  const list = el("ol", { class: "mission-hints" }, step.hints.slice(0, shown).map((h) => el("li", {}, h)));
  const button = shown < step.hints.length ? el("button", { class: "btn btn--ghost btn--sm", type: "button" },
    [icon("lightbulb"), shown ? "Next hint" : "Show a hint"]) : null;
  if (button) button.addEventListener("click", () => { revealed[step.key] = shown + 1; render(); });
  return el("div", { class: "mission-hint-box" }, [list, button]);
}

function findingsForm(step) {
  const inputs = {};
  const marks = {};
  const fields = step.fields.map((field) => {
    const id = `f-${step.key}-${field.key}`;
    let input;
    if (field.type === "choice") {
      input = el("select", { class: "input", id, name: field.key }, [
        el("option", { value: "" }, "Choose..."), ...field.options.map((o) => el("option", { value: o.value }, o.label))]);
    } else {
      input = el("input", { class: "input", id, name: field.key, autocomplete: "off", spellcheck: "false", maxlength: 120,
        inputmode: field.type === "number" ? "decimal" : null, placeholder: field.placeholder || "" });
    }
    const draft = (drafts[step.key] ||= {});
    if (draft[field.key]) input.value = draft[field.key];
    input.addEventListener("input", () => { draft[field.key] = input.value; });
    input.addEventListener("change", () => { draft[field.key] = input.value; });
    inputs[field.key] = input;
    marks[field.key] = el("span", { class: "finding-mark", "aria-live": "polite" });
    return el("div", { class: "field finding-field" }, [
      el("label", { class: "field-label", for: id }, field.label),
      el("div", { class: "finding-input" }, [input, marks[field.key]]),
      field.help ? el("span", { class: "field-hint" }, field.help) : null,
    ]);
  });
  const button = el("button", { class: "btn btn--primary", type: "submit" }, [icon("send"), "Submit report"]);
  const feedback = el("p", { class: "finding-feedback", role: "status" });
  const form = el("form", { class: "findings-form", autocomplete: "off", novalidate: true }, [...fields, el("div", { class: "findings-actions" }, [button, feedback])]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setBusy(button, true);
    try {
      const answers = Object.fromEntries(Object.entries(inputs).map(([k, input]) => [k, input.value.trim()]));
      const result = await api(`/api/missions/${code}/findings/${step.key}`, { method: "POST", body: { answers } });
      Object.entries(result.fields).forEach(([k, ok]) => {
        mount(marks[k], icon(ok ? "circle-check" : "circle-x"));
        marks[k].className = `finding-mark ${ok ? "is-right" : "is-wrong"}`;
        inputs[k].setAttribute("aria-invalid", ok ? "false" : "true");
      });
      feedback.textContent = result.feedback;
      feedback.className = `finding-feedback ${result.correct ? "is-right" : "is-wrong"}`;
      refreshIcons();
      if (result.correct) {
        mission = result.mission;
        await celebrate(result.reward);
        render();
      }
    } catch (error) {
      feedback.textContent = error.message;
      feedback.className = "finding-feedback is-wrong";
    } finally {
      setBusy(button, false);
    }
  });
  return form;
}

function stepRow(step, index, started) {
  const [typeIcon, typeText] = TYPE_LABEL[step.type] || ["circle", ""];
  const action = !step.done && started && step.link
    ? el("a", { class: "btn btn--secondary btn--sm", href: step.link.href }, [step.link.label, icon("arrow-right")]) : null;
  let extra = null;
  if (step.done && step.success_text) {
    extra = el("p", { class: "mission-success" }, [icon("shield-check"), el("span", {}, step.success_text)]);
  } else if (started && step.type === "FINDINGS") {
    extra = findingsForm(step);
  } else if (started && step.type === "COMMAND_OUTPUT") {
    extra = hintsBlock(step);
  }
  return el("li", { class: `objective${step.done ? " is-done" : ""}` }, [
    el("span", { class: "objective-state", "aria-hidden": "true" }, step.done ? icon("check") : String(index + 1)),
    el("div", { class: "objective-main" }, [
      el("div", { class: "objective-head" }, [
        el("h3", {}, step.title),
        el("span", { class: "objective-type" }, [icon(typeIcon), typeText]),
      ]),
      step.instruction ? el("p", { class: "objective-text" }, step.instruction) : null,
      step.type === "COMMAND_OUTPUT" && started && !step.done ? el("p", { class: "objective-where" }, [icon("terminal"), "Do this in the mission terminal."]) : null,
      action, extra,
    ]),
    el("span", { class: "visually-hidden" }, step.done ? "Done" : "Not done yet"),
  ]);
}

// ----------------------------------------------------------------------------- terminal

function terminalCard() {
  if (!terminal) {
    terminal = createTerminal({
      url: `/ws/terminal?mission=${encodeURIComponent(code)}`, title: `CyberGuard Terminal · ${code}`, compact: true,
      onResult: async (reply) => {
        if (!reply.mission) return;
        reply.mission.steps.forEach((s) => toast(`Objective complete: ${s.title}`));
        const fresh = await api(`/api/missions/${code}`);
        mission = fresh.mission;
        render();
        await celebrate(reply.mission.reward);
      },
    });
  }
  return el("section", { class: "card mission-terminal", "aria-label": "Mission terminal" }, [
    el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("terminal"), "Mission terminal"]),
      el("span", { class: "tag tag--muted" }, "analyst-ws")]),
    el("div", { class: "terminal-task" }, [icon("crosshair"), el("p", {}, [el("strong", {}, "Task: "), mission.terminal.task])]),
    terminal.root,
    el("p", { class: "muted mission-terminal-help" }, ["Type ", el("code", {}, "cg mission"), " for the current task and ",
      el("code", {}, "cg hint"), " for a nudge. Your files here are separate from the free lab."]),
  ]);
}

// ----------------------------------------------------------------------------- page

function hero() {
  const status = { locked: ["tag--muted", "Locked"], available: ["tag--cyan", "Ready"], active: ["tag--lime", "In progress"],
    completed: ["tag--green", "Completed"] }[mission.status];
  let action = null;
  if (mission.status === "available") {
    action = el("button", { class: "btn btn--primary", type: "button", id: "start-mission" }, [icon("play"), "Start mission"]);
    action.addEventListener("click", async () => {
      setBusy(action, true);
      try {
        const result = await api(`/api/missions/${code}/start`, { method: "POST" });
        mission = result.mission;
        render();
        await celebrate(result.reward);
      } catch (error) {
        toast(error.message, "error");
        setBusy(action, false);
      }
    });
  } else if (mission.status === "locked") {
    action = el("p", { class: "mission-locked" }, [icon("lock"), `Complete ${mission.requires.join(", ")} first.`]);
  }
  const percent = Math.round((100 * mission.steps_done) / mission.steps.length);
  return el("header", { class: "mission-hero card" }, [
    el("span", { class: "mission-hero-icon" }, icon(mission.icon)),
    el("div", { class: "mission-hero-main" }, [
      el("div", { class: "featured-kicker" }, [el("span", { class: "mono" }, mission.code), stars(mission.difficulty),
        el("span", { class: `tag ${status[0]}` }, status[1])]),
      el("h1", {}, mission.title),
      el("p", { class: "muted" }, mission.summary),
      mission.status === "active" || mission.status === "completed" ? el("div", { class: "featured-progress" }, [
        el("div", { class: "progress" }, el("div", { class: "progress-fill", "data-progress": String(percent) })),
        el("span", { class: "mono" }, `${mission.steps_done}/${mission.steps.length} objectives`)]) : null,
    ]),
    el("div", { class: "mission-hero-side" }, [el("span", { class: "result-label" }, "Rewards"), rewardChips(mission), action]),
  ]);
}

function render() {
  const started = mission.status === "active" || mission.status === "completed";
  const showTerminal = started && mission.terminal && mission.status !== "completed";
  const left = [
    el("section", { class: "card mission-briefing", "aria-label": "Briefing" }, [
      el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("file-text"), "Briefing"])]),
      ...mission.story.map((p) => el("p", {}, p)),
    ]),
    el("section", { class: "card", "aria-label": "Objectives" }, [
      el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("list-checks"), "Objectives"]),
        started ? null : el("span", { class: "tag tag--muted" }, "Start the mission to begin")]),
      el("ol", { class: "objectives" }, mission.steps.map((s, i) => stepRow(s, i, started))),
    ]),
    mission.debrief.length ? el("section", { class: "card mission-debrief", "aria-label": "Debrief" }, [
      el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("badge-check"), "Debrief"]),
        el("span", { class: "tag tag--green" }, "Mission complete")]),
      ...mission.debrief.map((p) => el("p", {}, p)),
      el("a", { class: "btn btn--primary", href: "/missions" }, [icon("map"), "Back to the mission map"]),
    ]) : null,
  ];
  if (terminal && !showTerminal) { terminal.destroy(); terminal = null; }
  mount(root, [
    el("nav", { class: "breadcrumbs", "aria-label": "Breadcrumb" }, [el("a", { href: "/missions" }, "Mission Center"), icon("chevron-right"),
      el("span", {}, mission.code)]),
    hero(),
    el("div", { class: `mission-layout${showTerminal ? " has-terminal" : ""}` }, [
      el("div", { class: "mission-col" }, left),
      showTerminal ? el("div", { class: "mission-col mission-col--side" }, terminalCard()) : null,
    ]),
  ]);
  document.title = `${mission.code} ${mission.title} · CyberGuard`;
  refreshIcons();
  applyProgressBars(root);
}

async function load() {
  try {
    const data = await api(`/api/missions/${code}`);
    mission = data.mission;
    render();
    root.removeAttribute("aria-busy");
    await celebrate(data.reward && data.reward.missions && data.reward.missions.length ? data.reward : null);
  } catch (error) {
    mount(root, el("div", { class: "card" }, [el("p", {}, error.message), el("a", { href: "/missions" }, "Back to the Mission Center")]));
  }
}

load();
