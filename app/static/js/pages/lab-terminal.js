/**
 * The CyberGuard Terminal page: the terminal on the left, the Field Guide on the right.
 *
 * The Field Guide lists challenges loaded from GET /api/terminal/guide (never their checks).
 * You solve a challenge by doing the work in the terminal; the SERVER watches the commands and
 * reports solved challenges and rewards in its reply. This page only shows them.
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { applyProgressBars, refreshIcons, toast } from "../core/ui.js";
import { createTerminal } from "../components/terminal.js";
import { announceProgress, showReward } from "../components/reward-reveal.js";

const guideRoot = document.getElementById("os-guide");
const statsRoot = document.getElementById("os-stats");

let guide = null;
let commands = [];
let tab = "challenges";
let openKey = null;
let search = "";
const hintsShown = {}; // challenge key -> how many hints are visible (kept for this visit only)

const terminal = createTerminal({ url: "/ws/terminal", title: "CyberGuard Terminal", onResult: handleResult });
mount(document.getElementById("terminal-mount"), terminal.root);
terminal.focus();

const allChallenges = () => guide.categories.flatMap((c) => c.challenges);
const firstUnsolved = () => allChallenges().find((c) => !c.solved);

// ------------------------------------------------------------------ results from the terminal

async function handleResult(reply) {
  if (!guide) return;
  if (typeof reply.commands_run === "number") guide.commands_run = reply.commands_run;
  if (reply.solved.length) {
    reply.solved.forEach((s) => toast(`Challenge solved: ${s.title}  +${s.xp} XP`));
    guide = await api("/api/terminal/guide");
    const next = firstUnsolved();
    openKey = next ? next.key : null;
    tab = "challenges";
  }
  const reward = reply.reward;
  if (reward) announceProgress();
  if (reward && (reward.badges.length || reward.leveled_up)) {
    if (!reply.solved.length) guide = await api("/api/terminal/guide");
    await showReward(reward);
    terminal.focus();
  }
  renderStats();
  if (reply.solved.length || (reward && reward.badges.length)) renderGuide();
}

// ------------------------------------------------------------------ header stats

function stat(label, value, extra = "", mono = false) {
  return el("div", { class: "os-stat" }, [
    el("span", { class: "os-stat-label" }, label),
    el("span", { class: `os-stat-value${mono ? " mono" : ""}` }, [value, extra ? el("small", {}, extra) : null]),
  ]);
}

function renderStats() {
  if (!guide) return;
  mount(statsRoot, [
    stat("Field Guide", String(guide.solved), ` / ${guide.total}`),
    stat("Commands run", String(guide.commands_run)),
    stat("Machine", "analyst-ws", "", true),
  ]);
}

// ------------------------------------------------------------------ Field Guide

function challengeItem(challenge) {
  const isOpen = openKey === challenge.key;
  const head = el("button", {
    class: "ch-head", type: "button", "aria-expanded": String(isOpen),
    onclick: () => { openKey = isOpen ? null : challenge.key; renderGuide(); },
  }, [
    el("span", { class: "ch-state" }, icon(challenge.solved ? "circle-check" : isOpen ? "circle-dot" : "circle")),
    el("span", { class: "ch-name" }, [el("span", { class: "ch-num" }, String(challenge.number).padStart(2, "0")), challenge.title]),
    el("span", { class: "ch-xp" }, challenge.solved ? "solved" : `+${challenge.xp} XP`),
  ]);
  if (!isOpen) return el("div", { class: `ch${challenge.solved ? " is-solved" : ""}` }, head);

  const shown = hintsShown[challenge.key] || 0;
  const hintButton = shown < challenge.hints.length
    ? el("button", {
      class: "btn btn--ghost btn--sm", type: "button",
      onclick: () => { hintsShown[challenge.key] = shown + 1; renderGuide(); },
    }, [icon("lightbulb"), `Show hint ${shown + 1} of ${challenge.hints.length}`])
    : null;

  return el("div", { class: `ch is-open${challenge.solved ? " is-solved" : ""}` }, [
    head,
    el("div", { class: "ch-body" }, [
      el("p", {}, challenge.brief),
      challenge.why ? el("p", { class: "ch-why" }, [icon("info"), challenge.why]) : null,
      el("div", { class: "ch-learn" }, [
        el("span", { class: "ch-learn-label" }, "Learn:"),
        ...challenge.learn.map((name) => el("button", {
          class: "cmd-chip", type: "button", title: `Put "man ${name}" in the terminal`,
          onclick: () => terminal.insert(`man ${name}`),
        }, name)),
      ]),
      shown ? el("ol", { class: "ch-hints" }, challenge.hints.slice(0, shown).map((hint, i) =>
        el("li", {}, [el("span", {}, `${i + 1}`), hint]))) : null,
      challenge.solved
        ? el("span", { class: "ch-solved-note" }, [icon("circle-check"), "Solved. Your work in the terminal proved it."])
        : el("div", { class: "ch-actions" }, [hintButton]),
    ]),
  ]);
}

function badgeRow({ name, iconName, earned, value, max, note }) {
  return el("div", { class: `guide-badge${earned ? " is-earned" : ""}` }, [
    el("span", { class: "guide-badge-icon" }, icon(iconName)),
    el("div", {}, [
      el("strong", {}, [name, el("span", {}, earned ? "earned" : `${Math.min(value, max)} / ${max}`)]),
      earned ? el("span", { class: "guide-cat-desc" }, note)
        : el("div", { class: "progress" }, el("div", { class: "progress-fill", "data-progress": String(Math.round((100 * value) / max)) })),
    ]),
  ]);
}

function challengesTab() {
  const logs = guide.categories.find((c) => c.key === guide.log_category);
  return [
    ...guide.categories.map((category) => el("section", { class: "guide-cat" }, [
      el("div", { class: "guide-cat-head" }, [el("h3", {}, category.title), el("span", {}, `${category.solved}/${category.total}`)]),
      el("p", { class: "guide-cat-desc" }, category.description),
      ...category.challenges.map(challengeItem),
    ])),
    el("div", { class: "guide-badges" }, [
      badgeRow({ name: "Log Detective", iconName: "file-search", earned: guide.badges["log-detective"],
        value: logs ? logs.solved : 0, max: logs ? logs.total : 1, note: "Every log challenge solved." }),
      badgeRow({ name: "Command Line Cadet", iconName: "terminal", earned: guide.badges["command-line-cadet"],
        value: guide.commands_run, max: guide.cadet_target, note: "100 commands run successfully." }),
    ]),
  ];
}

function commandsTab() {
  const field = el("input", {
    class: "input cmd-search", type: "search", placeholder: "Filter commands", value: search,
    "aria-label": "Filter commands",
  });
  field.addEventListener("input", () => {
    search = field.value.trim().toLowerCase();
    const list = guideRoot.querySelector(".cmd-list");
    list.replaceWith(commandList());
    refreshIcons();
  });
  return [el("p", { class: "cmd-hint" }, "Click a command to put its manual page (man) into the terminal, then press Enter."),
    field, commandList()];
}

function commandList() {
  const groups = commands.map((group) => ({
    ...group,
    commands: group.commands.filter((c) => !search || c.name.includes(search) || c.summary.toLowerCase().includes(search)),
  })).filter((group) => group.commands.length);
  return el("div", { class: "cmd-list" }, groups.length ? groups.map((group) => el("div", { class: "cmd-group" }, [
    el("h3", {}, group.title),
    ...group.commands.map((c) => el("button", {
      class: "cmd-row", type: "button", title: c.usage, onclick: () => terminal.insert(`man ${c.name}`),
    }, [el("code", {}, c.name), el("span", {}, c.summary)])),
  ])) : el("p", { class: "cmd-hint" }, "No command matches that."));
}

function renderGuide() {
  const percent = Math.round((100 * guide.solved) / guide.total);
  const tabButton = (key, label) => el("button", {
    class: "guide-tab", type: "button", role: "tab", "aria-selected": String(tab === key),
    onclick: () => { tab = key; renderGuide(); },
  }, label);
  mount(guideRoot, [
    el("div", { class: "guide-head" }, [
      el("div", { class: "guide-title-row" }, [
        el("div", {}, [el("span", { class: "guide-kicker" }, "FIELD GUIDE"), el("h2", {}, "Case CG-1123")]),
        el("span", { class: "guide-count" }, [String(guide.solved), el("small", {}, ` / ${guide.total}`)]),
      ]),
      el("div", { class: "progress" }, el("div", { class: "progress-fill", "data-progress": String(percent) })),
    ]),
    el("div", { class: "guide-tabs", role: "tablist" }, [tabButton("challenges", "Challenges"), tabButton("commands", "Commands")]),
    el("div", { class: "guide-body" }, tab === "challenges" ? challengesTab() : commandsTab()),
  ]);
  guideRoot.removeAttribute("aria-busy");
  applyProgressBars(guideRoot);
  refreshIcons();
}

async function load() {
  try {
    [guide, commands] = await Promise.all([api("/api/terminal/guide"), api("/api/terminal/commands")]);
    const next = firstUnsolved();
    openKey = next ? next.key : null;
    renderStats();
    renderGuide();
  } catch (error) {
    mount(guideRoot, el("div", { class: "empty" }, [icon("triangle-alert"), el("p", {}, error.message)]));
    refreshIcons();
  }
}

load();
