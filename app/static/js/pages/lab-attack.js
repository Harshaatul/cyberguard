/**
 * Attack Simulation Lab (report FR 3.2.2): choose an attack, set intensity, duration, target and
 * payload, launch it against the practice site, watch it live, pause, resume or stop it, and
 * open past runs for playback.
 */

import { api } from "../core/api.js";
import { el, icon, mount, timeAgo } from "../core/dom.js";
import { refreshIcons, setBusy, toast } from "../core/ui.js";
import { CLASS_NAMES, feedRow, pct } from "../components/lab.js";

const root = document.getElementById("lab-root");
const TYPES = [
  ["brute_force", "key-round", "Brute Force", "Guess passwords on the login form, as Hydra does."],
  ["sqli", "database", "SQL Injection", "Send injection strings to the search box or login form."],
  ["xss", "code", "Cross-Site Scripting", "Post script-carrying reviews (stored XSS)."],
  ["ddos", "waves", "DDoS", "Flood the shop's pages from a simulated botnet."],
  ["normal", "users", "Normal traffic", "Only ordinary shoppers: checks the AI for false alarms."],
];
let status = null;
let current = null;      // the run being watched
let lastEventId = 0;
let poller = null;

// ----------------------------------------------------------------------------- form

function slider(name, label, min, max, value, unit) {
  const input = el("input", { type: "range", name, min, max, value, class: "lab-range", "aria-label": label });
  const out = el("output", { class: "mono" }, `${value} ${unit}`);
  input.addEventListener("input", () => { out.textContent = `${input.value} ${unit}`; });
  return el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, [label, out]), input]);
}

function form() {
  const typeList = el("div", { class: "type-grid", role: "radiogroup", "aria-label": "Attack type" },
    TYPES.map(([key, iconName, name, text], i) => el("label", { class: "type-card" }, [
      el("input", { type: "radio", name: "attack_type", value: key, checked: i === 0 }),
      el("span", { class: "type-body" }, [icon(iconName), el("strong", {}, name), el("span", { class: "muted" }, text)]),
    ])));
  const target = el("select", { name: "target", class: "input" });
  const payload = el("input", { name: "custom_payload", class: "input mono", maxlength: 500, autocomplete: "off",
    placeholder: "Leave empty to use the payload library" });
  const payloadField = el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "Custom payload (optional)"), payload]);
  const botnetField = slider("botnet", "Botnet size", status.limits.botnet[0], status.limits.botnet[1], 150, "IPs");
  const background = el("input", { type: "checkbox", name: "background", checked: true });
  const button = el("button", { class: "btn btn--primary", type: "submit" }, [el("span", { class: "spinner" }), icon("rocket"), "Launch simulation"]);
  const formEl = el("form", { class: "lab-form" }, [
    typeList,
    el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "Target (a page of the practice site)"), target]),
    slider("intensity", "Intensity", status.limits.intensity[0], status.limits.intensity[1], 5, "req/s"),
    slider("duration", "Duration", status.limits.duration[0], status.limits.duration[1], 30, "s"),
    botnetField, payloadField,
    el("label", { class: "lab-check" }, [background, "Keep ordinary shoppers browsing in the background (2 req/s)"]),
    el("div", { class: "lab-actions" }, [button, el("span", { class: "muted" }, `Payloads: ${status.payload_source}`)]),
  ]);
  const sync = () => {
    const type = formEl.elements.attack_type.value;
    mount(target, Object.entries(status.targets[type]).map(([key, text]) => el("option", { value: key }, text)));
    payloadField.hidden = !["sqli", "xss"].includes(type);
    botnetField.hidden = type !== "ddos";
    formEl.elements.intensity.value = { brute_force: 10, sqli: 3, xss: 2, ddos: 200, normal: 5 }[type];
    formEl.elements.botnet.value = 150;
    formEl.elements.botnet.dispatchEvent(new Event("input"));
    formEl.elements.intensity.dispatchEvent(new Event("input"));
  };
  formEl.addEventListener("change", (event) => { if (event.target.name === "attack_type") sync(); });
  formEl.addEventListener("submit", async (event) => {
    event.preventDefault();
    const f = formEl.elements;
    setBusy(button, true);
    try {
      const run = await api("/api/lab/runs", { method: "POST", body: {
        attack_type: f.attack_type.value, target: f.target.value, intensity: Number(f.intensity.value),
        duration: Number(f.duration.value), botnet: Number(f.botnet.value), background: f.background.checked,
        custom_payload: f.custom_payload.value } });
      toast(`Simulation #${run.id} launched`);
      watch(run);
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setBusy(button, false);
    }
  });
  sync();
  return el("section", { class: "card lab-config", "aria-label": "Configure an attack" }, [
    el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon("sliders-horizontal"), "Configure"])), formEl]);
}

// ----------------------------------------------------------------------------- live panel

const live = el("section", { class: "card lab-live", "aria-label": "Live simulation", "aria-live": "polite" });
const feed = el("ol", { class: "feed", "aria-label": "Requests and the AI's verdicts" });

function idle() {
  mount(live, [el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon("activity"), "Live"])),
    el("div", { class: "lab-idle" }, [icon("radar"), el("p", {}, "Launch a simulation to watch the requests hit the practice site and the AI judge each one."),
      status.detector.model_ready ? null : el("p", { class: "alert alert--warning" }, [icon("triangle-alert"),
        el("span", {}, "No AI model is trained yet: requests will be logged but not judged. Run train-model.bat.")])])]);
}

function bars(counts) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0) || 1;
  return el("ul", { class: "class-bars" }, Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([label, n]) => el("li", {}, [
    el("span", { class: `dot is-${label}` }), el("span", {}, CLASS_NAMES[label] || label),
    el("span", { class: "class-bar" }, el("span", { class: `class-bar-fill is-${label}`, "data-width": String(Math.round((n / total) * 100)) })),
    el("span", { class: "mono" }, String(n))])));
}

function renderLive(run) {
  const l = run.live;
  const finished = !l;
  const seconds = l ? l.seconds : null;
  const controls = finished ? [el("a", { class: "btn btn--secondary btn--sm", href: `/lab/attack/runs/${run.id}` }, [icon("play"), "Open replay and results"])]
    : [l.status === "paused"
      ? el("button", { class: "btn btn--secondary btn--sm", type: "button", onclick: () => control("resume") }, [icon("play"), "Resume"])
      : el("button", { class: "btn btn--secondary btn--sm", type: "button", onclick: () => control("pause") }, [icon("pause"), "Pause"]),
    el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => control("stop") }, [icon("square"), "Stop"])];
  const s = run.summary;
  const stats = finished && s ? [
    ["Attack requests", String(s.attack_requests)], ["Caught as " + (CLASS_NAMES[run.attack_type] || run.attack_type), pct(s.detection_rate)],
    ["False alarms (shoppers)", pct(s.false_alarm_rate)], ["Time to detect", s.time_to_detect === null ? "–" : `${s.time_to_detect} s`],
  ] : [
    ["Time", `${Math.floor(seconds)} / ${run.params.duration} s`], ["Attack sent", String(l.sent.attack)],
    ["Shoppers sent", String(l.sent.background)], ["Status codes", Object.entries(l.responses).map(([c, n]) => `${c}×${n}`).join("  ") || "–"],
  ];
  const detections = finished ? (s ? s.predicted : {}) : l.detections;
  const events = (finished ? s?.events : l.events) || [];
  mount(live, [
    el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("activity"), `#${run.id} ${run.name}`]),
      el("span", { class: `run-state is-${finished ? run.status : l.status}` }, finished ? run.status : l.status)]),
    finished ? null : el("div", { class: "lab-progress" }, el("span", { "data-width": String(Math.min(100, Math.round((seconds / run.params.duration) * 100))) })),
    el("div", { class: "lab-stats" }, stats.map(([k, v]) => el("div", { class: "stat" }, [el("span", { class: "stat-label" }, k), el("span", { class: "stat-value" }, v)]))),
    events.length ? el("ul", { class: "lab-events" }, events.map((e) => el("li", {}, [icon(e.event === "error" ? "circle-alert" : "flag"), `${e.at} s: ${e.text}`]))) : null,
    el("div", {}, [el("span", { class: "result-label" }, "What the AI said"), Object.keys(detections).length ? bars(detections) : el("p", { class: "muted" }, "Waiting for the first verdicts…")]),
    el("div", { class: "lab-controls" }, controls),
    el("div", {}, [el("span", { class: "result-label" }, "Latest requests (newest first)"), feed]),
  ]);
  live.querySelectorAll("[data-width]").forEach((node) => node.style.setProperty("--w", `${node.dataset.width}%`));
  refreshIcons();
}

async function control(action) {
  try {
    current = await api(`/api/lab/runs/${current.id}/${action}`, { method: "POST" });
    renderLive(current);
  } catch (error) {
    toast(error.message, "error");
  }
}

async function tick() {
  try {
    current = await api(`/api/lab/runs/${current.id}`, { background: true });
    const fresh = await api(`/api/lab/runs/${current.id}/events?after_id=${lastEventId}&limit=40&newest=true`, { background: true });
    if (fresh.length) lastEventId = fresh[fresh.length - 1].id;
    renderLive(current);
    fresh.reverse().forEach((event) => feed.prepend(feedRow(event)));
    while (feed.children.length > 25) feed.lastChild.remove();
    if (!current.live && current.summary) {
      clearInterval(poller);
      poller = null;
      loadHistory();
    }
  } catch (error) {
    clearInterval(poller);
    poller = null;
    toast(error.message, "error");
  }
}

function watch(run) {
  current = run;
  lastEventId = 0;
  feed.replaceChildren();
  renderLive(run.live ? run : { ...run, live: { status: run.status, seconds: 0, sent: { attack: 0, background: 0 }, responses: {}, events: [], detections: {} } });
  if (poller) clearInterval(poller);
  poller = setInterval(tick, 1000);
}

// ----------------------------------------------------------------------------- history

const history = el("section", { class: "card lab-history", "aria-label": "Attack history" });

async function loadHistory() {
  const runs = await api("/api/lab/runs");
  mount(history, [
    el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon("history"), "Attack history"])),
    runs.length ? el("div", { class: "intel-table" }, el("table", {}, [
      el("thead", {}, el("tr", {}, ["#", "Attack", "When", "Settings", "Requests", "Caught", "False alarms", "Detect in", "Status", ""].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, runs.map((r) => el("tr", {}, [
        el("td", { class: "mono" }, String(r.id)), el("th", { scope: "row" }, r.name), el("td", {}, timeAgo(r.created_at)),
        el("td", { class: "mono" }, `${r.params.intensity}/s · ${r.params.duration}s · ${r.params.target}`),
        el("td", {}, String(r.summary?.requests ?? r.sent)), el("td", {}, pct(r.summary?.detection_rate)),
        el("td", {}, pct(r.summary?.false_alarm_rate)), el("td", {}, r.summary?.time_to_detect == null ? "–" : `${r.summary.time_to_detect} s`),
        el("td", {}, el("span", { class: `run-state is-${r.status}` }, r.status)),
        el("td", {}, el("a", { href: `/lab/attack/runs/${r.id}` }, "Replay")),
      ]))),
    ])) : el("p", { class: "muted" }, "No simulations yet."),
  ]);
  refreshIcons();
}

// ----------------------------------------------------------------------------- page

async function load() {
  try {
    status = await api("/api/lab/status");
    const t = status.target;
    mount(root, [
      el("div", { class: "missions-hero" }, [
        el("div", {}, [el("span", { class: "eyebrow" }, "Practice"), el("h1", {}, "Attack Simulation Lab"),
          el("p", { class: "muted" }, "Launch real attacks against ShopLab, CyberGuard's deliberately vulnerable practice site. It runs only on this computer with fake data. Every request is logged, measured and judged by the AI as it arrives.")]),
        el("div", { class: "lab-status" }, [
          el("span", { class: `tag ${t.running ? "tag--green" : "tag--red"}` }, t.running ? "Practice site running" : "Practice site stopped"),
          el("a", { class: "tag tag--muted mono", href: t.url, target: "_blank", rel: "noopener" }, t.url),
          el("span", { class: `tag ${status.detector.model_ready ? "tag--cyan" : "tag--amber"}` }, status.detector.model_ready ? "AI detector on" : "No AI model yet"),
        ]),
      ]),
      t.error ? el("p", { class: "alert alert--error" }, [icon("circle-alert"), el("span", {}, t.error)]) : null,
      el("div", { class: "lab-grid" }, [form(), live]),
      history,
    ]);
    idle();
    await loadHistory();
    if (status.busy_run) {
      // Someone's simulation is running. If it is yours (or you are an admin), watch it.
      try { watch(await api(`/api/lab/runs/${status.busy_run}`)); } catch { /* another user's run */ }
    }
    root.removeAttribute("aria-busy");
    refreshIcons();
  } catch (error) {
    mount(root, el("div", { class: "card" }, el("p", {}, error.message)));
  }
}

load();
