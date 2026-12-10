/**
 * Security Events: the monitoring dashboard (report 3.3.1) and alert handling (FR 3.2.6).
 * Key metrics, a live alert feed, the attack timeline, risk distribution, system status, and a
 * searchable alert list where alerts are acknowledged, escalated and resolved.
 * Refreshes itself every few seconds as background requests (they do not keep a session alive).
 */

import { api } from "../core/api.js";
import { el, icon, mount, timeAgo } from "../core/dom.js";
import { refreshIcons, setBusy, toast } from "../core/ui.js";
import { CLASS_NAMES, cssVar } from "../components/lab.js";

const root = document.getElementById("events-root");
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const SEVERITY_COLOUR = { Critical: "--red-400", High: "--amber-400", Medium: "--cyan-400", Low: "--text-3" };
const SEVERITY_ICON = { Critical: "octagon-alert", High: "triangle-alert", Medium: "circle-alert", Low: "info" };
const TYPES = ["sqli", "xss", "brute_force", "ddos", "unknown"];
let minutes = 60;
let chart = null;
let filters = { severity: "", attack_type: "", status: "open", q: "", since: "", until: "", page: 1 };

function sourceText(a) {
  return a.source_ip === "botnet" ? `a botnet (${a.source_count} addresses)` : a.source_ip;
}

function severityTag(severity) {
  return el("span", { class: `sev sev--${severity.toLowerCase()}` }, [icon(SEVERITY_ICON[severity]), severity]);
}

function card(title, iconName, children, extra = "") {
  return el("section", { class: `card ${extra}`, "aria-label": title }, [
    el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon(iconName), title])), ...children]);
}

// ----------------------------------------------------------------------------- dashboard parts

const kpiBox = el("div", { class: "intel-kpis events-kpis" });
const feedBox = el("ul", { class: "alert-feed", "aria-live": "polite" });
const typeBox = el("div");
const systemBox = el("div");
const canvas = el("canvas", { "aria-label": "New alerts per minute by severity" });

function renderKpis(d) {
  mount(kpiBox, [
    ...SEVERITIES.map((s) => el("div", { class: `stat sev-stat sev-stat--${s.toLowerCase()}` }, [
      el("span", { class: "stat-label" }, [icon(SEVERITY_ICON[s]), ` Open ${s}`]), el("span", { class: "stat-value" }, String(d.open[s]))])),
    el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Escalated, open"), el("span", { class: "stat-value" }, String(d.escalated_open))]),
    el("div", { class: "stat" }, [el("span", { class: "stat-label" }, `Alerts, last ${minutes} min`), el("span", { class: "stat-value" }, String(d.alerts_window))]),
  ]);
}

function renderTimeline(d) {
  if (!window.Chart) return;
  const labels = d.timeline.map((t) => `-${minutes - t.minute}m`);
  const datasets = SEVERITIES.map((s) => ({ label: s, data: d.timeline.map((t) => t[s]), backgroundColor: cssVar(SEVERITY_COLOUR[s]),
    borderColor: cssVar("--surface-1"), borderWidth: { top: 2 }, stack: "alerts", maxBarThickness: 14 }));
  if (chart) {
    chart.data.labels = labels;
    chart.data.datasets.forEach((ds, i) => { ds.data = datasets[i].data; });
    chart.update("none");
    return;
  }
  const muted = cssVar("--text-3");
  window.Chart.defaults.font.family = cssVar("--font-body");
  chart = new window.Chart(canvas, {
    type: "bar", data: { labels, datasets },
    options: {
      maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
      plugins: { legend: { labels: { color: cssVar("--text-2"), boxWidth: 12 } },
        tooltip: { backgroundColor: cssVar("--surface-2"), borderColor: cssVar("--line-2"), borderWidth: 1,
          titleColor: cssVar("--text-1"), bodyColor: cssVar("--text-2") } },
      scales: { x: { stacked: true, grid: { display: false }, ticks: { color: muted, maxTicksLimit: 8, maxRotation: 0 } },
        y: { stacked: true, beginAtZero: true, grid: { color: cssVar("--chart-grid") }, border: { display: false },
          ticks: { color: muted, precision: 0 }, title: { display: true, text: "new alerts per minute", color: muted } } },
    },
  });
}

function renderTypes(d) {
  const max = Math.max(1, ...d.by_type.map((t) => t.alerts));
  mount(typeBox, d.by_type.length ? el("ul", { class: "class-bars" }, d.by_type.map((t) => el("li", {}, [
    el("span", { class: `dot is-${t.attack_type}` }), el("span", {}, t.name),
    el("span", { class: "class-bar" }, el("span", { class: `class-bar-fill is-${t.attack_type}`, "data-width": String(Math.round((t.alerts / max) * 100)) })),
    el("span", { class: "mono", title: `${t.requests} flagged requests` }, `${t.alerts} · ${t.requests} req`)]))) :
    el("p", { class: "muted" }, `No alerts in the last ${minutes} minutes.`));
  typeBox.querySelectorAll("[data-width]").forEach((n) => n.style.setProperty("--w", `${n.dataset.width}%`));
}

function renderSystem(d) {
  const s = d.system;
  const row = (label, ok, text) => el("li", {}, [el("span", { class: `health ${ok ? "is-ok" : "is-bad"}` }, icon(ok ? "circle-check" : "circle-x")),
    el("span", {}, label), el("span", { class: "mono muted" }, text)]);
  mount(systemBox, el("ul", { class: "health-list" }, [
    row("Practice site", s.practice_site, s.practice_site ? "running" : "not started (open the Attack Lab)"),
    row("AI model", !!s.model, s.model ? `v${s.model.version}` : "not trained (train-model.bat)"),
    row("Detector", true, `${s.detector.collected} requests collected, last batch ${s.detector.last_batch_ms} ms`),
    row(`Verdicts, last ${minutes} min`, true, String(s.detections_window)),
    row("Database", true, s.database),
    row("Simulation", true, s.running_simulation ? `#${s.running_simulation} running` : "none running"),
  ]));
}

async function feed() {
  const latest = await api("/api/alerts?status=&page=1", { background: true });
  mount(feedBox, latest.alerts.slice(0, 8).map((a) => el("li", { class: `alert-row sev-row--${a.severity.toLowerCase()}`,
    onclick: () => openDetail(a.id) }, [severityTag(a.severity), el("span", {}, [el("strong", {}, a.name), ` from ${sourceText(a)}`]),
    el("span", { class: "mono muted" }, `${a.count} req · ${timeAgo(a.last_seen)}`)])).concat(latest.alerts.length ? [] : [el("li", { class: "muted" }, "No alerts yet. Launch a simulation in the Attack Lab.")]));
}

async function refresh() {
  try {
    const d = await api(`/api/alerts/dashboard?minutes=${minutes}`, { background: true });
    renderKpis(d);
    renderTimeline(d);
    renderTypes(d);
    renderSystem(d);
    await feed();
    refreshIcons();
  } catch { /* the next refresh tries again */ }
}

// ----------------------------------------------------------------------------- search + detail

const detailBox = el("div", { class: "alert-detail", hidden: true });
const resultsBox = el("div");

function filterForm() {
  const select = (name, label, options) => el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, label),
    el("select", { class: "input", name }, options.map(([v, t]) => el("option", { value: v, selected: filters[name] === v }, t)))]);
  const form = el("form", { class: "alert-filters" }, [
    select("severity", "Severity", [["", "Any"], ...SEVERITIES.map((s) => [s, s])]),
    select("attack_type", "Attack", [["", "Any"], ...TYPES.map((t) => [t, CLASS_NAMES[t]])]),
    select("status", "Status", [["open", "Open"], ["new", "New"], ["acknowledged", "Acknowledged"], ["escalated", "Escalated"], ["resolved", "Resolved"], ["", "All"]]),
    el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "Source IP contains"), el("input", { class: "input mono", name: "q", maxlength: 45, value: filters.q })]),
    el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "From"), el("input", { class: "input", type: "datetime-local", name: "since" })]),
    el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "To"), el("input", { class: "input", type: "datetime-local", name: "until" })]),
    el("button", { class: "btn btn--secondary", type: "submit" }, [icon("search"), "Search"]),
  ]);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const f = form.elements;
    const iso = (v) => (v ? new Date(v).toISOString() : "");
    filters = { severity: f.severity.value, attack_type: f.attack_type.value, status: f.status.value, q: f.q.value,
      since: iso(f.since.value), until: iso(f.until.value), page: 1 };
    search();
  });
  return form;
}

async function search() {
  const params = new URLSearchParams(Object.entries(filters).filter(([, v]) => v !== "" && v !== null));
  const data = await api(`/api/alerts?${params}`);
  const pages = Math.max(1, Math.ceil(data.total / data.per_page));
  mount(resultsBox, [
    data.alerts.length ? el("div", { class: "intel-table" }, el("table", {}, [
      el("thead", {}, el("tr", {}, ["Severity", "Attack", "Source", "Requests", "Risk", "First seen", "Last seen", "Status", ""].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, data.alerts.map((a) => el("tr", {}, [
        el("td", {}, severityTag(a.severity)), el("th", { scope: "row" }, a.name), el("td", { class: "mono" }, sourceText(a)),
        el("td", {}, String(a.count)), el("td", { class: "mono" }, `${a.risk_score}/100`),
        el("td", {}, new Date(a.first_seen).toLocaleString()), el("td", {}, timeAgo(a.last_seen)),
        el("td", {}, [el("span", { class: `run-state is-${a.status}` }, a.status), a.escalated ? el("span", { class: "tag tag--red esc-tag" }, "escalated") : null]),
        el("td", {}, el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => openDetail(a.id) }, "Open")),
      ]))),
    ])) : el("p", { class: "muted" }, "No alerts match."),
    el("div", { class: "pager" }, [
      el("button", { class: "btn btn--ghost btn--sm", type: "button", disabled: filters.page <= 1, onclick: () => { filters.page -= 1; search(); } }, "Previous"),
      el("span", { class: "muted" }, `Page ${filters.page} of ${pages} · ${data.total} alerts`),
      el("button", { class: "btn btn--ghost btn--sm", type: "button", disabled: filters.page >= pages, onclick: () => { filters.page += 1; search(); } }, "Next"),
    ]),
  ]);
  refreshIcons();
}

async function openDetail(id) {
  try {
    const a = await api(`/api/alerts/${id}`);
    const note = el("textarea", { class: "input", rows: 2, maxlength: 500, placeholder: "Optional note (what you checked, what you did)" });
    const action = (name, label, iconName, primary = false) => {
      const button = el("button", { class: `btn ${primary ? "btn--primary" : "btn--secondary"} btn--sm`, type: "button" }, [el("span", { class: "spinner" }), icon(iconName), label]);
      button.addEventListener("click", async () => {
        setBusy(button, true);
        try {
          await api(`/api/alerts/${id}/${name}`, { method: "POST", body: { note: note.value } });
          toast(`Alert ${name === "note" ? "note saved" : name + "d"}`);
          await openDetail(id);
          search();
          refresh();
        } catch (error) {
          toast(error.message, "error");
        } finally {
          setBusy(button, false);
        }
      });
      return button;
    };
    const s = a.sample;
    detailBox.hidden = false;
    mount(detailBox, [
      el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [severityTag(a.severity), ` #${a.id} ${a.name} from ${sourceText(a)}`]),
        el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => { detailBox.hidden = true; } }, [icon("x"), "Close"])]),
      el("div", { class: "alert-detail-grid" }, [
        el("dl", { class: "kv" }, [
          ["Risk", `${a.risk_score}/100 (${a.severity})`], ["Requests grouped", String(a.count)],
          ["Source addresses", a.source_count > 1 ? `${a.source_count}${a.source_count >= 200 ? "+" : ""} (e.g. ${a.sources.slice(0, 3).join(", ")})` : a.sources[0] || a.source_ip],
          ["First seen", new Date(a.first_seen).toLocaleString()], ["Last seen", new Date(a.last_seen).toLocaleString()],
          ["Status", `${a.status}${a.escalated ? ", escalated" : ""}`], ["Acknowledged by", a.acknowledged_by || "–"],
          ["Simulation", a.run_id ? `#${a.run_id}${a.owner ? ` by ${a.owner}` : ""}` : "manual testing"], ["Model", a.model_version ? `v${a.model_version}` : "–"],
        ].map(([k, v]) => el("div", {}, [el("dt", {}, k), el("dd", {}, v)]))),
        el("div", {}, [
          s ? el("div", {}, [el("span", { class: "result-label" }, "Highest-risk request"),
            el("div", { class: "replay-raw mono" }, `${s.method} ${s.path}${s.payload ? `\n${s.payload}` : ""}\n→ ${s.status}`),
            el("p", { class: "muted intel-note" }, `Model votes: ${Object.entries(s.votes || {}).map(([m, v]) => `${m} ${CLASS_NAMES[v] || v}`).join(", ") || "–"}`)]) : null,
          el("span", { class: "result-label" }, "Recommended response (advice: a person decides and acts)"),
          el("ol", { class: "intel-facts" }, a.recommendations.map((r) => el("li", {}, r))),
          a.note ? el("div", {}, [el("span", { class: "result-label" }, "Notes"), el("pre", { class: "replay-raw" }, a.note)]) : null,
        ]),
      ]),
      note,
      el("div", { class: "lab-controls" }, [
        a.status === "new" ? action("acknowledge", "Acknowledge", "check", true) : null,
        a.escalated ? null : action("escalate", "Escalate to admins", "megaphone"),
        a.status !== "resolved" ? action("resolve", "Resolve", "circle-check") : null,
        action("note", "Save note", "notebook-pen"),
        a.run_id ? el("a", { class: "btn btn--ghost btn--sm", href: `/lab/attack/runs/${a.run_id}` }, [icon("film"), "Replay the simulation"]) : null,
      ]),
    ]);
    refreshIcons();
    detailBox.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    toast(error.message, "error");
  }
}

// ----------------------------------------------------------------------------- page

function load() {
  const range = el("select", { class: "input", "aria-label": "Time range" }, [[15, "Last 15 minutes"], [60, "Last hour"], [1440, "Last 24 hours"]]
    .map(([v, t]) => el("option", { value: v, selected: v === minutes }, t)));
  range.addEventListener("change", () => { minutes = Number(range.value); if (chart) { chart.destroy(); chart = null; } refresh(); });
  mount(root, [
    el("div", { class: "missions-hero" }, [
      el("div", {}, [el("span", { class: "eyebrow" }, "Operate"), el("h1", {}, "Security Events"),
        el("p", { class: "muted" }, "Every request the AI flags becomes an alert, grouped by source and attack. Critical alerts are escalated to administrators automatically. Responses are advice: CyberGuard never blocks or changes anything by itself.")]),
      el("div", { class: "lab-status" }, [range]),
    ]),
    kpiBox,
    el("div", { class: "intel-grid" }, [
      card("Live alert feed", "radio-tower", [feedBox]),
      card("Attack timeline", "chart-column", [el("div", { class: "run-chart events-chart" }, canvas)]),
      card("Risk distribution by attack", "chart-bar", [typeBox, el("p", { class: "muted intel-note" }, "Alerts, and the flagged requests grouped into them.")]),
      card("System status", "server", [systemBox]),
    ]),
    el("section", { class: "card", "aria-label": "Alert search" }, [
      el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon("search"), "Alerts"])),
      filterForm(), detailBox, resultsBox]),
  ]);
  root.removeAttribute("aria-busy");
  refresh();
  search();
  setInterval(refresh, 4000);
  const wanted = new URLSearchParams(window.location.search).get("alert");
  if (wanted) openDetail(Number(wanted));
}

load();
