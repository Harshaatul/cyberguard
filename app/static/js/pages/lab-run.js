/**
 * One simulation, after the fact (report FR 3.2.2 "attack history and scenario playback"):
 * how well the AI did against the ground truth, a per-second timeline, the actual-vs-predicted
 * table, a step-by-step replay of every request, and downloads (CSV, JSON, PCAP for Wireshark).
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";
import { CLASS_COLOURS, CLASS_NAMES, cssVar, feedRow, pct, verdictTag } from "../components/lab.js";

const root = document.getElementById("run-root");
const runId = root.dataset.runId;

function card(title, iconName, children, extra = "") {
  return el("section", { class: `card ${extra}`, "aria-label": title }, [
    el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon(iconName), title])), ...children]);
}

function kpis(run) {
  const s = run.summary || {};
  const items = [
    ["Requests", String(s.requests ?? run.sent), `${s.attack_requests ?? 0} attack, ${s.background_requests ?? 0} shoppers`],
    [`Caught as ${CLASS_NAMES[run.attack_type] || run.attack_type}`, pct(s.detection_rate), "share of attack requests the AI named correctly"],
    ["Flagged at all", pct(s.alert_rate), "attack requests the AI flagged as any attack"],
    ["False alarms", pct(s.false_alarm_rate), "ordinary shoppers flagged as an attack"],
    ["Time to detect", s.time_to_detect == null ? "–" : `${s.time_to_detect} s`, "first attack request to first correct verdict"],
  ];
  return el("div", { class: "intel-kpis" }, items.map(([label, value, hint]) => el("div", { class: "stat" }, [
    el("span", { class: "stat-label" }, label), el("span", { class: "stat-value" }, value), el("span", { class: "stat-hint" }, hint)])));
}

function timelineCard(timeline) {
  const canvas = el("canvas", { "aria-label": "Requests per second during the run, by the AI's verdict" });
  const labels = timeline.seconds.map((s) => `${s.second}s`);
  const classes = [...new Set(timeline.seconds.flatMap((s) => Object.keys(s.predicted)))];
  const table = el("table", { class: "sr-only" }, [el("caption", {}, "Requests per second by verdict"),
    el("tbody", {}, timeline.seconds.map((s) => el("tr", {}, [el("th", {}, `${s.second}s`),
      el("td", {}, Object.entries(s.predicted).map(([k, v]) => `${CLASS_NAMES[k] || k}: ${v}`).join(", "))])))]);
  setTimeout(() => {
    if (!window.Chart) return;
    const muted = cssVar("--text-3");
    window.Chart.defaults.font.family = cssVar("--font-body");
    new window.Chart(canvas, {
      type: "bar",
      data: {
        labels,
        datasets: [
          ...classes.map((c) => ({ type: "bar", label: `AI: ${CLASS_NAMES[c] || c}`, stack: "verdict",
            data: timeline.seconds.map((s) => s.predicted[c] || 0), backgroundColor: cssVar(CLASS_COLOURS[c] || "--line-2"),
            borderColor: cssVar("--surface-1"), borderWidth: { top: 2 }, maxBarThickness: 18 })),
          { type: "line", label: "Attack requests actually sent", data: timeline.seconds.map((s) => Object.entries(s.actual)
            .filter(([k]) => k !== "normal").reduce((a, [, v]) => a + v, 0)),
          borderColor: cssVar("--text-1"), borderWidth: 2, pointRadius: 0, tension: 0.2, borderDash: [4, 3] },
        ],
      },
      options: {
        maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
        plugins: { legend: { labels: { color: cssVar("--text-2"), boxWidth: 12 } },
          tooltip: { backgroundColor: cssVar("--surface-2"), borderColor: cssVar("--line-2"), borderWidth: 1,
            titleColor: cssVar("--text-1"), bodyColor: cssVar("--text-2") } },
        scales: {
          x: { stacked: true, grid: { display: false }, ticks: { color: muted, maxTicksLimit: 12, maxRotation: 0 } },
          y: { stacked: true, beginAtZero: true, grid: { color: cssVar("--chart-grid") }, border: { display: false },
            ticks: { color: muted, precision: 0 }, title: { display: true, text: "requests per second", color: muted } },
        },
      },
    });
  });
  return card("Timeline: what arrived each second, and what the AI said", "chart-column",
    [el("div", { class: "run-chart" }, canvas), table,
      el("p", { class: "muted intel-note" }, "Bars: requests per second, coloured by the AI's verdict. Dashed line: attack requests the lab really sent. Where the coloured bar matches the line, the AI is keeping up.")], "intel-wide");
}

function matrixCard(run) {
  const rows = run.summary?.matrix || [];
  const actual = [...new Set(rows.map((r) => r.actual))];
  const predicted = [...new Set(rows.map((r) => r.predicted))];
  const lookup = Object.fromEntries(rows.map((r) => [`${r.actual}|${r.predicted}`, r.count]));
  return card("Actual vs AI verdict", "grid-3x3", [
    el("div", { class: "intel-table" }, el("table", {}, [
      el("thead", {}, el("tr", {}, [el("th", { scope: "col" }, "Really was ↓ / AI said →"), ...predicted.map((p) => el("th", { scope: "col" }, CLASS_NAMES[p] || p))])),
      el("tbody", {}, actual.map((a) => el("tr", {}, [el("th", { scope: "row" }, CLASS_NAMES[a] || a),
        ...predicted.map((p) => el("td", { class: a === p ? "is-match mono" : "mono" }, String(lookup[`${a}|${p}`] || 0)))]))),
    ])),
    el("p", { class: "muted intel-note" }, "The lab knows what it sent, so every verdict can be checked. Early brute-force guesses often look like a user mistyping a password: the AI needs a few failures before it is sure."),
  ]);
}

function replayCard(events) {
  const detail = el("div", { class: "replay-detail" });
  const list = el("ol", { class: "feed feed--replay" });
  const slider = el("input", { type: "range", min: 0, max: Math.max(0, events.length - 1), value: 0, class: "lab-range", "aria-label": "Replay position" });
  const position = el("span", { class: "mono" });
  let timer = null;
  const play = el("button", { class: "btn btn--secondary btn--sm", type: "button" }, [icon("play"), "Play"]);
  const show = (index) => {
    const e = events[index];
    if (!e) return;
    position.textContent = `${index + 1} / ${events.length}`;
    mount(list, events.slice(Math.max(0, index - 11), index + 1).reverse().map((ev) => feedRow(ev)));
    list.firstChild?.classList.add("is-current");
    const ctx = e.context || {};
    mount(detail, [
      el("div", { class: "replay-raw mono" }, [`${e.method} ${e.path}`, e.payload ? `\n${e.payload}` : ""]),
      el("dl", { class: "kv" }, [
        ["Source", e.client_ip], ["Status", String(e.status)], ["Really was", CLASS_NAMES[e.true_label] || "?"],
        ["IP: requests/s, failed logins, usernames", ctx.source ? `${ctx.source.rps}, ${ctx.source.failed_logins}, ${ctx.source.distinct_usernames}` : "–"],
        ["Site: requests/s, IPs in 10 s", ctx.target ? `${ctx.target.rps}, ${ctx.target.distinct_ips}` : "–"],
        ["Model votes", e.detection ? Object.entries(e.detection.votes || {}).map(([m, v]) => `${m}: ${CLASS_NAMES[v] || v}`).join(", ") : "–"],
      ].map(([k, v]) => el("div", {}, [el("dt", {}, k), el("dd", {}, v)]))),
      el("div", {}, [el("span", { class: "result-label" }, "AI verdict"), verdictTag(e.detection)]),
    ]);
    refreshIcons();
  };
  slider.addEventListener("input", () => show(Number(slider.value)));
  play.addEventListener("click", () => {
    if (timer) { clearInterval(timer); timer = null; play.lastChild.textContent = "Play"; return; }
    play.lastChild.textContent = "Pause";
    timer = setInterval(() => {
      if (Number(slider.value) >= events.length - 1) { clearInterval(timer); timer = null; play.lastChild.textContent = "Play"; return; }
      slider.value = String(Number(slider.value) + 1);
      show(Number(slider.value));
    }, 120);
  });
  if (events.length) show(0);
  return card("Replay, request by request", "film", events.length ? [
    el("div", { class: "replay-bar" }, [play, slider, position]),
    el("div", { class: "replay-grid" }, [list, detail]),
    events.length >= 2000 ? el("p", { class: "muted intel-note" }, "Showing the first 2,000 requests. Download the CSV for all of them.") : null,
  ] : [el("p", { class: "muted" }, "No requests were recorded.")], "intel-wide");
}

async function allEvents() {
  const out = [];
  let after = 0;
  while (out.length < 2000) {
    const page = await api(`/api/lab/runs/${runId}/events?after_id=${after}&limit=500`);
    if (!page.length) break;
    out.push(...page);
    after = page[page.length - 1].id;
    if (page.length < 500) break;
  }
  return out;
}

async function load() {
  try {
    const run = await api(`/api/lab/runs/${runId}`);
    if (run.live) {
      mount(root, el("div", { class: "card" }, [el("p", {}, "This simulation is still running."),
        el("a", { class: "btn btn--secondary", href: "/lab/attack" }, "Watch it live")]));
      return;
    }
    const [timeline, events] = await Promise.all([api(`/api/lab/runs/${runId}/timeline`), allEvents()]);
    const p = run.params;
    mount(root, [
      el("div", { class: "missions-hero" }, [
        el("div", {}, [el("a", { href: "/lab/attack", class: "back-link" }, [icon("arrow-left"), "Attack Simulation Lab"]),
          el("h1", {}, `#${run.id} ${run.name}`),
          el("p", { class: "muted" }, `${p.intensity} requests/s for ${p.duration} s on ${p.target}${run.attack_type === "ddos" ? ` from ${p.botnet} bots` : ""}${p.background ? ", with shoppers in the background" : ""}. ${run.status} · model v${run.summary?.model_version ?? "–"}${run.user ? ` · by ${run.user}` : ""}.`)]),
        el("div", { class: "lab-status" }, ["csv", "json", "pcap"].map((fmt) => el("a", { class: "btn btn--secondary btn--sm",
          href: `/api/lab/runs/${runId}/export.${fmt}`, download: "" }, [icon(fmt === "pcap" ? "network" : "download"), fmt === "pcap" ? "PCAP (Wireshark)" : fmt.toUpperCase()]))),
      ]),
      run.error ? el("p", { class: "alert alert--error" }, [icon("circle-alert"), el("span", {}, run.error)]) : null,
      kpis(run),
      (run.summary?.events || []).length ? el("ul", { class: "lab-events" }, run.summary.events.map((e) => el("li", {}, [icon("flag"), `${e.at} s: ${e.text}`]))) : null,
      el("div", { class: "intel-grid" }, [timelineCard(timeline), matrixCard(run), replayCard(events)]),
    ]);
    root.removeAttribute("aria-busy");
    refreshIcons();
  } catch (error) {
    mount(root, el("div", { class: "card" }, el("p", {}, error.message)));
  }
}

load();
