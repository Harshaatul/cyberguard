/**
 * Reports (report FR 3.2.7): generate daily, weekly, monthly or custom security reports, preview
 * them, download HTML / CSV / PDF, and schedule them to be made automatically.
 */

import { api } from "../core/api.js";
import { el, icon, mount, timeAgo } from "../core/dom.js";
import { refreshIcons, setBusy, toast } from "../core/ui.js";
import { pct } from "../components/lab.js";

const root = document.getElementById("reports-root");
const isAdmin = root.dataset.admin === "yes";
const listBox = el("div");
const previewBox = el("section", { class: "card report-preview", hidden: true, "aria-label": "Report preview" });
const scheduleBox = el("ul", { class: "schedule-list" });
const KINDS = [["weekly", "Weekly (last 7 days)"], ["daily", "Daily (last 24 hours)"], ["monthly", "Monthly (last 30 days)"], ["custom", "Custom dates"]];

function card(title, iconName, children) {
  return el("section", { class: "card", "aria-label": title }, [
    el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon(iconName), title])), ...children]);
}

function scopeSelect() {
  return isAdmin ? el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "Covers"),
    el("select", { class: "input", name: "scope" }, [el("option", { value: "own" }, "My simulations"), el("option", { value: "all" }, "Whole system")])]) : null;
}

function generateForm() {
  const start = el("label", { class: "lab-field", hidden: true }, [el("span", { class: "field-label" }, "From"), el("input", { class: "input", type: "date", name: "start" })]);
  const end = el("label", { class: "lab-field", hidden: true }, [el("span", { class: "field-label" }, "To (inclusive)"), el("input", { class: "input", type: "date", name: "end" })]);
  const kind = el("select", { class: "input", name: "kind" }, KINDS.map(([v, t]) => el("option", { value: v }, t)));
  kind.addEventListener("change", () => { start.hidden = end.hidden = kind.value !== "custom"; });
  const button = el("button", { class: "btn btn--primary", type: "submit" }, [el("span", { class: "spinner" }), icon("file-plus"), "Generate"]);
  const form = el("form", { class: "report-form" }, [el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "Report"), kind]),
    start, end, scopeSelect(), button]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const f = form.elements;
    const body = { kind: f.kind.value, scope: f.scope ? f.scope.value : "own" };
    if (body.kind === "custom") {
      if (!f.start.value || !f.end.value) return toast("Choose both dates.", "error");
      body.start = new Date(`${f.start.value}T00:00:00`).toISOString();
      body.end = new Date(new Date(`${f.end.value}T00:00:00`).getTime() + 86400000).toISOString();
    }
    setBusy(button, true);
    try {
      const report = await api("/api/reports", { method: "POST", body });
      toast("Report ready");
      await loadList();
      openReport(report.id);
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setBusy(button, false);
    }
  });
  return card("New report", "file-plus", [form, el("p", { class: "muted intel-note" }, "A report is computed once and saved, so downloading it later always gives the same numbers.")]);
}

function scheduleForm() {
  const form = el("form", { class: "report-form" }, [
    el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "Every"), el("select", { class: "input", name: "kind" },
      [["weekly", "Monday (weekly report)"], ["daily", "Day (daily report)"], ["monthly", "1st of the month"]].map(([v, t]) => el("option", { value: v }, t)))]),
    el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, "At (your time)"), el("select", { class: "input", name: "hour" },
      Array.from({ length: 24 }, (_, h) => el("option", { value: h, selected: h === 9 }, `${String(h).padStart(2, "0")}:00`)))]),
    scopeSelect(),
    el("button", { class: "btn btn--secondary", type: "submit" }, [icon("calendar-clock"), "Schedule"]),
  ]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const f = form.elements;
    try {
      await api("/api/reports/schedules", { method: "POST", body: { kind: f.kind.value, hour: Number(f.hour.value), scope: f.scope ? f.scope.value : "own" } });
      toast("Scheduled");
      loadSchedules();
    } catch (error) {
      toast(error.message, "error");
    }
  });
  return card("Scheduled reports", "calendar-clock", [form, scheduleBox,
    el("p", { class: "muted intel-note" }, "The report is made while CyberGuard is running; one that falls due while the server is off is made when it next starts. You get a notification when it is ready.")]);
}

async function loadSchedules() {
  const rows = await api("/api/reports/schedules");
  mount(scheduleBox, rows.length ? rows.map((s) => el("li", {}, [
    el("span", {}, `${s.kind[0].toUpperCase() + s.kind.slice(1)} at ${String(s.hour).padStart(2, "0")}:00${s.scope === "all" ? ", whole system" : ""}`),
    el("span", { class: "muted" }, `next ${new Date(s.next_run_at).toLocaleString()}`),
    el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: async () => {
      await api(`/api/reports/schedules/${s.id}/cancel`, { method: "POST" });
      loadSchedules();
    } }, [icon("x"), "Stop"]),
  ])) : [el("li", { class: "muted" }, "No schedules yet.")]);
  refreshIcons();
}

async function loadList() {
  const reports = await api("/api/reports");
  mount(listBox, reports.length ? el("div", { class: "intel-table" }, el("table", {}, [
    el("thead", {}, el("tr", {}, ["#", "Report", "Covers", "Made", "Simulations", "Alerts", "Critical", "Download"].map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, reports.map((r) => el("tr", { dataset: { id: String(r.id) } }, [
      el("td", { class: "mono" }, String(r.id)),
      el("th", { scope: "row" }, el("button", { class: "link-button", type: "button", onclick: () => openReport(r.id) }, r.title)),
      el("td", {}, r.scope === "all" ? "Whole system" : r.owner || "me"), el("td", {}, `${timeAgo(r.created_at)}${r.scheduled ? " (scheduled)" : ""}`),
      el("td", {}, String(r.headline.simulations ?? 0)), el("td", {}, String(r.headline.alerts ?? 0)), el("td", {}, String(r.headline.critical ?? 0)),
      el("td", {}, el("span", { class: "report-actions" }, ["pdf", "html", "csv"].map((fmt) => el("a", { href: `/api/reports/${r.id}/download.${fmt}`, download: "" }, fmt.toUpperCase())))),
    ]))),
  ])) : el("p", { class: "muted" }, "No reports yet: generate one above."));
}

async function openReport(id) {
  try {
    const r = await api(`/api/reports/${id}`);
    const c = r.content;
    const h = c.headline;
    previewBox.hidden = false;
    const table = (head, rows) => rows.length ? el("div", { class: "intel-table" }, el("table", {}, [
      el("thead", {}, el("tr", {}, head.map((x) => el("th", { scope: "col" }, x)))),
      el("tbody", {}, rows.map((row) => el("tr", {}, row.map((v) => el("td", {}, String(v ?? "–"))))))])) : el("p", { class: "muted" }, "Nothing in this period.");
    mount(previewBox, [
      el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon("file-text"), r.title]),
        el("div", { class: "report-actions" }, [
          ...["pdf", "html", "csv"].map((fmt) => el("a", { class: "btn btn--secondary btn--sm", href: `/api/reports/${id}/download.${fmt}`, download: "" }, [icon("download"), fmt.toUpperCase()])),
          el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => { previewBox.hidden = true; } }, [icon("x"), "Close"])])]),
      el("p", { class: "muted" }, `${c.scope}. ${new Date(c.period.start).toLocaleString()} to ${new Date(c.period.end).toLocaleString()}.`),
      el("div", { class: "intel-kpis" }, [["Simulations", h.simulations], ["Requests", h.requests], ["Flagged by AI", h.flagged_requests],
        ["Alerts", h.alerts], ["Critical", h.critical], ["Resolved", pct(h.resolved_share)]].map(([k, v]) =>
        el("div", { class: "stat" }, [el("span", { class: "stat-label" }, k), el("span", { class: "stat-value" }, String(v))]))),
      el("h3", {}, "Detection quality by attack"),
      table(["Attack", "Runs", "Caught (mean)", "False alarms (mean)", "Time to detect"], c.detection_quality.map((q) =>
        [q.name, q.runs, pct(q.detection_rate), pct(q.false_alarm_rate), q.time_to_detect == null ? "–" : `${q.time_to_detect} s`])),
      el("h3", {}, "Alerts by attack and severity"),
      table(["Attack", "Critical", "High", "Medium", "Low"], c.alerts.by_type.map((t) => [t.name, t.Critical, t.High, t.Medium, t.Low])),
      el("h3", {}, "Top sources"),
      table(["Source", "Flagged requests", "Attack"], c.top_sources.map((s) => [s.ip, s.requests, s.type])),
      el("h3", {}, "Training activity"),
      table(["Lessons", "Missions", "Quizzes passed", "XP"], [[c.training.lessons_completed, c.training.missions_completed, c.training.quizzes_passed, c.training.xp_earned]]),
      el("ul", { class: "intel-facts" }, c.notes.map((n) => el("li", {}, n))),
    ]);
    refreshIcons();
    previewBox.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    toast(error.message, "error");
  }
}

async function load() {
  mount(root, [
    el("div", { class: "missions-hero" }, [el("div", {}, [el("span", { class: "eyebrow" }, "Operate"), el("h1", {}, "Reports"),
      el("p", { class: "muted" }, "Security reports from the Attack Lab: simulations, how well the AI detected them, alerts and responses, top sources and training activity. Download as PDF, HTML or CSV.")])]),
    el("div", { class: "report-forms" }, [generateForm(), scheduleForm()]),
    previewBox,
    card("Your reports", "files", [listBox]),
  ]);
  root.removeAttribute("aria-busy");
  refreshIcons();
  await Promise.all([loadList(), loadSchedules()]);
  refreshIcons();
  const wanted = new URLSearchParams(window.location.search).get("report");
  if (wanted) openReport(Number(wanted));
}

load();
