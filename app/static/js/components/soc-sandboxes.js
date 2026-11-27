/**
 * Sandboxes for the Path 5 Security Operations lessons: the SIEM rule builder, the incident decisions
 * and the vulnerability priority board. The matching Python modules (app/academy/sandboxes/siem_rule.py,
 * ir_decisions.py, vuln_priority.py) judge every answer; this file only collects choices and draws results.
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

function verdict(kind, text) {
  const icons = { attack: "siren", safe: "shield-check", neutral: "info" };
  return el("div", { class: `verdict verdict--${kind}` }, [icon(icons[kind]), el("span", {}, text)]);
}

const label = (text) => el("div", { class: "result-label" }, text);

function table(headings, rows) {
  return el("div", { class: "block-table" }, el("table", {}, [
    el("thead", {}, el("tr", {}, headings.map((h) => el("th", { scope: "col" }, h)))), el("tbody", {}, rows)]));
}

function select(name, options) {
  return el("select", { class: "input input--sm", "aria-label": name }, options.map(([value, text]) => el("option", { value: String(value) }, text)));
}

// ----------------------------------------------------------------------------- SIEM rule builder
export function siemRule(panel, run) {
  const group = select("Group by", [["user", "one account"], ["ip", "one source IP"]]);
  const threshold = select("Threshold", panel.thresholds.map((n) => [n, `${n} or more`]));
  const windowSel = select("Time window", panel.windows.map((m) => [m, m === 1 ? "1 minute" : `${m} minutes`]));
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("radar"), "Replay the week"]);
  const out = el("div", { class: "result-box" });
  const states = { true_positive: "Caught", false_negative: "Missed attack", false_positive: "False alarm", true_negative: "Quiet" };

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const { result } = await run({ group: group.value, threshold: Number(threshold.value), window: Number(windowSel.value) });
      mount(out, [
        el("pre", { class: "cookie-header" }, result.rule),
        verdict(result.achieved.length ? "safe" : "neutral", result.message),
        el("div", { class: "ids-samples" }, result.results.map((r) => el("div", { class: `ids-sample is-${r.state}` }, [
          el("div", {}, [el("strong", { class: "siem-title" }, r.title),
            el("span", { class: "fw-why" }, `Highest count in the window: ${r.count}. ${r.ok ? "" : r.why}`)]),
          el("span", { class: "ids-state" }, states[r.state])]))),
      ]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, "Write one rule for failed logins. It will be replayed against last week: three attacks to catch, three normal situations to ignore."),
    el("div", { class: "siem-rule" }, [
      el("span", {}, "Alert when"), group, el("span", {}, "has"), threshold, el("span", {}, "failed logins within"), windowSel]),
    el("div", {}, button), out]);
}

// ----------------------------------------------------------------------------- Incident decisions
export function irDecisions(panel, run) {
  const groups = panel.decisions.map((d, index) => {
    const feedback = el("div", { class: "ir-feedback" });
    const options = el("div", { class: "choice-col", role: "radiogroup", "aria-label": d.question }, d.options.map((o) =>
      el("label", { class: "choice" }, [el("input", { type: "radio", name: `ir-${d.id}`, value: o.id }), el("span", {}, o.text)])));
    const box = el("fieldset", { class: "ir-step" }, [
      el("legend", { class: "ir-phase" }, `${index + 1} · ${d.phase}`), el("p", { class: "ir-question" }, d.question), options, feedback]);
    return { id: d.id, box, options, feedback };
  });
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("play"), "Make the calls"]);
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const answers = Object.fromEntries(groups.map((g) => [g.id, g.options.querySelector("input:checked")?.value || ""]));
      const { result } = await run({ answers });
      result.results.forEach((r) => {
        const g = groups.find((x) => x.id === r.id);
        g.box.classList.toggle("is-pass", r.ok);
        g.box.classList.toggle("is-fail", !r.ok);
        mount(g.feedback, r.chosen ? [icon(r.ok ? "circle-check" : "circle-x"), el("span", {}, r.consequence)] : []);
      });
      mount(out, verdict(result.achieved.length ? "safe" : "neutral", result.message));
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("div", { class: "ir-situation" }, [icon("siren"), el("span", {}, panel.situation)]),
    ...groups.map((g) => g.box), el("div", {}, button), out]);
}

// ----------------------------------------------------------------------------- Vulnerability priority
export function vulnPriority(panel, run) {
  const exposure = { internet: "Internet-facing", internal: "Internal" };
  const asset = { critical: "Business-critical", normal: "Normal", test: "Isolated test VM" };
  const boxes = {};
  const rows = panel.findings.map((f) => {
    const box = el("input", { type: "checkbox", value: f.id, "aria-label": `Fix ${f.host} this week` });
    boxes[f.id] = box;
    return el("tr", {}, [
      el("td", {}, box),
      el("td", {}, [el("strong", {}, f.host), el("span", { class: "fw-why" }, f.text)]),
      el("td", {}, String(f.cvss)),
      el("td", {}, [el("span", { class: "fw-why" }, exposure[f.exposure]), el("span", { class: "fw-why" }, f.exploited ? "Attacked / exploited" : "No attacks seen"),
        el("span", { class: "fw-why" }, asset[f.asset])])]);
  });
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("list-ordered"), "Score my choice"]);
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const chosen = Object.values(boxes).filter((b) => b.checked).map((b) => b.value);
      const { result } = await run({ chosen });
      mount(out, [verdict(result.achieved.length ? "safe" : "neutral", result.message),
        result.rows.length ? table(["Rank", "Finding", "CVSS", "Risk", "You"], result.rows.map((r) => el("tr", { class: r.chosen === r.should ? "is-pass" : "is-fail" }, [
          el("td", {}, `#${r.rank}`), el("td", {}, [el("strong", {}, r.host), el("span", { class: "fw-why" }, r.text)]),
          el("td", {}, String(r.cvss)), el("td", {}, el("strong", {}, String(r.risk))),
          el("td", {}, icon(r.chosen ? "wrench" : "clock"))]))) : null]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, "The scan found six problems. The team can fix three this week. Tick the three you would fix first."),
    table(["Fix", "Finding", "CVSS", "Context"], rows), el("div", {}, button), out]);
}
