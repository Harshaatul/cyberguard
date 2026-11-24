/**
 * Sandboxes for the Path 2 network-defence lessons: the firewall rule builder and the IDS tuner.
 * Matching Python modules (app/academy/sandboxes/firewall_rules.py, ids_tuner.py) do the judging.
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

function verdict(kind, text) {
  const icons = { attack: "siren", safe: "shield-check", neutral: "info" };
  return el("div", { class: `verdict verdict--${kind}` }, [icon(icons[kind]), el("span", {}, text)]);
}

const label = (text) => el("div", { class: "result-label" }, text);

// ----------------------------------------------------------------------------- Firewall rule builder
export function firewallRules(panel, run) {
  const choices = [["anyone", "Allow from anyone"], ["admins", "Allow admin workstation only"], ["block", "Block"]];
  const selects = {};
  const rows = panel.ports.map(({ port, service }) => {
    const select = el("select", { class: "input input--sm", "aria-label": `Rule for port ${port}` },
      choices.map(([value, text]) => el("option", { value }, text)));
    selects[port] = select;
    return el("tr", {}, [el("th", { scope: "row" }, String(port)), el("td", {}, service), el("td", {}, select)]);
  });
  const fallback = el("select", { class: "input input--sm", "aria-label": "Default policy" }, [
    el("option", { value: "allow" }, "Allow it"), el("option", { value: "deny" }, "Block it")]);
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("play"), "Test the rules"]);
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const rules = Object.fromEntries(Object.entries(selects).map(([port, select]) => [port, select.value]));
      const { result } = await run({ rules, default: fallback.value });
      mount(out, [
        verdict(result.achieved.length ? "safe" : "neutral", result.message),
        el("div", { class: "block-table" }, el("table", {}, [
          el("thead", {}, el("tr", {}, ["Test connection", "Port", "Should", "Your rules", ""].map((h) => el("th", { scope: "col" }, h)))),
          el("tbody", {}, result.results.map((r) => el("tr", { class: r.ok ? "is-pass" : "is-fail" }, [
            el("td", {}, [el("strong", {}, r.who), el("span", { class: "fw-why" }, r.ok ? r.source : r.why)]),
            el("td", {}, String(r.port)), el("td", {}, r.expected), el("td", {}, r.actual),
            el("td", {}, icon(r.ok ? "circle-check" : "circle-x"))]))),
        ])),
      ]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, "Firewall for shop.lab (10.10.20.10). The admin workstation is 10.10.20.5."),
    el("div", { class: "block-table" }, el("table", {}, [
      el("thead", {}, el("tr", {}, ["Port", "Service", "Rule"].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, [...rows, el("tr", {}, [el("th", { scope: "row" }, "other"), el("td", {}, "Any port without a rule"), el("td", {}, fallback)])]),
    ])),
    el("div", {}, button), out]);
}

// ----------------------------------------------------------------------------- IDS signature tuner
export function idsTuner(panel, run) {
  const boxes = panel.signatures.map(({ id, label: text }) => el("label", { class: "choice" }, [
    el("input", { type: "checkbox", value: id }), el("code", {}, text)]));
  const rows = {};
  const samples = el("div", { class: "ids-samples" }, panel.samples.map(({ id, text }) => {
    const state = el("span", { class: "ids-state" }, "");
    rows[id] = { row: el("div", { class: "ids-sample" }, [el("code", {}, text), state]), state };
    return rows[id].row;
  }));
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("radar"), "Run the IDS"]);
  const out = el("div", { class: "result-box" });
  const names = { true_positive: "Alert: real attack", false_negative: "Missed attack", false_positive: "False alarm", true_negative: "Quiet: normal" };

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const signatures = boxes.map((b) => b.querySelector("input")).filter((i) => i.checked).map((i) => i.value);
      const { result } = await run({ signatures });
      result.results.forEach((r) => {
        rows[r.id].row.className = `ids-sample is-${r.state}`;
        rows[r.id].state.textContent = names[r.state];
        rows[r.id].row.title = r.hits.length ? `Matched: ${r.hits.join(", ")}` : "No signature matched";
      });
      mount(out, [verdict(result.achieved.length ? "safe" : "neutral", result.message),
        el("div", { class: "counter-row" }, [
          el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Attacks caught"), el("span", { class: "stat-value" }, `${result.caught} / ${result.attacks}`)]),
          el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "False alarms"), el("span", { class: "stat-value" }, String(result.false_alarms))])])]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    label("Alert when a request contains..."), el("div", { class: "choice-grid" }, boxes),
    label("Recorded traffic (the IDS checks each line)"), samples, el("div", {}, button), out]);
}
