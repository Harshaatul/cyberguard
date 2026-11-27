/**
 * Sandboxes for the Path 3 web-security lessons: session cookie flags, login flaws (user enumeration)
 * and input validation rules. The matching Python modules in app/academy/sandboxes/ (cookie_flags.py,
 * login_flaws.py, input_rules.py) decide every result; this file only collects choices and draws answers.
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

function verdict(kind, text) {
  const icons = { attack: "siren", safe: "shield-check", neutral: "info" };
  return el("div", { class: `verdict verdict--${kind}` }, [icon(icons[kind]), el("span", {}, text)]);
}

const label = (text) => el("div", { class: "result-label" }, text);

function resultTable(headings, rows) {
  return el("div", { class: "block-table" }, el("table", {}, [
    el("thead", {}, el("tr", {}, headings.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, rows)]));
}

// ----------------------------------------------------------------------------- Session cookie settings
export function cookieFlags(panel, run) {
  const check = (name, text, hint) => el("label", { class: "choice" }, [
    el("input", { type: "checkbox", name }), el("span", {}, [el("code", {}, text), el("span", { class: "fw-why" }, hint)])]);
  const httponly = check("httponly", "HttpOnly", "JavaScript cannot read the cookie");
  const secure = check("secure", "Secure", "Only sent over HTTPS");
  const radios = (name, options, chosen) => el("div", { class: "choice-row", role: "radiogroup", "aria-label": name },
    options.map(([value, text]) => el("label", { class: "choice" }, [
      el("input", { type: "radio", name: `${name}-${panel.mode || "x"}`, value, checked: value === chosen }), el("span", {}, text)])));
  const samesite = radios("SameSite", [["None", "None"], ["Lax", "Lax"], ["Strict", "Strict"]], "None");
  const lifetime = radios("Lifetime", [["30d", "Keep for 30 days"], ["30m", "End after 30 idle minutes"]], "30d");
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("play"), "Test the cookie"]);
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const { result } = await run({
        httponly: httponly.querySelector("input").checked, secure: secure.querySelector("input").checked,
        samesite: samesite.querySelector("input:checked").value, lifetime: lifetime.querySelector("input:checked").value,
      });
      mount(out, [
        label("The header shop.lab will send"), el("pre", { class: "cookie-header" }, result.header),
        el("p", { class: "sandbox-note" }, result.note),
        verdict(result.achieved.length ? "safe" : "neutral", result.message),
        resultTable(["Situation", "Result", ""], result.results.map((r) => el("tr", { class: r.ok ? "is-pass" : "is-fail" }, [
          el("td", {}, [el("strong", {}, r.situation), el("span", { class: "fw-why" }, r.why)]),
          el("td", {}, r.outcome), el("td", {}, icon(r.ok ? "circle-check" : "circle-x"))]))),
      ]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, "Choose how shop.lab sets its session cookie (PHPSESSID). Then test it against two normal visits and four attacks."),
    label("Flags"), el("div", { class: "choice-grid" }, [httponly, secure]),
    label("SameSite"), samesite, label("Lifetime"), lifetime, el("div", {}, button), out]);
}

// ----------------------------------------------------------------------------- Login flaws (user enumeration)
export function loginFlaws(panel, run) {
  const safe = panel.mode === "safe";
  const user = el("input", { class: "mock-input", name: "username", maxlength: 60, autocomplete: "off", spellcheck: "false", placeholder: "username" });
  const pass = el("input", { class: "mock-input", name: "password", type: "password", maxlength: 60, autocomplete: "off", value: "Password123" });
  const button = el("button", { class: "mock-button", type: "submit" }, "Sign in");
  const message = el("div", { class: "mock-login-msg", role: "status" });
  const rows = el("tbody");
  const out = el("div", { class: "result-box" });
  const chips = el("div", { class: "ip-summary" }, panel.candidates.map((name) => {
    const chip = el("button", { class: "ip-chip", type: "button" }, name);
    chip.addEventListener("click", () => { user.value = name; user.focus(); });
    return chip;
  }));

  const form = el("form", { class: "mock-window", autocomplete: "off" }, [
    el("div", { class: "mock-bar" }, [el("span"), el("span"), el("span"), "https://portal.lab/login"]),
    el("div", { class: "mock-body" }, [el("div", { class: "mock-brand" }, safe ? "Staff sign-in (fixed)" : "Staff sign-in"),
      user, pass, button, message])]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      const { result } = await run({ username: user.value, password: pass.value });
      message.textContent = result.message;
      if (!result.username) return;
      rows.prepend(el("tr", {}, [el("td", {}, el("code", {}, result.username)), el("td", {}, result.message),
        el("td", {}, `${result.time_ms} ms`)]));
      mount(out, verdict(result.achieved.length ? (safe ? "safe" : "attack") : "neutral", result.note));
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, safe
      ? "The same page after the fix. Try a made-up username and a real one, and compare the answers."
      : "You do not know any password. Find out which usernames are REAL just from the answers. Names found online:"),
    chips, form,
    label("Your attempts (newest first)"),
    el("div", { class: "block-table" }, el("table", {}, [
      el("thead", {}, el("tr", {}, ["Username", "Answer", "Time"].map((h) => el("th", { scope: "col" }, h)))), rows])),
    out]);
}

// ----------------------------------------------------------------------------- Input validation rules
export function inputRules(panel, run) {
  const selects = {};
  const rows = panel.fields.map(({ id, label: text, rules }) => {
    const select = el("select", { class: "input input--sm", "aria-label": `Rule for ${text}` },
      rules.map(([value, name]) => el("option", { value }, name)));
    selects[id] = select;
    return el("label", { class: "rule-field" }, [el("span", { class: "rule-field-name" }, text), select]);
  });
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("play"), "Test the rules"]);
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const rules = Object.fromEntries(Object.entries(selects).map(([id, select]) => [id, select.value]));
      const { result } = await run({ rules });
      mount(out, [
        verdict(result.achieved.length ? "safe" : "neutral", result.message),
        resultTable(["Field and input", "Should", "Your rule", ""], result.results.map((r) => el("tr", { class: r.ok ? "is-pass" : "is-fail" }, [
          el("td", {}, [el("span", { class: "fw-why" }, r.field), el("code", { class: "input-value" }, r.value),
            el("span", { class: "fw-why" }, r.why)]),
          el("td", {}, r.expected), el("td", {}, r.actual), el("td", {}, icon(r.ok ? "circle-check" : "circle-x"))]))),
      ]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, "Pick the server-side rule for each field of shop.lab's checkout, then test it against real customers and attackers."),
    el("div", { class: "rule-fields" }, rows), el("div", {}, button), out]);
}
