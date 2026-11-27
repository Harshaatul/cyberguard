/**
 * Sandbox user interfaces. Each sandbox has a matching Python module in app/academy/sandboxes/.
 *
 * The browser ONLY collects input and displays the result. The server runs the sandbox and
 * decides whether the step's goal was reached, so editing this JavaScript cannot complete a step.
 *
 *   createSandbox(panel, run)  ->  element
 *   run(inputs)                ->  Promise of the server's response { result, step_completed, ... }
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";
import { ddosSim, mitmWifi, phishInspector } from "./attack-sandboxes.js";
import { firewallRules, idsTuner } from "./defence-sandboxes.js";
import { cookieFlags, inputRules, loginFlaws } from "./web-sandboxes.js";
import { irDecisions, siemRule, vulnPriority } from "./soc-sandboxes.js";

function verdict(kind, text) {
  const icons = { attack: "siren", safe: "shield-check", neutral: "info" };
  return el("div", { class: `verdict verdict--${kind}` }, [icon(icons[kind]), el("span", {}, text)]);
}

function label(text) { return el("div", { class: "result-label" }, text); }

function debounce(fn, ms) {
  let t;
  return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
}

function mockWindow(address, body) {
  return el("div", { class: "mock-window" }, [
    el("div", { class: "mock-bar" }, [el("span"), el("span"), el("span"), address]), el("div", { class: "mock-body" }, body)]);
}

/** Colour the parts of a SQL query that came from the user (red) and the commented-out tail (struck through). */
function highlightQuery(query, inputs) {
  const marks = new Array(query.length).fill("");
  let from = 0;
  for (const value of inputs) {
    if (!value) continue;
    const at = query.indexOf(`'${value}'`, from) >= 0 ? query.indexOf(`'${value}'`, from) + 1 : query.indexOf(value, from);
    if (at < 0) continue;
    for (let i = at; i < at + value.length; i += 1) marks[i] = "inj";
    const comment = value.indexOf("--");
    if (comment >= 0) for (let i = at + comment + 2; i < query.length; i += 1) marks[i] = marks[i] ? `${marks[i]} cmt` : "cmt";
    from = at + value.length;
  }
  const nodes = [];
  let start = 0;
  for (let i = 1; i <= query.length; i += 1) {
    if (i === query.length || marks[i] !== marks[start]) {
      const text = query.slice(start, i);
      nodes.push(marks[start] ? el("span", { class: marks[start] }, text) : text);
      start = i;
    }
  }
  return nodes;
}

// ----------------------------------------------------------------------------- SQL injection
function sqliLogin(panel, run) {
  const username = el("input", { class: "mock-input", autocomplete: "off", spellcheck: "false", maxlength: 120, placeholder: "username" });
  const password = el("input", { class: "mock-input", autocomplete: "off", spellcheck: "false", maxlength: 120, placeholder: "password" });
  const button = el("button", { class: "mock-button", type: "submit" }, "Log in");
  const out = el("div", { class: "result-box" });
  const form = el("form", {}, mockWindow("staff.shopkart.local/login", [
    el("div", { class: "mock-brand" }, "ShopKart staff portal"),
    el("label", {}, ["Username", username]), el("label", {}, ["Password", password]), button]));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      const { result } = await run({ username: username.value, password: password.value });
      const queryNodes = result.params
        ? [result.query, "\n\nparameters sent separately: ", el("span", { class: "inj" }, JSON.stringify(result.params))]
        : highlightQuery(result.query, [username.value, password.value]);
      mount(out, [
        el("div", {}, [label("Query the server sent to the database"), el("pre", { class: "query-box" }, queryNodes)]),
        result.error ? verdict("neutral", result.error)
          : result.rows.length
            ? el("div", {}, [label("Rows the database returned"), el("table", { class: "data-table" }, [
              el("thead", {}, el("tr", {}, ["id", "username", "role"].map((h) => el("th", {}, h)))),
              el("tbody", {}, result.rows.map((r) => el("tr", {}, [r.id, r.username, r.role].map((v) => el("td", {}, String(v)))))),
            ])])
            : null,
        verdict(result.achieved.includes("login_bypassed") ? "attack" : result.achieved.includes("blocked_injection") ? "safe" : "neutral",
          result.message),
      ]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [form, out]);
}

// ----------------------------------------------------------------------------- XSS
function xssComment(panel, run) {
  const comment = el("textarea", { class: "mock-input", maxlength: 500, spellcheck: "false", placeholder: "Write a comment..." });
  const button = el("button", { class: "mock-button", type: "submit" }, "Post comment");
  const out = el("div", { class: "result-box" });
  const form = el("form", {}, mockWindow("blog.dailybyte.local/five-password-tips", [
    el("div", { class: "mock-brand" }, "Leave a comment"), comment, button]));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      const { result } = await run({ comment: comment.value });
      // sandbox="allow-scripts" WITHOUT allow-same-origin: the preview cannot touch CyberGuard.
      const frame = el("iframe", { class: "preview-frame", sandbox: "allow-scripts", src: result.preview_url,
        title: "Isolated preview of the blog page", referrerpolicy: "no-referrer" });
      mount(out, [
        el("div", {}, [label("What a visitor sees (isolated preview)"), frame]),
        el("div", {}, [label("HTML the server put in the page"), el("pre", { class: "query-box" }, result.rendered_html)]),
        verdict(result.executable ? "attack" : result.achieved.includes("payload_neutralised") ? "safe" : "neutral", result.message),
      ]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [form, out]);
}

// ----------------------------------------------------------------------------- Brute force
function bruteForce(panel, run) {
  const target = el("select", { class: "input" }, [
    el("option", { value: "neha" }, "neha (staff account)"), el("option", { value: "admin" }, "admin (IT account)")]);
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("zap"), "Launch attack"]);
  const tried = el("span", { class: "stat-value" }, "0");
  const elapsed = el("span", { class: "stat-value" }, "0.0s");
  const list = el("div", { class: "attempts", "aria-live": "off" });
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    mount(list, []);
    mount(out, []);
    try {
      const response = await run({ target: target.value });
      const { result } = response;
      for (const a of result.attempts) {
        tried.textContent = String(a.n);
        elapsed.textContent = `${a.t.toFixed(1)}s`;
        list.append(el("div", { class: `attempt attempt-${a.result}` }, [
          el("span", {}, `#${a.n}`), el("span", {}, a.guess), el("span", {}, a.result.toUpperCase()), el("span", {}, `${a.t}s`)]));
        list.scrollTop = list.scrollHeight;
        await new Promise((r) => setTimeout(r, 70));
      }
      mount(out, verdict(result.cracked ? "attack" : result.locked ? "safe" : "neutral", result.message));
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });

  return el("div", { class: "sandbox-form" }, [
    el("div", { class: "sandbox-row" }, [el("label", { class: "field" }, [el("span", { class: "field-label" }, "Target account"), target]), button]),
    el("div", { class: "counter-row" }, [
      el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Attempts"), tried]),
      el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Time"), elapsed]),
      el("div", { class: "stat" }, [el("span", { class: "stat-label" }, "Protection"),
        el("span", { class: "stat-value" }, panel.mode === "safe" ? "Lockout ON" : "None")]),
    ]),
    list, out]);
}

// ----------------------------------------------------------------------------- Password lab
function passwordLab(panel, run) {
  const input = el("input", { class: "input", autocomplete: "off", spellcheck: "false", maxlength: 128,
    placeholder: "Type a practice password (not a real one!)" });
  const meter = el("div", { class: "meter", dataset: { level: "0" } }, [el("span"), el("span"), el("span"), el("span"), el("span")]);
  const time = el("div", { class: "big-answer" }, "-");
  const facts = el("div", { class: "muted" });
  const out = el("div", { class: "result-box" });

  const check = debounce(async () => {
    if (!input.value) { meter.dataset.level = "0"; time.textContent = "-"; mount(out, []); return; }
    const { result } = await run({ password: input.value });
    const bits = result.entropy_bits;
    const level = result.crack_time === "instantly" ? 1 : bits < 50 ? 2 : bits < 70 ? 3 : result.achieved.length ? 5 : 4;
    meter.dataset.level = String(level);
    time.textContent = result.crack_time;
    facts.textContent = `${result.length} characters · ${result.character_sets.join(", ") || "none"} · about ${bits} bits`;
    mount(out, [
      result.warnings.length ? el("ul", { class: "warning-list" }, result.warnings.map((w) => el("li", {}, w))) : null,
      verdict(result.achieved.length ? "safe" : "neutral", result.message),
    ]);
    refreshIcons();
  }, 450);
  input.addEventListener("input", check);

  return el("div", { class: "sandbox-form" }, [
    input, meter, el("div", {}, [label("Estimated time to crack offline (one GPU)"), time, facts]), out]);
}

// ----------------------------------------------------------------------------- Crypto lab
function caesarLab(panel, run) {
  const slider = el("input", { type: "range", min: 0, max: 25, value: 0, "aria-label": "Shift" });
  const value = el("span", { class: "shift-value" }, "0");
  const output = el("div", { class: "cipher-text cipher-text--plain" }, panel.ciphertext);
  const out = el("div", { class: "result-box" });
  const tryShift = debounce(async () => {
    const { result } = await run({ operation: "caesar", shift: Number(slider.value) });
    output.textContent = result.output;
    mount(out, verdict(result.achieved.length ? "safe" : "neutral", result.message));
    refreshIcons();
  }, 200);
  slider.addEventListener("input", () => { value.textContent = slider.value; tryShift(); });
  return el("div", { class: "sandbox-form" }, [
    label("Intercepted message"), el("div", { class: "cipher-text" }, panel.ciphertext),
    label("Try a key (shift every letter back by...)"), el("div", { class: "shift-control" }, [slider, value]),
    label("Result"), output, out]);
}

function hashLab(panel, run) {
  const input = el("input", { class: "input", maxlength: 300, spellcheck: "false", value: "cyberguard" });
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("fingerprint"), "Hash it"]);
  const history = el("div", { class: "result-box" });
  const out = el("div");
  let previous = null;

  button.addEventListener("click", async () => {
    const { result } = await run({ operation: "sha256", text: input.value, previous_text: previous?.text || "" });
    const rows = [];
    if (previous) {
      const changed = [...result.output].filter((c, i) => c !== previous.hash[i]).length;
      rows.push(el("div", {}, [label(`SHA-256("${previous.text}")`), el("div", { class: "hash-out" }, previous.hash)]));
      rows.push(el("div", {}, [label(`SHA-256("${input.value}")  ·  ${changed} of 64 characters changed`),
        el("div", { class: "hash-out" }, [...result.output].map((c, i) => (c !== previous.hash[i] ? el("b", {}, c) : c)))]));
    } else {
      rows.push(el("div", {}, [label(`SHA-256("${input.value}")`), el("div", { class: "hash-out" }, result.output)]));
      rows.push(el("p", { class: "muted" }, "Now change exactly one character and hash again."));
    }
    mount(history, rows);
    mount(out, result.achieved.length ? verdict("safe", "Avalanche effect: one character changed almost the whole hash.") : []);
    refreshIcons();
    previous = { text: input.value, hash: result.output };
  });
  return el("div", { class: "sandbox-form" }, [el("div", { class: "sandbox-row" }, [input, button]), history, out]);
}

const BUILDERS = {
  sqli_login: sqliLogin,
  xss_comment: xssComment,
  brute_force: bruteForce,
  password_lab: passwordLab,
  crypto_lab: (panel, run) => (panel.mode === "hash" ? hashLab(panel, run) : caesarLab(panel, run)),
  ddos_sim: ddosSim,
  phish_inspector: phishInspector,
  mitm_wifi: mitmWifi,
  firewall_rules: firewallRules,
  ids_tuner: idsTuner,
  cookie_flags: cookieFlags,
  login_flaws: loginFlaws,
  input_rules: inputRules,
  siem_rule: siemRule,
  ir_decisions: irDecisions,
  vuln_priority: vulnPriority,
};

export function createSandbox(panel, run) {
  const build = BUILDERS[panel.sandbox];
  return build ? build(panel, run) : el("p", {}, `Unknown sandbox: ${panel.sandbox}`);
}
