/**
 * Sandboxes for the Path 4 attack lessons: DDoS, phishing and Man-in-the-Middle.
 * Each has a matching Python module in app/academy/sandboxes/ that decides the result;
 * the browser only collects choices and draws what the server sends back.
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function verdict(kind, text) {
  const icons = { attack: "siren", safe: "shield-check", neutral: "info" };
  return el("div", { class: `verdict verdict--${kind}` }, [icon(icons[kind]), el("span", {}, text)]);
}

const label = (text) => el("div", { class: "result-label" }, text);
const stat = (name, value) => el("div", { class: "stat" }, [el("span", { class: "stat-label" }, name), el("span", { class: "stat-value" }, value)]);

function mockWindow(address, body, extraClass = "") {
  return el("div", { class: `mock-window ${extraClass}`.trim() }, [
    el("div", { class: "mock-bar" }, [el("span"), el("span"), el("span"), address]), el("div", { class: "mock-body" }, body)]);
}

// ----------------------------------------------------------------------------- DDoS simulator
export function ddosSim(panel, run) {
  const safe = panel.mode === "safe";
  const botnet = el("div", { class: "choice-row", role: "radiogroup", "aria-label": "Botnet size" },
    [50, 500, 5000].map((n) => el("label", { class: "choice" }, [
      el("input", { type: "radio", name: `bots-${panel.mode}`, value: String(n), checked: n === (safe ? 5000 : 500) }),
      el("span", {}, `${n.toLocaleString("en-IN")} bots`)])));
  const defences = safe ? el("div", { class: "choice-col" }, [
    ["block_ip", "Block the busiest IP address"], ["rate_limit", "Limit each IP to 20 requests per second"],
    ["ddos_service", "DDoS protection service (CDN with traffic scrubbing)"],
  ].map(([value, text]) => el("label", { class: "choice" }, [el("input", { type: "checkbox", value }), el("span", {}, text)]))) : null;
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("zap"), "Launch the flood"]);
  const stats = el("div", { class: "counter-row" });
  const bars = el("div", { class: "ddos-bars", "aria-hidden": "true" });
  const out = el("div", { class: "result-box" });

  button.addEventListener("click", async () => {
    button.disabled = true;
    mount(bars, []);
    mount(out, []);
    try {
      const inputs = { bots: Number(botnet.querySelector("input:checked").value) };
      if (safe) inputs.defences = [...defences.querySelectorAll("input:checked")].map((i) => i.value);
      const { result } = await run(inputs);
      const served = stat("Customers served", "...");
      mount(stats, [stat("Attack traffic", `${result.attack_rate.toLocaleString("en-IN")} req/s`),
        stat("Server can answer", `${result.capacity.toLocaleString("en-IN")} req/s`), served]);
      for (const point of result.timeline) {
        const state = point.served >= 95 ? "is-up" : point.served >= 50 ? "is-slow" : "is-down";
        const bar = el("span", { class: `ddos-bar ${state}`, title: `second ${point.t}: ${point.served}% served` });
        bars.append(bar);
        requestAnimationFrame(() => { bar.style.height = `${Math.max(4, point.served)}%`; });
        await wait(45);
      }
      served.querySelector(".stat-value").textContent = `${result.worst_served}% at worst`;
      mount(out, [verdict(result.status === "up" ? "safe" : result.status === "down" ? "attack" : "neutral", result.message),
        ...result.notes.map((note) => el("p", { class: "sandbox-note" }, note))]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    label("Botnet size (each bot sends only 2 requests per second)"), botnet,
    safe ? label("Defences to switch on") : null, defences, el("div", {}, button), stats,
    el("div", { class: "ddos-chart" }, [label("Real customers served, second by second (attack starts at second 5)"), bars]), out]);
}

// ----------------------------------------------------------------------------- Phishing inspector
export function phishInspector(panel, run) {
  const mail = panel.email;
  const flagged = new Set();
  const spots = {};
  const hint = "Hover over the link to see where it really goes.";
  const status = el("div", { class: "phish-status" }, hint);
  const spot = (id, children, extraClass = "") => {
    const node = el("button", { class: `spot ${extraClass}`.trim(), type: "button", "aria-pressed": "false" }, children);
    node.addEventListener("click", () => {
      if (flagged.has(id)) flagged.delete(id); else flagged.add(id);
      node.setAttribute("aria-pressed", String(flagged.has(id)));
      node.classList.toggle("is-flagged", flagged.has(id));
    });
    spots[id] = node;
    return node;
  };
  const link = spot("link", mail.link_text, "spot--link");
  const showUrl = () => { status.textContent = mail.link_href; status.classList.add("is-url"); };
  const hideUrl = () => { status.textContent = hint; status.classList.remove("is-url"); };
  link.addEventListener("mouseenter", showUrl);
  link.addEventListener("focus", showUrl);
  link.addEventListener("mouseleave", hideUrl);
  link.addEventListener("blur", hideUrl);

  const email = mockWindow("Inbox · neha@shop.lab", [
    el("div", { class: "phish-head" }, [
      el("div", {}, [el("strong", {}, "From "), spot("from", `${mail.from_name} <${mail.from_addr}>`)]),
      el("div", {}, [el("strong", {}, "To "), spot("to", mail.to)]),
      el("div", {}, [el("strong", {}, "Date "), spot("date", mail.date)]),
      el("div", { class: "phish-subject" }, spot("subject", mail.subject)),
    ]),
    el("div", {}, spot("greeting", mail.greeting)),
    ...mail.body.map((text) => el("p", {}, text)),
    el("p", {}, link),
    el("div", {}, spot("attachment", [icon("paperclip"), mail.attachment], "spot--file")),
    el("div", { class: "phish-footer" }, spot("footer", mail.footer)),
    status,
  ], "phish-mail");
  const button = el("button", { class: "btn btn--primary", type: "button" }, [icon("flag"), "Report as phishing"]);
  const out = el("div", { class: "result-box" });
  const titles = { found: "Red flag found", missed: "Missed", false_alarm: "False alarm" };
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const { result } = await run({ flags: [...flagged] });
      result.items.forEach((item) => {
        spots[item.id].classList.remove("is-flagged", "is-found", "is-missed", "is-false_alarm", "is-ok");
        spots[item.id].classList.add(`is-${item.state}`);
      });
      mount(out, [verdict(result.achieved.length ? "safe" : "neutral", result.message),
        el("ul", { class: "phish-results" }, result.items.filter((i) => i.state !== "ok").map((item) =>
          el("li", { class: `is-${item.state}` }, [el("strong", {}, `${titles[item.state]}: `), item.why])))]);
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("p", { class: "sandbox-note" }, "Click every part of this email that looks suspicious (click again to unflag), then report it."),
    email, el("div", {}, button), out]);
}

// ----------------------------------------------------------------------------- Man-in-the-Middle Wi-Fi
export function mitmWifi(panel, run) {
  const network = el("select", { class: "input" }, [
    el("option", { value: "twin" }, "Airport_Free_WiFi (open, strong signal)"),
    el("option", { value: "official" }, "Airport_WiFi (the airport's network)")]);
  const scheme = el("select", { class: "input" }, [
    el("option", { value: "http" }, "http://portal.lab/login"), el("option", { value: "https" }, "https://portal.lab/login")]);
  const button = el("button", { class: "mock-button", type: "button" }, "Log in");
  const packets = el("div", { class: "packets", "aria-live": "polite" }, el("p", { class: "sandbox-note" }, "Nothing captured yet."));
  const out = el("div", { class: "result-box" });
  button.addEventListener("click", async () => {
    button.disabled = true;
    mount(packets, []);
    mount(out, []);
    try {
      const { result } = await run({ network: network.value, scheme: scheme.value });
      if (!result.packets.length) packets.append(el("p", { class: "sandbox-note" }, "The attacker is not on this network: nothing to capture."));
      for (const p of result.packets) {
        packets.append(el("div", { class: `packet packet--${p.kind}` }, p.text));
        await wait(180);
      }
      mount(out, verdict(result.captured ? "attack" : "safe", result.message));
      refreshIcons();
    } finally {
      button.disabled = false;
    }
  });
  return el("div", { class: "sandbox-form" }, [
    el("div", { class: "sandbox-row" }, [
      el("label", { class: "field" }, [el("span", { class: "field-label" }, "Wi-Fi network"), network]),
      el("label", { class: "field" }, [el("span", { class: "field-label" }, "Address typed"), scheme])]),
    mockWindow("portal.lab", [el("span", { class: "mock-brand" }, "ShopKart staff portal"),
      el("label", {}, ["Username", el("input", { class: "mock-input", value: "rahul", readonly: true })]),
      el("label", {}, ["Password (practice only)", el("input", { class: "mock-input", type: "password", value: "Monsoon@2024", readonly: true })]),
      button]),
    el("div", { class: "attacker-view" }, [label(panel.mode === "safe"
      ? "Attacker's capture (the portal now uses HTTPS + HSTS)" : "What the attacker's hotspot captures"), packets]),
    out]);
}
