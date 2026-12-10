/**
 * Website Security Lab: attack the practice site BY HAND in your own browser tab, and watch
 * CyberGuard's detector judge every request you make, live.
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { refreshIcons, toast } from "../core/ui.js";
import { feedRow } from "../components/lab.js";

const root = document.getElementById("website-root");
const feed = el("ol", { class: "feed", "aria-label": "Your requests and the AI's verdicts" });
let lastId = 0;

const EXERCISES = [
  ["Search normally", "/search?q=mouse", "A normal search. The AI should say Normal."],
  ["Tricky but harmless", "/search?q=O'Brien cable", "A quote in a name. Does the AI raise a false alarm?"],
  ["Break the query", "/search?q='", "One quote breaks the shop's SQL: it shows a database error (a hint for attackers)."],
  ["Read the users table", "/search?q=' UNION SELECT username, password FROM users--", "SQL injection that lists every account and password."],
  ["Reflect a script", "/search?q=<script>alert(1)</script>", "The search page escapes it, so nothing runs, but the AI still sees the attempt."],
  ["Post a script", "/comments", "Post a review containing <img src=x onerror=alert(1)>, then reload: stored XSS runs for every visitor."],
  ["Bypass the login", "/login", "Log in with the username  admin'--  and any password."],
  ["Guess passwords", "/login", "Try wrong passwords for admin several times: watch the failed-login count grow until the AI calls it Brute Force."],
];

async function poll() {
  try {
    const events = await api(`/api/lab/manual?after_id=${lastId}`, { background: true });
    if (events.length) {
      lastId = events[events.length - 1].id;
      events.forEach((event) => feed.prepend(feedRow(event, { showTruth: false })));
      while (feed.children.length > 40) feed.lastChild.remove();
      document.getElementById("manual-empty")?.remove();
    }
  } catch { /* the next poll tries again */ }
}

async function load() {
  try {
    const status = await api("/api/lab/status");
    const url = status.target.url;
    mount(root, [
      el("div", { class: "missions-hero" }, [
        el("div", {}, [el("span", { class: "eyebrow" }, "Practice"), el("h1", {}, "Website Security Lab"),
          el("p", { class: "muted" }, "Attack ShopLab by hand, in your own browser tab, the way a penetration tester would. CyberGuard collects every request the shop receives and the AI judges it live below. Nothing leaves this computer.")]),
        el("div", { class: "lab-status" }, [
          el("a", { class: "btn btn--primary", href: url, target: "_blank", rel: "noopener" }, [icon("external-link"), "Open ShopLab"]),
          el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: async () => {
            try { toast((await api("/api/lab/shop/reset", { method: "POST" })).message); } catch (error) { toast(error.message, "error"); }
          } }, [icon("rotate-ccw"), "Reset the shop"]),
        ]),
      ]),
      status.target.error ? el("p", { class: "alert alert--error" }, [icon("circle-alert"), el("span", {}, status.target.error)]) : null,
      el("div", { class: "lab-grid" }, [
        el("section", { class: "card", "aria-label": "Exercises" }, [
          el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon("list-checks"), "Try these"])),
          el("ol", { class: "exercise-list" }, EXERCISES.map(([title, path, text]) => el("li", {}, [
            el("a", { href: url + path, target: "_blank", rel: "noopener" }, title), el("span", { class: "mono" }, path),
            el("p", { class: "muted" }, text)]))),
          el("p", { class: "alert alert--info" }, [icon("info"), el("span", {}, "Only do this to ShopLab. Attacking a website you do not own or have written permission to test is a crime in India (IT Act 2000, sections 43 and 66) and most other countries.")]),
        ]),
        el("section", { class: "card lab-live", "aria-label": "Live monitor" }, [
          el("div", { class: "card-header" }, el("h2", { class: "card-title" }, [icon("activity"), "Live monitor: your requests"])),
          status.detector.model_ready ? null : el("p", { class: "alert alert--warning" }, [icon("triangle-alert"), el("span", {}, "No AI model yet: requests are logged but not judged. Run train-model.bat.")]),
          el("p", { class: "muted", id: "manual-empty" }, "Open ShopLab and click around: your requests appear here within a second or two."),
          feed,
        ]),
      ]),
    ]);
    root.removeAttribute("aria-busy");
    refreshIcons();
    await poll();
    setInterval(poll, 1500);
  } catch (error) {
    mount(root, el("div", { class: "card" }, el("p", {}, error.message)));
  }
}

load();
