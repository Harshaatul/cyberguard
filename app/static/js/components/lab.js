/**
 * Shared pieces of the Attack Lab pages: class names and colours, verdict tags, and one row of
 * the request feed. Every value from the practice site's log is shown with textContent (dom.js),
 * so an XSS payload in the feed is displayed as text, never run.
 */

import { el } from "../core/dom.js";

export const CLASS_NAMES = {
  normal: "Normal", sqli: "SQL Injection", xss: "XSS", brute_force: "Brute Force", ddos: "DDoS",
  unknown: "Unknown anomaly", "not judged": "Not judged", "?": "Unlabelled",
};

// Fixed colour per class (identity, never by rank), read from the design tokens.
export const CLASS_COLOURS = {
  normal: "--text-3", sqli: "--cyan-400", xss: "--purple-400", brute_force: "--amber-400", ddos: "--red-400",
  unknown: "--lime-400", "not judged": "--line-2",
};

export function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

export function verdictTag(detection) {
  if (!detection) return el("span", { class: "verdict is-none" }, "not judged");
  return el("span", { class: `verdict is-${detection.label}`, title: `confidence ${(detection.confidence * 100).toFixed(1)}%` },
    `${CLASS_NAMES[detection.label] || detection.label} · ${detection.risk_score}`);
}

export function feedRow(event, { showTruth = true } = {}) {
  const time = new Date(event.ts).toLocaleTimeString([], { hour12: false });
  const statusClass = event.status >= 500 ? "is-5xx" : event.status >= 400 ? "is-4xx" : "is-2xx";
  return el("li", { class: "feed-row", dataset: { id: String(event.id) } }, [
    el("span", { class: "feed-time mono" }, time),
    el("span", { class: "feed-ip mono" }, event.client_ip),
    el("span", { class: "feed-req mono", title: event.payload }, [
      el("b", {}, `${event.method} ${event.path}`), event.payload ? ` ${event.payload}` : ""]),
    el("span", { class: `feed-status mono ${statusClass}` }, String(event.status)),
    showTruth ? el("span", { class: "feed-truth" }, CLASS_NAMES[event.true_label] || "") : null,
    verdictTag(event.detection),
  ]);
}

export function pct(x, digits = 1) {
  return x === null || x === undefined ? "–" : `${(x * 100).toFixed(digits)}%`;
}
