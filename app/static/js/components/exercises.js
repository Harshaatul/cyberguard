/**
 * Two exercise components:
 *
 * createSort(panel, submit)     Drag (or click) cards into columns, then Check.
 *                               The server answers which cards are right, never where the wrong ones go.
 * createLogHunt(panel, submit)  Search a log file, click an IP address, Block it.
 *                               The server decides whether that IP is the attacker.
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

// ----------------------------------------------------------------------------- Sort
export function createSort(panel, submit) {
  const placement = {}; // itemId -> bucketId
  let selected = null;
  const cards = {};
  const pool = el("div", { class: "sort-pool", "aria-label": "Cards to place" });
  const feedback = el("span", {}, "Drag each card into a column, or click a card and then a column.");
  const check = el("button", { class: "btn btn--primary btn--sm", type: "button", disabled: true }, [icon("list-checks"), "Check"]);

  function select(id) {
    selected = selected === id ? null : id;
    Object.entries(cards).forEach(([key, node]) => node.classList.toggle("is-selected", key === selected));
  }

  function place(itemId, bucketId, bucketNode) {
    const card = cards[itemId];
    card.classList.remove("is-right", "is-wrong", "is-selected");
    if (bucketId) { placement[itemId] = bucketId; bucketNode.append(card); } else { delete placement[itemId]; pool.append(card); }
    selected = null;
    check.disabled = Object.keys(placement).length !== panel.items.length;
  }

  const bucketNodes = {};
  panel.items.forEach((item) => {
    const card = el("button", { class: "sort-card", type: "button", draggable: "true", dataset: { id: item.id } }, item.text);
    card.addEventListener("click", (event) => {
      event.stopPropagation();
      // A card is already selected and you clicked a card sitting in a column: drop it into that column.
      const home = placement[item.id];
      if (selected && selected !== item.id && home) { place(selected, home, bucketNodes[home]); return; }
      select(item.id);
    });
    card.addEventListener("dragstart", (event) => event.dataTransfer.setData("text/plain", item.id));
    cards[item.id] = card;
    pool.append(card);
  });

  pool.addEventListener("click", () => { if (selected) place(selected, null); });
  pool.addEventListener("dragover", (event) => event.preventDefault());
  pool.addEventListener("drop", (event) => { event.preventDefault(); place(event.dataTransfer.getData("text/plain"), null); });

  const buckets = panel.buckets.map((bucket) => {
    const node = el("div", { class: "sort-bucket", role: "button", tabindex: "0", "aria-label": `Place in ${bucket.label}` },
      el("div", { class: "sort-bucket-title" }, [icon(bucket.icon || "folder"), bucket.label]));
    bucketNodes[bucket.id] = node;
    const drop = () => { if (selected) place(selected, bucket.id, node); };
    node.addEventListener("click", drop);
    node.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); drop(); } });
    node.addEventListener("dragover", (event) => { event.preventDefault(); node.classList.add("is-drop"); });
    node.addEventListener("dragleave", () => node.classList.remove("is-drop"));
    node.addEventListener("drop", (event) => {
      event.preventDefault();
      node.classList.remove("is-drop");
      place(event.dataTransfer.getData("text/plain"), bucket.id, node);
    });
    return node;
  });

  check.addEventListener("click", async () => {
    check.disabled = true;
    try {
      const response = await submit({ ...placement });
      Object.entries(response.items || {}).forEach(([id, ok]) => {
        cards[id].classList.toggle("is-right", ok);
        cards[id].classList.toggle("is-wrong", !ok);
      });
      feedback.textContent = response.feedback;
    } finally {
      check.disabled = false;
    }
  });

  return el("div", {}, [
    panel.prompt ? el("p", { class: "muted" }, panel.prompt) : null,
    pool, el("div", { class: "sort-buckets" }, buckets),
    el("div", { class: "sort-actions" }, [feedback, check]),
  ]);
}

// ----------------------------------------------------------------------------- Log hunt
const IP = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

export function createLogHunt(panel, submit) {
  let selectedIp = null;
  const filter = el("input", { class: "input", placeholder: "Filter lines, e.g. Failed, UNION, onerror, 500", spellcheck: "false" });
  const view = el("div", { class: "log-view", role: "log" });
  const chosen = el("strong", { class: "mono" }, "none");
  const block = el("button", { class: "btn btn--primary btn--sm", type: "button", disabled: true }, [icon("ban"), "Block IP"]);
  const result = el("div");

  const counts = {};
  panel.lines.forEach((line) => (line.match(IP) || []).forEach((ip) => { counts[ip] = (counts[ip] || 0) + 1; }));
  const summary = el("div", { class: "ip-summary" });

  function choose(ip) {
    selectedIp = ip;
    chosen.textContent = ip;
    block.disabled = false;
    view.querySelectorAll(".log-ip").forEach((n) => n.classList.toggle("is-selected", n.textContent === ip));
    summary.querySelectorAll(".ip-chip").forEach((n) => n.classList.toggle("is-selected", n.dataset.ip === ip));
  }

  function lineNode(line, term) {
    const parts = [];
    let last = 0;
    line.replace(IP, (ip, at) => {
      parts.push(line.slice(last, at));
      parts.push(el("button", { class: `log-ip${ip === selectedIp ? " is-selected" : ""}`, type: "button", onclick: () => choose(ip) }, ip));
      last = at + ip.length;
      return ip;
    });
    parts.push(line.slice(last));
    return el("span", { class: `log-line${term ? " is-hit" : ""}` }, parts);
  }

  function render() {
    const term = filter.value.trim().toLowerCase();
    const lines = term ? panel.lines.filter((l) => l.toLowerCase().includes(term)) : panel.lines;
    mount(view, lines.length ? lines.map((l) => lineNode(l, Boolean(term))) : el("span", { class: "log-line" }, "No lines match."));
  }

  mount(summary, Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([ip, n]) =>
    el("button", { class: "ip-chip", type: "button", dataset: { ip }, onclick: () => choose(ip) }, [ip, el("span", {}, `x${n}`)])));
  filter.addEventListener("input", render);
  block.addEventListener("click", async () => {
    block.disabled = true;
    try {
      const response = await submit({ ip: selectedIp });
      mount(result, el("div", { class: `verdict verdict--${response.correct ? "safe" : "neutral"}` },
        [icon(response.correct ? "shield-check" : "info"), el("span", {}, response.feedback)]));
      refreshIcons();
    } finally {
      block.disabled = false;
    }
  });

  render();
  return el("div", {}, [
    el("div", { class: "log-toolbar" }, [icon("terminal"), el("span", { class: "log-file" }, panel.file), filter]),
    view,
    el("div", { class: "result-label log-summary-label" }, "Addresses in this log (click to select)"),
    summary,
    el("div", { class: "block-bar" }, [el("span", {}, ["Selected: ", chosen]), block]),
    result,
  ]);
}
