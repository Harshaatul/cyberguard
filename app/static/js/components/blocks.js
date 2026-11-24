/**
 * Lesson content blocks: turns the "blocks" list of a lesson step (from its JSON file)
 * into page elements. Each block type has one small render function.
 *
 * Text supports two tiny formatting marks, written in the JSON as **bold** and `code`.
 * They are converted with textContent-based nodes, never innerHTML, so lesson text
 * can never inject HTML into the page.
 */

import { el, icon } from "../core/dom.js";

/** "Use **bold** and `code`" -> [text, <strong>, text, <code>] */
export function inline(text) {
  const parts = String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g).filter(Boolean);
  return parts.map((part) => {
    if (part.startsWith("**")) return el("strong", {}, part.slice(2, -2));
    if (part.startsWith("`")) return el("code", { class: "inline-code" }, part.slice(1, -1));
    return part;
  });
}

const CALLOUT_ICONS = { tip: "lightbulb", warning: "triangle-alert", real: "globe" };
const FLOW_ARROW = () => el("span", { class: "flow-arrow", "aria-hidden": "true" }, icon("chevron-right"));

function codeBlock({ title, code, highlight = [] }) {
  const pre = el("pre", {}, String(code).split("\n").map((line, i) =>
    highlight.includes(i + 1) ? el("span", { class: "hl" }, line || " ") : `${line}\n`));
  return el("div", { class: "block-code" }, [title ? el("div", { class: "block-code-title" }, title) : null, pre]);
}

const RENDERERS = {
  text: (b) => el("div", { class: "block block-text" },
    String(b.text).split("\n\n").map((para) => el("p", {}, inline(para)))),

  callout: (b) => el("div", { class: `block block-callout block-callout--${b.tone || "tip"}` }, [
    icon(CALLOUT_ICONS[b.tone] || "info"),
    el("div", {}, [el("strong", {}, b.title), el("p", {}, inline(b.text))]),
  ]),

  list: (b) => el(b.ordered ? "ol" : "ul", { class: "block block-list" }, b.items.map((item) => el("li", {}, inline(item)))),

  code: (b) => el("div", { class: "block" }, codeBlock(b)),
  table: (b) => el("div", { class: "block block-table" }, el("table", {}, [
    b.caption ? el("caption", {}, b.caption) : null,
    el("thead", {}, el("tr", {}, b.columns.map((c) => el("th", { scope: "col" }, c)))),
    el("tbody", {}, b.rows.map((row) => el("tr", {}, row.map((cell, i) =>
      el(i === 0 ? "th" : "td", i === 0 ? { scope: "row" } : {}, inline(String(cell))))))),
  ])),

  tabs: (b) => {
    const panes = b.tabs.map((tab) => codeBlock({ code: tab.code }));
    const buttons = b.tabs.map((tab, i) => el("button", {
      class: "tab-btn", type: "button", role: "tab", "aria-selected": i === 0 ? "true" : "false",
      onclick: () => {
        buttons.forEach((btn, j) => btn.setAttribute("aria-selected", String(j === i)));
        panes.forEach((pane, j) => { pane.hidden = j !== i; });
      },
    }, [tab.tone ? el("span", { class: `dot dot--${tab.tone}` }) : null, tab.label]));
    panes.forEach((pane, i) => { pane.hidden = i !== 0; });
    return el("div", { class: "block" }, [el("div", { class: "tabs-bar", role: "tablist" }, buttons), ...panes]);
  },

  flow: (b) => {
    const nodes = [];
    b.nodes.forEach((node, i) => {
      if (i > 0 && node.tone !== "muted" && b.nodes[i - 1].tone !== "muted") nodes.push(FLOW_ARROW());
      nodes.push(node.tone === "muted"
        ? el("div", { class: "flow-node flow-node--muted" }, [icon("arrow-right"), node.label ? el("span", {}, node.label) : null])
        : el("div", { class: `flow-node flow-node--${node.tone || "cyan"}` },
          [el("strong", {}, node.label), node.sub ? el("span", {}, node.sub) : null]));
    });
    return el("div", { class: "block block-flow" }, nodes);
  },

  cards: (b) => el("div", { class: "block block-cards" }, b.items.map((card) =>
    el("div", { class: "info-card" }, [icon(card.icon || "circle"), el("strong", {}, card.title), el("p", {}, inline(card.text))]))),

  reveal: (b) => el("div", { class: "block block-reveal" }, b.items.map((item) => {
    const back = el("span", { class: "reveal-back", hidden: true }, inline(item.back));
    const hint = el("small", {}, "Click to reveal what happens");
    const card = el("button", { class: "reveal-card", type: "button", "aria-expanded": "false" }, [item.front, hint, back]);
    card.addEventListener("click", () => {
      const open = back.hidden;
      back.hidden = !open;
      hint.hidden = open;
      card.classList.toggle("is-open", open);
      card.setAttribute("aria-expanded", String(open));
    });
    return card;
  })),
};

export function renderBlocks(blocks = []) {
  return blocks.map((block) => (RENDERERS[block.type] || RENDERERS.text)(block));
}
