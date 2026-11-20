/**
 * dom.js - build HTML elements safely.
 *
 *   el("div", { class: "card" }, [ el("h2", {}, "Title"), "some text" ])
 *
 * Text is always inserted with textContent, never innerHTML. So even if a username were
 * "<script>alert(1)</script>", it would be shown as plain text, not run as code.
 * This is the XSS defence you will study in the Academy, used in our own app.
 */

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value === false || value === null || value === undefined) continue;
    if (name === "class") node.className = value;
    else if (name === "dataset") Object.assign(node.dataset, value);
    else if (name.startsWith("on") && typeof value === "function") node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? "" : String(value));
  }
  for (const child of [].concat(children)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** A Lucide icon placeholder; call refreshIcons() after inserting it. */
export function icon(name, extraClass = "") {
  return el("i", { "data-lucide": name, class: extraClass || null });
}

/** Replace everything inside `target` with the given children. */
export function mount(target, children) {
  target.replaceChildren(...[].concat(children).filter(Boolean));
}

/** "3 min ago", "yesterday", "12 Nov" */
export function timeAgo(isoString) {
  const then = new Date(isoString);
  const seconds = Math.round((Date.now() - then.getTime()) / 1000);
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  if (seconds < 60) return "just now";
  if (seconds < 3600) return rtf.format(-Math.round(seconds / 60), "minute");
  if (seconds < 86400) return rtf.format(-Math.round(seconds / 3600), "hour");
  if (seconds < 7 * 86400) return rtf.format(-Math.round(seconds / 86400), "day");
  return then.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

export function formatNumber(value) {
  return new Intl.NumberFormat().format(value);
}
