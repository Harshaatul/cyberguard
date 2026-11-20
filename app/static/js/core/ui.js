/**
 * ui.js - small reusable UI helpers shared by every page.
 */

/** Turn every <i data-lucide="name"> into an SVG icon. Call again after adding new icons. */
export function refreshIcons() {
  if (window.lucide) window.lucide.createIcons();
}

/** Show a short message in the bottom-right corner. type: "success" | "error" */
export function toast(message, type = "success") {
  const region = document.getElementById("toast-region");
  if (!region) return;
  const item = document.createElement("div");
  item.className = `toast toast--${type}`;
  item.setAttribute("role", type === "error" ? "alert" : "status");
  item.textContent = message; // textContent, never innerHTML, for anything containing data
  region.append(item);
  setTimeout(() => item.remove(), 4500);
}

/** Disable a button and show its spinner while a request is running. */
export function setBusy(button, busy) {
  if (!button) return;
  button.disabled = busy;
  button.classList.toggle("is-busy", busy);
}

/** Show or hide an .alert box. */
export function showAlert(element, message) {
  if (!element) return;
  element.querySelector("span").textContent = message;
  element.hidden = false;
}
export function hideAlert(element) {
  if (element) element.hidden = true;
}

/** Read a form's fields into a plain object: { fieldName: value } */
export function readForm(form) {
  return Object.fromEntries(new FormData(form).entries());
}

/** Mark fields as invalid (red border) based on the server's error list. */
export function markInvalid(form, fieldNames) {
  form.querySelectorAll("[aria-invalid]").forEach((el) => el.removeAttribute("aria-invalid"));
  fieldNames.forEach((name) => {
    const input = form.elements.namedItem(name);
    if (input) input.setAttribute("aria-invalid", "true");
  });
}

/** Buttons with data-toggle-password="inputId" switch that input between hidden and visible. */
export function setupPasswordToggles(root = document) {
  root.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.togglePassword);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.setAttribute("aria-label", show ? "Hide password" : "Show password");
      button.innerHTML = `<i data-lucide="${show ? "eye-off" : "eye"}"></i>`;
      refreshIcons();
    });
  });
}

/** Elements with data-progress="42" get width: 42%. (Inline style="" is blocked by our CSP.) */
export function applyProgressBars(root = document) {
  root.querySelectorAll("[data-progress]").forEach((bar) => {
    const value = Math.max(0, Math.min(100, Number(bar.dataset.progress) || 0));
    requestAnimationFrame(() => { bar.style.width = `${value}%`; });
  });
}

/** <time data-local-time="ISO date"> is rewritten in the visitor's own time zone. */
export function formatLocalTimes(root = document) {
  const formatter = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  root.querySelectorAll("[data-local-time]").forEach((el) => {
    const date = new Date(el.dataset.localTime);
    if (!Number.isNaN(date.getTime())) el.textContent = formatter.format(date);
  });
}
