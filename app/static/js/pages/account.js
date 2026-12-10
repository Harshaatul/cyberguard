/** Account page: change password, list open sessions, sign out other sessions. */

import { api } from "../core/api.js";
import { attachStrengthMeter, evaluatePassword } from "../components/password-strength.js";
import { el, icon, mount, timeAgo } from "../core/dom.js";
import { hideAlert, markInvalid, readForm, refreshIcons, setBusy, showAlert, toast } from "../core/ui.js";

const form = document.getElementById("password-form");
const errorBox = document.getElementById("form-error");
const successBox = document.getElementById("form-success");
const username = form.dataset.username;
const newPassword = document.getElementById("new_password");

attachStrengthMeter(newPassword, () => username);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  hideAlert(errorBox);
  hideAlert(successBox);

  const { current_password, new_password, confirm } = readForm(form);
  if (!current_password) return showAlert(errorBox, "Enter your current password.");
  if (!evaluatePassword(new_password, username).valid) {
    markInvalid(form, ["new_password"]);
    return showAlert(errorBox, "Your new password does not meet all the rules yet.");
  }
  if (new_password !== confirm) {
    markInvalid(form, ["confirm"]);
    return showAlert(errorBox, "The two new passwords do not match.");
  }
  markInvalid(form, []);

  const button = form.querySelector("button[type='submit']");
  setBusy(button, true);
  try {
    const result = await api("/api/auth/change-password", {
      method: "POST",
      body: { current_password, new_password },
    });
    form.reset();
    newPassword.dispatchEvent(new Event("input"));
    showAlert(successBox, result.message);
    toast("Password updated");
    document.querySelector(".account-force")?.remove();
    loadSessions();
  } catch (error) {
    if (error.status === 400) markInvalid(form, ["current_password"]);
    showAlert(errorBox, error.message);
  } finally {
    setBusy(button, false);
  }
});

/* ---------- Active sessions ---------- */

const list = document.getElementById("session-list");
const endOthers = document.getElementById("end-others");
const sessionsMsg = document.getElementById("sessions-msg");

function describeAgent(agent) {
  if (!agent) return "Unknown browser";
  const browser = /Edg\//.test(agent) ? "Edge" : /Chrome\//.test(agent) ? "Chrome"
    : /Firefox\//.test(agent) ? "Firefox" : /Safari\//.test(agent) ? "Safari" : "Browser";
  const system = /Windows/.test(agent) ? "Windows" : /Android/.test(agent) ? "Android"
    : /iPhone|iPad/.test(agent) ? "iOS" : /Mac OS/.test(agent) ? "macOS" : /Linux/.test(agent) ? "Linux" : "";
  return system ? `${browser} on ${system}` : browser;
}

async function loadSessions() {
  try {
    const data = await api("/api/auth/sessions");
    mount(list, data.sessions.map((session) => el("li", {}, [
      el("span", { class: "session-agent" }, [
        icon("monitor"), ` ${describeAgent(session.user_agent)} · ${session.ip || "unknown IP"}`,
        session.current ? el("span", { class: "tag tag--green" }, ["This device"]) : "",
      ]),
      el("span", { class: "session-when" }, [`Signed in ${timeAgo(session.created_at)} · active ${timeAgo(session.last_seen_at)}`]),
    ])));
    endOthers.hidden = data.sessions.length < 2;
    refreshIcons();
  } catch (error) {
    mount(list, [el("li", { class: "muted" }, [error.message])]);
  }
}

endOthers.addEventListener("click", async () => {
  setBusy(endOthers, true);
  try {
    const result = await api("/api/auth/sessions/end-others", { method: "POST" });
    showAlert(sessionsMsg, result.message);
    await loadSessions();
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(endOthers, false);
  }
});

loadSessions();
