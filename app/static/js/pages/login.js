/** Login page: send the form to /api/auth/login and go to the Command Center. */

import { api } from "../core/api.js";
import { hideAlert, readForm, setBusy, showAlert } from "../core/ui.js";

const form = document.getElementById("login-form");
const errorBox = document.getElementById("form-error");

form.addEventListener("submit", async (event) => {
  event.preventDefault(); // stop the browser's normal form submit; we send JSON instead
  hideAlert(errorBox);

  const { login, password } = readForm(form);
  if (!login.trim() || !password) {
    showAlert(errorBox, "Enter your username (or email) and password.");
    return;
  }

  const button = form.querySelector("button[type='submit']");
  setBusy(button, true);
  try {
    await api("/api/auth/login", { method: "POST", body: { login: login.trim(), password } });
    window.location.href = "/";
  } catch (error) {
    showAlert(errorBox, error.message);
    form.elements.namedItem("password").value = "";
    form.elements.namedItem("password").focus();
  } finally {
    setBusy(button, false);
  }
});
