/** Register page: check the form, create the account, then open the Command Center. */

import { api } from "../core/api.js";
import { attachStrengthMeter, evaluatePassword } from "../components/password-strength.js";
import { hideAlert, markInvalid, readForm, setBusy, showAlert } from "../core/ui.js";

const form = document.getElementById("register-form");
const errorBox = document.getElementById("form-error");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");

const refreshMeter = attachStrengthMeter(passwordInput, () => usernameInput.value.trim());
usernameInput.addEventListener("input", refreshMeter);

function validate({ username, email, password, confirm }) {
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    return ["username", "Username must be 3-20 characters: letters, numbers or underscore."];
  }
  if (!/^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(email)) return ["email", "Enter a valid email address."];
  if (!evaluatePassword(password, username).valid) return ["password", "Your password does not meet all the rules yet."];
  if (password !== confirm) return ["confirm", "The two passwords do not match."];
  return null;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  hideAlert(errorBox);

  const values = readForm(form);
  values.username = values.username.trim();
  values.email = values.email.trim();

  const problem = validate(values);
  if (problem) {
    markInvalid(form, [problem[0]]);
    showAlert(errorBox, problem[1]);
    return;
  }
  markInvalid(form, []);

  const button = form.querySelector("button[type='submit']");
  setBusy(button, true);
  try {
    await api("/api/auth/register", {
      method: "POST",
      body: { username: values.username, email: values.email, password: values.password },
    });
    window.location.href = "/onboarding";
  } catch (error) {
    const fields = (error.data?.errors || []).map((e) => e.field).filter(Boolean);
    if (error.status === 409) fields.push(error.message.includes("email") ? "email" : "username");
    markInvalid(form, fields);
    showAlert(errorBox, error.message);
  } finally {
    setBusy(button, false);
  }
});
