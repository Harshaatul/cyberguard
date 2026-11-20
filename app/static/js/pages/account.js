/** Account page: change password. */

import { api } from "../core/api.js";
import { attachStrengthMeter, evaluatePassword } from "../components/password-strength.js";
import { hideAlert, markInvalid, readForm, setBusy, showAlert, toast } from "../core/ui.js";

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
  } catch (error) {
    if (error.status === 400) markInvalid(form, ["current_password"]);
    showAlert(errorBox, error.message);
  } finally {
    setBusy(button, false);
  }
});
