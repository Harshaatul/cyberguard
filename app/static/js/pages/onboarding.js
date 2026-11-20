/**
 * Onboarding: a three-step wizard. Steps are shown and hidden in the browser;
 * only the final "Enter the Command Center" talks to the server.
 */

import { api } from "../core/api.js";
import { hideAlert, readForm, setBusy, showAlert } from "../core/ui.js";
import { showReward } from "../components/reward-reveal.js";

const form = document.getElementById("onboard-form");
const steps = [...form.querySelectorAll("[data-step]")];
const markers = [...document.querySelectorAll("[data-step-marker]")];
const backButton = document.getElementById("back-btn");
const nextButton = document.getElementById("next-btn");
const finishButton = document.getElementById("finish-btn");
const errorBox = document.getElementById("form-error");
let current = 1;

function showStep(number) {
  current = number;
  steps.forEach((step) => { step.hidden = Number(step.dataset.step) !== number; });
  markers.forEach((marker) => {
    const n = Number(marker.dataset.stepMarker);
    marker.classList.toggle("is-current", n === number);
    marker.classList.toggle("is-done", n < number);
  });
  backButton.hidden = number === 1;
  nextButton.hidden = number === steps.length;
  finishButton.hidden = number !== steps.length;
  window.scrollTo({ top: 0, behavior: "smooth" });
}

nextButton.addEventListener("click", () => showStep(Math.min(current + 1, steps.length)));
backButton.addEventListener("click", () => showStep(Math.max(current - 1, 1)));

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  hideAlert(errorBox);
  const { avatar_key } = readForm(form);

  setBusy(finishButton, true);
  try {
    const result = await api("/api/onboarding/complete", { method: "POST", body: { avatar_key } });
    await showReward(result.reward); // displays what the SERVER awarded
    window.location.href = "/";
  } catch (error) {
    showAlert(errorBox, error.message);
    setBusy(finishButton, false);
  }
});

showStep(1);
