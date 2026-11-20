/**
 * Attack replay player.
 *
 * Plays an attack frame by frame across four linked panes (for example: what the attacker
 * types, the HTTP request, the server code, the database). The pane that changes in a frame
 * is highlighted; frames marked "alert" glow red. When the learner reaches the last frame,
 * onFinished() is called once, which completes the "Watch it" step.
 */

import { el, icon, mount } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

const PANES = ["attacker", "request", "server", "data"];

export function createReplay(panel, { onFinished } = {}) {
  const frames = panel.frames;
  const labels = panel.labels || {};
  let index = 0;
  let timer = null;
  let finished = false;
  let speed = 1;

  const paneNodes = PANES.map((key) => {
    const pre = el("pre");
    const node = el("div", { class: "replay-pane" }, [el("div", { class: "replay-pane-label" }, labels[key] || key), pre]);
    return { key, node, pre };
  });
  const caption = el("p");
  const frameNo = el("span", { class: "frame-no" });
  const dots = frames.map((f) => el("span", { class: f.alert ? "is-alert" : "" }));
  const playButton = el("button", { class: "btn btn--primary btn--sm", type: "button" });
  const prev = el("button", { class: "icon-btn", type: "button", "aria-label": "Previous frame" }, icon("skip-back"));
  const next = el("button", { class: "icon-btn", type: "button", "aria-label": "Next frame" }, icon("skip-forward"));
  const speedButton = el("button", { class: "btn btn--ghost btn--sm", type: "button", title: "Playback speed" }, "1x");

  function setPlayLabel(playing) {
    mount(playButton, [icon(playing ? "pause" : index >= frames.length - 1 ? "rotate-ccw" : "play"),
      playing ? "Pause" : index >= frames.length - 1 ? "Replay" : "Play"]);
    refreshIcons();
  }

  function show(i) {
    index = Math.max(0, Math.min(i, frames.length - 1));
    // Panes keep the latest value written to them, so the story builds up across frames.
    // A frame with "reset": true starts a new scene, clearing what earlier frames wrote.
    const state = {};
    let start = 0;
    for (let k = 0; k <= index; k += 1) if (frames[k].reset) start = k;
    for (let k = start; k <= index; k += 1) {
      PANES.forEach((key) => { if (frames[k][key]) state[key] = frames[k][key]; });
    }
    const frame = frames[index];
    paneNodes.forEach(({ key, node, pre }) => {
      pre.textContent = state[key] || "waiting...";
      node.classList.toggle("is-empty", !state[key]);
      node.classList.toggle("is-focus", frame.focus === key);
      node.classList.toggle("is-alert", Boolean(frame.alert));
    });
    caption.textContent = frame.caption;
    frameNo.textContent = `${index + 1}/${frames.length}`;
    dots.forEach((dot, k) => dot.classList.toggle("is-seen", k <= index));
    if (index === frames.length - 1 && !finished) {
      finished = true;
      if (onFinished) onFinished();
    }
  }

  function stop() {
    clearInterval(timer);
    timer = null;
    setPlayLabel(false);
  }

  function play() {
    if (index >= frames.length - 1) show(0);
    setPlayLabel(true);
    timer = setInterval(() => {
      if (index >= frames.length - 1) return stop();
      show(index + 1);
      if (index >= frames.length - 1) stop();
    }, 2600 / speed);
  }

  playButton.addEventListener("click", () => (timer ? stop() : play()));
  prev.addEventListener("click", () => { stop(); show(index - 1); });
  next.addEventListener("click", () => { stop(); show(index + 1); });
  speedButton.addEventListener("click", () => {
    speed = speed === 1 ? 2 : speed === 2 ? 0.5 : 1;
    speedButton.textContent = `${speed}x`;
    if (timer) { stop(); play(); }
  });

  const root = el("div", { class: "replay" }, [
    el("div", { class: "replay-grid" }, paneNodes.map((p) => p.node)),
    el("div", { class: "replay-caption", "aria-live": "polite" }, [frameNo, caption]),
    el("div", { class: "replay-controls" }, [prev, playButton, next, el("div", { class: "replay-progress" }, dots), speedButton]),
  ]);
  show(0);
  setPlayLabel(false);
  return { root, destroy: stop };
}
