/**
 * Reward reveal - the "you earned something" moment.
 *
 * It only DISPLAYS a reward the server already gave and returned in its response.
 * It never decides or sends XP itself (blueprint rule: never trust the frontend with rewards).
 *
 *   await showReward(response.reward);   // resolves when the player presses Continue
 */

import { el, icon } from "../core/dom.js";
import { refreshIcons } from "../core/ui.js";

function countUp(node, target, duration = 900) {
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - (1 - t) ** 3;
    node.textContent = `+${Math.round(target * eased)}`;
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

/** Tell the top bar to fetch the player's new level, XP and coins from the server. */
export function announceProgress() {
  window.dispatchEvent(new Event("cg:progress"));
}

export function showReward(reward) {
  return new Promise((resolve) => {
    if (!reward || (reward.xp === 0 && reward.coins === 0 && reward.badges.length === 0)) {
      resolve();
      return;
    }
    announceProgress();

    const xpValue = el("span", { class: "reward-total-value" }, "+0");
    const coinValue = el("span", { class: "reward-total-value" }, "+0");
    const button = el("button", { class: "btn btn--primary btn--block", type: "button" },
      [icon("arrow-right"), "Continue"]);

    const card = el("div", { class: "modal-card", role: "dialog", "aria-modal": "true", "aria-labelledby": "reward-heading" }, [
      el("span", { class: "eyebrow" }, "Reward unlocked"),
      el("h2", { class: "reward-title", id: "reward-heading" }, "Nice work, defender"),
      el("div", { class: "reward-totals" }, [
        el("div", { class: "reward-total reward-total--xp" }, [xpValue, el("span", { class: "hud-label" }, "XP")]),
        el("div", { class: "reward-total reward-total--coins" }, [coinValue, el("span", { class: "hud-label" }, "Coins")]),
      ]),
      reward.badges.length ? el("div", { class: "reward-badges" }, reward.badges.map((badge) =>
        el("div", { class: "reward-badge" }, [
          el("div", { class: `badge-hex badge-hex--${badge.rarity}` }, icon(badge.icon)),
          el("div", {}, [el("strong", {}, `Badge: ${badge.name}`), el("span", {}, badge.description)]),
        ]))) : null,
      reward.leveled_up ? el("p", { class: "reward-levelup" },
        `Level ${reward.level} reached. You are now a ${reward.rank_title}.`) : null,
      button,
    ]);

    const overlay = el("div", { class: "modal" }, card);
    document.body.append(overlay);
    refreshIcons();
    countUp(xpValue, reward.xp);
    countUp(coinValue, reward.coins);
    button.focus();

    const close = () => {
      overlay.remove();
      resolve();
    };
    button.addEventListener("click", close);
    overlay.addEventListener("keydown", (event) => { if (event.key === "Escape") close(); });
  });
}
