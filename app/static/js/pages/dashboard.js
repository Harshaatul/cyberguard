/**
 * Command Center: load GET /api/dashboard once, then fill each card.
 * Every number shown comes from that response, which the server builds from the database.
 */

import { api } from "../core/api.js";
import { el, formatNumber, icon, mount, timeAgo } from "../core/dom.js";
import { applyProgressBars, refreshIcons } from "../core/ui.js";
import { periodicCard, resetsIn } from "../components/missions.js";

const $ = (selector) => document.querySelector(selector);

function avatarNode(avatar, size = "") {
  return el("span", { class: `avatar avatar--${avatar.key} ${size}`.trim(), title: avatar.name }, icon(avatar.icon));
}

function progressBar(percent, variant = "") {
  return el("div", { class: `progress ${variant}`.trim(), role: "progressbar", "aria-valuemin": 0,
    "aria-valuemax": 100, "aria-valuenow": percent },
  el("div", { class: "progress-fill", dataset: { progress: percent } }));
}

function statTile(label, value, iconName, iconClass, sub) {
  return el("div", { class: "stat" }, [
    el("div", { class: "stat-head" }, [el("span", { class: "stat-label" }, label), icon(iconName, iconClass)]),
    el("span", { class: "stat-value" }, value),
    sub ? el("span", { class: "stat-sub" }, sub) : null,
  ]);
}

function renderPlayer({ player, achievements }) {
  const card = $("#player-card");
  const xpText = player.xp_for_next ? `${player.xp_into_level} / ${player.xp_for_next} XP` : "Max level";
  mount(card, [
    el("div", { class: "player-head" }, [
      avatarNode(player.avatar, "avatar--xl"),
      el("div", { class: "player-id" }, [
        el("div", { class: "player-name" }, player.display_name),
        el("div", { class: "player-tags" }, [
          el("span", { class: "tag tag--lime" }, [icon("shield-check"), player.rank_title]),
          el("span", { class: "tag tag--cyan" }, [icon("trophy"), `#${player.position} of ${player.players}`]),
        ]),
      ]),
      el("div", { class: "hex hex--lg", title: `Level ${player.level}` }, String(player.level)),
    ]),
    el("div", { class: "player-progress" }, [
      el("div", { class: "player-progress-row" }, [
        el("span", { class: "hud-label" }, `Level ${player.level} progress`),
        el("span", { class: "mono muted" }, xpText),
      ]),
      progressBar(player.level_percent, "progress--xp progress--lg"),
      player.next_rank_title
        ? el("p", { class: "player-next" }, ["Next rank: ", el("strong", {}, player.next_rank_title)])
        : null,
    ]),
    el("div", { class: "stat-row" }, [
      statTile("Total XP", formatNumber(player.total_xp), "zap", "icon--xp"),
      statTile("Coins", formatNumber(player.coins), "coins", "icon--coin"),
      statTile("Day streak", String(player.streak), "flame", "icon--flame", `Best: ${player.longest_streak}`),
      statTile("Badges", `${achievements.earned_count}/${achievements.total}`, "award", "icon--badge"),
    ]),
  ]);
}

function renderNextReward({ next_reward: reward, player }) {
  const card = $("#next-reward");
  const badge = reward.badge;
  mount(card, [
    el("span", { class: "eyebrow" }, "Next reward"),
    reward.level
      ? el("div", {}, [
        el("div", { class: "reward-level" }, `Level ${reward.level} · ${reward.rank_title}`),
        el("p", { class: "reward-sub" }, `${formatNumber(reward.xp_needed)} XP to go`),
        progressBar(player.level_percent, "progress--purple"),
      ])
      : el("div", { class: "reward-level" }, "Maximum rank reached"),
    el("div", { class: "reward-divider" }),
    badge
      ? el("div", { class: "next-badge" }, [
        el("div", { class: `badge-hex badge-hex--${badge.rarity} is-locked` }, icon(badge.icon)),
        el("div", {}, [
          el("span", { class: "hud-label" }, "Next badge"),
          el("strong", {}, badge.name),
          el("p", {}, badge.description),
        ]),
      ])
      : el("p", { class: "muted" }, "Every badge earned. Impressive."),
    reward.streak ? el("div", { class: "reward-divider" }) : null,
    reward.streak
      ? el("div", { class: "next-badge" }, [
        el("span", { class: "streak-flame" }, icon("flame")),
        el("div", {}, [
          el("span", { class: "hud-label" }, "Streak bonus"),
          el("strong", {}, `${reward.streak.days}-day streak: +${reward.streak.xp} XP, +${reward.streak.coins} coins`),
          el("p", {}, `Train on ${reward.streak.remaining} more day${reward.streak.remaining === 1 ? "" : "s"} in a row.`),
        ]),
      ])
      : null,
  ]);
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function renderWeeklyChart({ weekly_xp: days }) {
  const total = days.reduce((sum, day) => sum + day.xp, 0);
  $("#week-total").textContent = `${formatNumber(total)} XP this week`;

  // Screen readers get the same data as a table.
  mount($("#weekly-table tbody"), days.map((d) => el("tr", {}, [el("td", {}, d.date), el("td", {}, String(d.xp))])));

  if (!window.Chart) return;
  const today = days.length - 1;
  const textMuted = cssVar("--text-3");
  window.Chart.defaults.font.family = cssVar("--font-body");
  new window.Chart($("#weekly-chart"), {
    type: "bar",
    data: {
      labels: days.map((d, i) => (i === today ? "Today" : d.label)),
      datasets: [{
        label: "XP",
        data: days.map((d) => d.xp),
        backgroundColor: days.map((_, i) => (i === today ? cssVar("--chart-bar-today") : cssVar("--chart-bar"))),
        borderRadius: { topLeft: 4, topRight: 4 },
        borderSkipped: "bottom",
        maxBarThickness: 36,
      }],
    },
    options: {
      maintainAspectRatio: false,
      animation: { duration: 600 },
      plugins: {
        legend: { display: false }, // one series: the card title names it
        tooltip: {
          backgroundColor: cssVar("--surface-2"), borderColor: cssVar("--line-2"), borderWidth: 1,
          titleColor: cssVar("--text-1"), bodyColor: cssVar("--text-2"), displayColors: false,
          callbacks: {
            title: (items) => days[items[0].dataIndex].date,
            label: (item) => `${formatNumber(item.raw)} XP`,
          },
        },
      },
      scales: {
        x: { grid: { display: false }, border: { color: cssVar("--line-2") }, ticks: { color: textMuted, maxRotation: 0 } },
        y: {
          beginAtZero: true, suggestedMax: 100,
          grid: { color: cssVar("--chart-grid") }, border: { display: false },
          ticks: { color: textMuted, precision: 0, maxTicksLimit: 5 },
        },
      },
    },
  });
}

function renderLeaderboard({ leaderboard }) {
  const rows = leaderboard.map((row, index) => {
    const gap = index > 0 && row.position > leaderboard[index - 1].position + 1
      ? el("div", { class: "lb-gap" }, "···") : null;
    return [gap, el("div", { class: `lb-row${row.is_you ? " is-you" : ""}` }, [
      el("span", { class: "lb-pos" }, String(row.position)),
      avatarNode(row.avatar, "avatar--sm"),
      el("span", { class: "lb-name" }, [
        el("strong", {}, row.is_you ? `${row.name} (you)` : row.name),
        el("span", {}, `Level ${row.level}`),
      ]),
      el("span", { class: "lb-xp" }, `${formatNumber(row.xp)} XP`),
    ])];
  }).flat();
  mount($("#leaderboard .leaderboard-body"), [
    el("div", {}, rows),
    el("p", { class: "lb-note" }, "Real registered players only. Weekly and monthly boards arrive in Phase 8."),
  ]);
}

function renderAcademy({ academy }) {
  const track = el("ol", { class: "path-track" }, academy.paths.map((path) => {
    const isNext = academy.continue && path.unlocked && path.percent < 100 && path.written > 0 &&
      academy.paths.find((p) => p.unlocked && p.percent < 100 && p.written > 0) === path;
    const state = path.percent === 100 ? " is-done" : isNext ? " is-next" : !path.unlocked ? " is-locked" : "";
    return el("li", { class: `path-node${state}` }, [
      el("span", { class: "path-dot" }, icon(path.percent === 100 ? "circle-check" : path.unlocked ? path.icon : "lock")),
      el("span", { class: "path-number mono" }, `PATH ${path.number} · ${path.percent}%`),
      el("span", { class: "path-title" }, path.title),
    ]);
  }));
  const cont = academy.continue;
  mount($("#academy-card .academy-body"), [
    track,
    el("div", { class: "academy-continue" }, cont
      ? [el("div", {}, [el("span", { class: "hud-label" }, `Up next · ${cont.course}`), el("strong", {}, cont.title),
        el("span", { class: "muted" }, `${cont.est_minutes} min · ${cont.xp} XP available`)]),
      el("a", { class: "btn btn--primary btn--sm", href: `/academy/lesson/${cont.slug}` }, [cont.status === "in_progress" ? "Continue" : "Start lesson", icon("arrow-right")])]
      : [el("span", { class: "muted" }, `${academy.lessons_completed} lessons completed. New lessons are on the way.`)]),
  ]);
}

function activityKind(reason) {
  if (reason.startsWith("Badge")) return ["award", "activity-icon--badge"];
  if (reason.includes("streak")) return ["flame", "activity-icon--streak"];
  if (reason.startsWith("Lesson") || reason.startsWith("Course")) return ["graduation-cap", ""];
  return ["zap", ""];
}

function renderActivity({ recent_activity: items }) {
  const body = $("#activity .activity-body");
  if (items.length === 0) {
    mount(body, el("div", { class: "empty" }, [icon("history"), "No activity yet. Your XP history will appear here."]));
    return;
  }
  mount(body, el("ul", { class: "list" }, items.map((item) => {
    const [iconName, variant] = activityKind(item.reason);
    return el("li", { class: "list-row" }, [
      el("span", { class: `activity-icon ${variant}`.trim() }, icon(iconName)),
      el("div", { class: "list-main" }, [
        el("div", { class: "list-title" }, item.reason),
        el("div", { class: "list-sub" }, timeAgo(item.at)),
      ]),
      el("div", { class: "amounts" }, [
        item.xp ? el("span", { class: "xp-chip" }, `+${item.xp} XP`) : null,
        item.coins ? el("span", { class: "coin-chip" }, `+${item.coins} coins`) : null,
      ]),
    ]);
  })));
}

function renderAchievements({ achievements }) {
  $("#badge-count").textContent = `${achievements.earned_count} / ${achievements.total}`;
  const percent = Math.round((100 * achievements.earned_count) / Math.max(1, achievements.total));
  mount($("#achievements .achievements-body"), [
    el("div", { class: "achv-progress" }, progressBar(percent, "progress--purple")),
    achievements.recent.length
      ? el("div", { class: "achv-earned" }, achievements.recent.map((badge) =>
        el("div", { class: "achv-chip", title: badge.description }, [
          el("div", { class: `badge-hex badge-hex--${badge.rarity}` }, icon(badge.icon)),
          badge.name,
        ])))
      : el("p", { class: "muted" }, "No badges yet. Finish onboarding to earn your first."),
    el("div", { class: "hud-label achv-next-title" }, "Up next"),
    el("ul", { class: "list achv-next" }, achievements.next.map((badge) => el("li", { class: "list-row" }, [
      el("div", { class: `badge-hex badge-hex--sm badge-hex--${badge.rarity} is-locked` }, icon(badge.icon)),
      el("div", { class: "list-main" }, [
        el("div", { class: "list-title" }, badge.name),
        badge.progress
          ? el("div", { class: "mini-progress" }, [
            progressBar(Math.round((100 * badge.progress.current) / badge.progress.target)),
            el("span", { class: "list-sub" }, `${badge.progress.current}/${badge.progress.target}`),
          ])
          : el("div", { class: "list-sub" }, badge.description),
      ]),
      el("span", { class: "xp-chip" }, `+${badge.xp_reward} XP`),
    ]))),
  ]);
}

async function loadDaily() {
  const body = $("#daily-card .daily-body");
  try {
    const daily = await api("/api/missions/daily");
    $("#daily-resets").textContent = resetsIn(daily.resets);
    mount(body, daily.items.length ? el("div", { class: "periodic-list" }, daily.items.map(periodicCard))
      : el("p", { class: "muted" }, "Nothing left to do today. See you tomorrow."));
    applyProgressBars(body);
  } catch (error) {
    mount(body, el("p", { class: "muted" }, error.message));
  }
  refreshIcons();
}

async function load() {
  loadDaily();
  try {
    const data = await api("/api/dashboard");
    renderPlayer(data);
    renderNextReward(data);
    renderAcademy(data);
    renderWeeklyChart(data);
    renderLeaderboard(data);
    renderActivity(data);
    renderAchievements(data);
    document.querySelectorAll("[aria-busy]").forEach((node) => node.setAttribute("aria-busy", "false"));
    refreshIcons();
    applyProgressBars();
  } catch (error) {
    mount($("#player-card"), el("div", { class: "alert alert--error" }, [icon("circle-alert"), el("span", {}, error.message)]));
    refreshIcons();
  }
}

load();
