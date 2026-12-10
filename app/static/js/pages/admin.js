/**
 * Admin Panel (report FR 3.2.1 and FR 3.2.8): health checks and performance, user and role
 * management, configuration and maintenance mode, backup / restore / archiving, audit and
 * application logs, and AI model versions. Every change is recorded in the audit log.
 */

import { api } from "../core/api.js";
import { el, formatNumber, icon, mount, timeAgo } from "../core/dom.js";
import { refreshIcons, setBusy, toast } from "../core/ui.js";
import { pct } from "../components/lab.js";

const root = document.getElementById("admin-root");
const me = Number(root.dataset.me);
const TABS = [
  ["overview", "Overview", "activity"],
  ["users", "Users", "users"],
  ["settings", "Settings", "sliders-horizontal"],
  ["backups", "Backups & data", "database-backup"],
  ["logs", "Logs", "scroll-text"],
  ["models", "AI models", "brain-circuit"],
];
const panel = el("div", { class: "admin-panel", role: "tabpanel", id: "admin-panel" });
const tabButtons = {};
let current = "overview";
let refreshTimer = null;

// ----------------------------------------------------------------------------- helpers
function card(title, iconName, children, extra = {}) {
  return el("section", { class: `card admin-card ${extra.class || ""}`, "aria-label": title }, [
    el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon(iconName), title]), extra.actions || null]),
    ...children]);
}

function bytes(value) {
  if (value === null || value === undefined) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = value;
  let unit = 0;
  while (n >= 1024 && unit < units.length - 1) { n /= 1024; unit += 1; }
  return `${n.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function when(iso) {
  if (!iso) return "-";
  const date = new Date(iso);
  return el("time", { datetime: iso, title: date.toLocaleString() }, timeAgo(iso));
}

function duration(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return h ? `${h} h ${m} min` : `${m} min`;
}

function table(headers, rows, caption) {
  return el("div", { class: "intel-table admin-table" }, el("table", {}, [
    caption ? el("caption", {}, caption) : null,
    el("thead", {}, el("tr", {}, headers.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, rows.length ? rows : el("tr", {}, el("td", { colspan: headers.length, class: "muted" }, "Nothing here yet."))),
  ]));
}

function field(label, control, hint) {
  return el("label", { class: "lab-field" }, [el("span", { class: "field-label" }, label), control, hint ? el("span", { class: "field-hint" }, hint) : null]);
}

function button(label, iconName, onClick, kind = "btn--secondary btn--sm", extra = {}) {
  const b = el("button", { class: `btn ${kind}`, type: "button", ...extra }, [el("span", { class: "spinner" }), icon(iconName), label]);
  b.addEventListener("click", async () => {
    setBusy(b, true);
    try { await onClick(b); } catch (error) { toast(error.message, "error"); } finally { setBusy(b, false); }
  });
  return b;
}

/** A small inline confirmation: type the given word, then press the red button. */
function confirmBox(question, word, actionLabel, onConfirm) {
  const input = el("input", { class: "input", autocomplete: "off", "aria-label": `Type ${word} to confirm` });
  const go = button(actionLabel, "triangle-alert", async () => {
    if (input.value.trim() !== word) { toast(`Type ${word} exactly to confirm.`, "error"); return; }
    await onConfirm(input.value.trim());
  }, "btn--danger btn--sm");
  const cancel = el("button", { class: "btn btn--ghost btn--sm", type: "button" }, "Cancel");
  const box = el("div", { class: "confirm-box", role: "group", "aria-label": question }, [
    el("p", {}, question), el("div", { class: "confirm-row" }, [input, go, cancel])]);
  cancel.addEventListener("click", () => box.remove());
  setTimeout(() => input.focus(), 0);
  return box;
}

function secretBox(title, text, note) {
  const copy = el("button", { class: "btn btn--secondary btn--sm", type: "button" }, [icon("copy"), "Copy"]);
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { toast("Select the text and copy it yourself.", "error"); }
  });
  const close = el("button", { class: "btn btn--ghost btn--sm", type: "button" }, "Done");
  const box = el("div", { class: "alert alert--info secret-box", role: "status" }, [
    icon("key-round"), el("div", {}, [el("strong", {}, title), el("div", { class: "secret-row" }, [el("code", { class: "mono secret" }, text), copy, close]),
      el("p", { class: "muted" }, note)])]);
  close.addEventListener("click", () => box.remove());
  return box;
}

const STATUS_ICON = { ok: ["circle-check", "is-ok"], warn: ["triangle-alert", "is-warn"], fail: ["circle-x", "is-fail"] };

function statusTag(status) {
  const text = { ok: "All good", warn: "Needs a look", fail: "Problem" }[status];
  return el("span", { class: `health-badge is-${status}` }, [icon(STATUS_ICON[status][0]), text]);
}

// ----------------------------------------------------------------------------- overview
function requestsChart(minutes) {
  const width = 600;
  const height = 110;
  const max = Math.max(1, ...minutes.map((m) => m.requests));
  const gap = 4;
  const barWidth = width / minutes.length - gap;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height + 22}`);
  svg.setAttribute("class", "admin-chart");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `Requests per minute over the last ${minutes.length} minutes, highest ${max}`);
  minutes.forEach((minute, i) => {
    const h = Math.max(minute.requests ? 2 : 0, (minute.requests / max) * height);
    const rect = document.createElementNS(svg.namespaceURI, "rect");
    rect.setAttribute("x", (i * (barWidth + gap)).toFixed(1));
    rect.setAttribute("y", (height - h).toFixed(1));
    rect.setAttribute("width", barWidth.toFixed(1));
    rect.setAttribute("height", h.toFixed(1));
    rect.setAttribute("rx", "3");
    rect.setAttribute("class", "admin-bar");
    const title = document.createElementNS(svg.namespaceURI, "title");
    title.textContent = `${minute.minutes_ago === 0 ? "This minute" : `${minute.minutes_ago} min ago`}: ${minute.requests} requests, p95 ${minute.p95_ms} ms`;
    rect.append(title);
    svg.append(rect);
  });
  [["15 min ago", 0, "start"], ["now", width, "end"]].forEach(([label, x, anchor]) => {
    const t = document.createElementNS(svg.namespaceURI, "text");
    t.setAttribute("x", x); t.setAttribute("y", height + 18); t.setAttribute("text-anchor", anchor);
    t.setAttribute("class", "admin-axis");
    t.textContent = label;
    svg.append(t);
  });
  return svg;
}

function stat(label, value, hint) {
  return el("div", { class: "stat" }, [el("span", { class: "stat-label" }, label), el("span", { class: "stat-value" }, value), hint ? el("span", { class: "stat-hint muted" }, hint) : null]);
}

async function loadOverview(background = false) {
  const data = await api("/api/admin/overview", { background });
  if (current !== "overview") return;
  const { health, performance: perf, counts } = data;
  const req = perf.requests;
  const resources = [];
  if (perf.process) {
    resources.push(["CyberGuard memory", `${perf.process.memory_mb} MB`], ["CyberGuard CPU", `${perf.process.cpu_percent}%`],
      ["Threads", perf.process.threads]);
  }
  if (perf.system) {
    resources.push(["Computer CPU", `${perf.system.cpu_percent}% of ${perf.system.cpus} cores`],
      ["Computer memory", `${perf.system.memory_percent}% of ${perf.system.memory_total_gb} GB`]);
  }
  resources.push(["Database size", bytes(perf.database_bytes)], ["Running for", duration(req.uptime_seconds)]);

  mount(panel, [
    el("div", { class: "intel-kpis admin-kpis" }, [
      stat("Users", formatNumber(counts.users), `${counts.admins} active admin${counts.admins === 1 ? "" : "s"}`),
      stat("Online now", formatNumber(counts.online), "logged in and active"),
      stat("Open alerts", formatNumber(counts.open_alerts)),
      stat("Simulations", formatNumber(counts.simulations), "all time"),
      stat("Requests / min", req.per_minute, `last ${req.window_minutes} min`),
    ]),
    el("div", { class: "admin-grid" }, [
      card("System health", "heart-pulse", [
        el("ul", { class: "admin-health" }, health.checks.map((c) => el("li", { class: `is-${c.status}` }, [
          el("span", { class: `health-icon is-${c.status}`, "aria-label": c.status }, icon(STATUS_ICON[c.status][0])),
          el("span", { class: "health-name" }, c.name), el("span", { class: "health-detail" }, c.detail)]))),
        el("p", { class: "muted intel-note" }, ["Checked ", when(health.checked_at), ". Refreshes every 30 seconds while this tab is open."]),
      ], { actions: statusTag(health.status) }),
      card("Performance", "gauge", [
        el("div", { class: "perf-stats" }, [
          stat("Typical (p50)", `${req.p50_ms} ms`), stat("Slow (p95)", `${req.p95_ms} ms`), stat("Slowest (p99)", `${req.p99_ms} ms`),
          stat("Server errors", req.server_errors, `${req.client_errors} refused or not found`)]),
        el("figure", { class: "admin-figure" }, [requestsChart(req.minutes),
          el("figcaption", { class: "muted" }, "Requests per minute (hover a bar for its slowest-5% time).")]),
        el("dl", { class: "admin-facts" }, resources.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))])),
        perf.process ? null : el("p", { class: "muted intel-note" }, "Install psutil (it is in requirements.txt) to see memory and CPU."),
      ]),
    ]),
    card("Slowest pages and API calls", "timer", [
      table(["Route", "Requests", "p95", "Server errors"], req.slowest.map((r) => el("tr", {}, [
        el("td", { class: "mono" }, r.route), el("td", {}, r.count), el("td", {}, `${r.p95_ms} ms`), el("td", {}, r.errors)])),
      "p95: 95 out of 100 requests were faster than this. Counted since the server started, last 15 minutes only."),
    ]),
  ]);
  refreshIcons();
}

// ----------------------------------------------------------------------------- users
const userState = { q: "", role: "", status: "", page: 1 };
const notice = el("div", { class: "admin-notice" });

function userActions(user, row) {
  if (user.id === me) return el("span", { class: "muted" }, "You (use Account & Security)");
  const holder = el("div", { class: "user-actions" });
  const after = (box) => { row.nextElementSibling?.classList.contains("confirm-row-tr") && row.nextElementSibling.remove(); row.after(el("tr", { class: "confirm-row-tr" }, el("td", { colspan: 7 }, box))); };
  holder.append(
    button("Reset password", "key-round", async () => {
      const result = await api(`/api/admin/users/${user.id}/reset-password`, { method: "POST" });
      mount(notice, secretBox(`Temporary password for ${user.username}`, result.temporary_password,
        "Shown only once. Give it to the user in person; they must choose a new password when they log in. Their sessions have been ended."));
      refreshIcons();
      notice.scrollIntoView({ behavior: "smooth", block: "nearest" });
      await loadUsers();
    }),
    button("Log out", "log-out", async () => {
      const result = await api(`/api/admin/users/${user.id}/end-sessions`, { method: "POST" });
      toast(`${result.ended} session${result.ended === 1 ? "" : "s"} ended`);
      await loadUsers();
    }),
    button(user.is_active ? "Deactivate" : "Activate", user.is_active ? "user-x" : "user-check", async () => {
      await api(`/api/admin/users/${user.id}`, { method: "PATCH", body: { is_active: !user.is_active } });
      toast(user.is_active ? `${user.username} can no longer log in` : `${user.username} can log in again`);
      await loadUsers();
    }),
    el("button", { class: "btn btn--ghost btn--sm danger-text", type: "button", onclick: () => {
      after(confirmBox(`Delete ${user.username}? Their progress, XP and reports are deleted. Simulations and alerts stay, without an owner. Type the username to confirm.`,
        user.username, "Delete user", async (confirm) => {
          await api(`/api/admin/users/${user.id}`, { method: "DELETE", body: { confirm } });
          toast(`${user.username} deleted`);
          await loadUsers();
        }));
      refreshIcons();
    } }, [icon("trash-2"), "Delete"]),
  );
  return holder;
}

function roleSelect(user) {
  const select = el("select", { class: "input input--sm", "aria-label": `Role of ${user.username}`, disabled: user.id === me },
    [["trainee", "Trainee"], ["admin", "Admin"]].map(([v, t]) => el("option", { value: v, selected: user.role === v }, t)));
  select.addEventListener("change", async () => {
    try {
      await api(`/api/admin/users/${user.id}`, { method: "PATCH", body: { role: select.value } });
      toast(`${user.username} is now ${select.value === "admin" ? "an administrator" : "a trainee"}. Their sessions were ended so it applies at once.`);
      await loadUsers();
    } catch (error) {
      toast(error.message, "error");
      select.value = user.role;
    }
  });
  return select;
}

function newUserForm() {
  const form = el("form", { class: "admin-form" }, [
    field("Username", el("input", { class: "input", name: "username", required: true, maxlength: 20, autocomplete: "off" })),
    field("Email", el("input", { class: "input", name: "email", type: "email", required: true, maxlength: 254, autocomplete: "off" })),
    field("Role", el("select", { class: "input", name: "role" }, [el("option", { value: "trainee" }, "Trainee"), el("option", { value: "admin" }, "Admin")])),
    el("button", { class: "btn btn--primary", type: "submit" }, [el("span", { class: "spinner" }), icon("user-plus"), "Create"]),
  ]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = form.querySelector("button[type=submit]");
    setBusy(submit, true);
    try {
      const f = form.elements;
      const result = await api("/api/admin/users", { method: "POST", body: { username: f.username.value, email: f.email.value, role: f.role.value } });
      form.reset();
      mount(notice, secretBox(`Account created: ${result.user.username}`, result.temporary_password,
        "This temporary password is shown only once. Give it to the user in person; they must choose their own password when they first log in."));
      refreshIcons();
      await loadUsers();
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setBusy(submit, false);
    }
  });
  return card("Create an account", "user-plus", [form,
    el("p", { class: "muted intel-note" }, "CyberGuard makes a random temporary password. Turn off \"Allow new accounts\" on the Settings tab if only administrators should create accounts.")]);
}

const usersBox = el("div");

async function loadUsers() {
  const params = new URLSearchParams({ q: userState.q, role: userState.role, status: userState.status, page: userState.page });
  const data = await api(`/api/admin/users?${params}`);
  const rows = data.users.map((user) => {
    const row = el("tr", { class: user.is_active ? "" : "is-inactive" });
    row.append(
      el("th", { scope: "row" }, [el("div", {}, user.username), el("div", { class: "muted mono small" }, user.email)]),
      el("td", {}, roleSelect(user)),
      el("td", {}, [
        el("span", { class: `tag ${user.is_active ? "tag--green" : "tag--muted"}` }, user.is_active ? "Active" : "Deactivated"),
        user.must_change_password ? el("span", { class: "tag tag--amber" }, "Temporary password") : null]),
      el("td", {}, user.active_sessions ? `${user.active_sessions} now` : "-"),
      el("td", {}, user.last_login_at ? when(user.last_login_at) : "never"),
      el("td", {}, `Lv ${user.level} · ${formatNumber(user.xp)} XP`),
      el("td", {}, userActions(user, row)),
    );
    return row;
  });
  const pager = el("div", { class: "pager" }, [
    el("span", { class: "muted" }, `${data.total} user${data.total === 1 ? "" : "s"} · page ${data.page} of ${data.pages}`),
    el("button", { class: "btn btn--ghost btn--sm", type: "button", disabled: data.page <= 1, onclick: () => { userState.page -= 1; loadUsers(); } }, "Previous"),
    el("button", { class: "btn btn--ghost btn--sm", type: "button", disabled: data.page >= data.pages, onclick: () => { userState.page += 1; loadUsers(); } }, "Next"),
  ]);
  mount(usersBox, [table(["User", "Role", "Status", "Sessions", "Last login", "Progress", "Actions"], rows), pager]);
  refreshIcons();
}

async function loadUsersTab() {
  const filters = el("form", { class: "alert-filters admin-filters", role: "search" }, [
    field("Search", el("input", { class: "input", name: "q", value: userState.q, placeholder: "username or email" })),
    field("Role", el("select", { class: "input", name: "role" }, [["", "Any"], ["trainee", "Trainee"], ["admin", "Admin"]].map(([v, t]) => el("option", { value: v, selected: userState.role === v }, t)))),
    field("Status", el("select", { class: "input", name: "status" }, [["", "Any"], ["active", "Active"], ["inactive", "Deactivated"], ["temporary_password", "Temporary password"]]
      .map(([v, t]) => el("option", { value: v, selected: userState.status === v }, t)))),
    el("button", { class: "btn btn--secondary", type: "submit" }, [icon("search"), "Search"]),
  ]);
  filters.addEventListener("submit", (event) => {
    event.preventDefault();
    const f = filters.elements;
    Object.assign(userState, { q: f.q.value, role: f.role.value, status: f.status.value, page: 1 });
    loadUsers();
  });
  mount(panel, [notice, newUserForm(), card("Users", "users", [filters, usersBox,
    el("p", { class: "muted intel-note" }, "Safety rules: you cannot change, deactivate or delete your own account here, and CyberGuard always keeps at least one active administrator. Changing a role or deactivating logs that user out.")])]);
  refreshIcons();
  await loadUsers();
}

// ----------------------------------------------------------------------------- settings
async function loadSettings() {
  const data = await api("/api/admin/settings");
  const controls = {};
  const groups = {};
  for (const s of data.editable) {
    let control;
    if (s.kind === "bool") {
      control = el("input", { type: "checkbox", class: "switch", name: s.key, checked: s.value === true, role: "switch" });
    } else if (s.kind === "int") {
      control = el("input", { class: "input", type: "number", name: s.key, value: s.value, min: s.minimum, max: s.maximum, step: 1, required: true });
    } else if (s.kind === "choice") {
      control = el("select", { class: "input", name: s.key }, s.choices.map((c) => el("option", { value: c, selected: s.value === c }, c)));
    } else {
      control = el("input", { class: "input", name: s.key, value: s.value, maxlength: s.max_length, required: true });
    }
    controls[s.key] = { control, kind: s.kind };
    const row = s.kind === "bool"
      ? el("label", { class: "setting setting--switch" }, [control, el("span", {}, [el("strong", {}, s.label), el("span", { class: "field-hint" }, s.help)])])
      : el("label", { class: "setting" }, [el("strong", {}, s.label), control, el("span", { class: "field-hint" }, `${s.help}${s.minimum !== null ? ` (${s.minimum}-${s.maximum}, default ${s.default})` : ""}`)]);
    (groups[s.group] ||= []).push(row);
  }
  const save = el("button", { class: "btn btn--primary", type: "submit" }, [el("span", { class: "spinner" }), icon("save"), "Save settings"]);
  const form = el("form", { class: "settings-form" }, [
    el("div", { class: "settings-groups" }, Object.entries(groups).map(([group, rows]) =>
      el("fieldset", { class: `settings-group ${group === "Access" ? "settings-group--access" : ""}` }, [el("legend", {}, group), ...rows]))),
    el("div", { class: "settings-save" }, [save, el("span", { class: "muted" }, "Every change is recorded in the audit log with its old and new value.")]),
  ]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const values = {};
    for (const [key, { control, kind }] of Object.entries(controls)) {
      values[key] = kind === "bool" ? control.checked : kind === "int" ? Number(control.value) : control.value;
    }
    setBusy(save, true);
    try {
      await api("/api/admin/settings", { method: "PUT", body: { values } });
      toast("Settings saved");
      window.location.reload(); // the maintenance banner and menus follow the new settings
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setBusy(save, false);
    }
  });
  mount(panel, [
    card("Settings", "sliders-horizontal", [form]),
    card("Set in the .env file (read-only here)", "file-lock", [
      table(["Setting", "Value", "Where to change it"], data.read_only.map((r) => el("tr", {}, [
        el("th", { scope: "row" }, r.label), el("td", { class: "mono" }, String(r.value)), el("td", { class: "muted" }, r.where)])),
      "These need a restart, or contain secrets, so they are not editable in the browser. Stop CyberGuard, edit .env, run run.bat again."),
    ]),
  ]);
  refreshIcons();
}

// ----------------------------------------------------------------------------- backups
async function loadBackups() {
  const data = await api("/api/admin/backups");
  const backupRows = data.backups.map((b) => {
    const row = el("tr");
    const actions = el("div", { class: "user-actions" }, [
      el("a", { class: "btn btn--secondary btn--sm", href: `/api/admin/backups/${encodeURIComponent(b.name)}/download`, download: b.name }, [icon("download"), "Download"]),
      el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => {
        row.nextElementSibling?.classList.contains("confirm-row-tr") && row.nextElementSibling.remove();
        row.after(el("tr", { class: "confirm-row-tr" }, el("td", { colspan: 6 }, data.maintenance_mode
          ? confirmBox(`Replace EVERYTHING in the database with this backup from ${new Date(b.created_at).toLocaleString()}? A safety backup of the current data is made first. Type RESTORE to confirm.`,
            "RESTORE", "Restore", async (confirm) => {
              const result = await api(`/api/admin/backups/${encodeURIComponent(b.name)}/restore`, { method: "POST", body: { confirm } });
              toast(`Restored ${formatNumber(result.rows)} rows. Safety copy: ${result.safety_backup}`);
              window.location.href = result.logged_out ? "/login" : "/admin?tab=backups";
            })
          : el("div", { class: "alert alert--warning" }, [icon("construction"), el("span", {}, ["Turn on maintenance mode first, so nobody changes data during the restore. ",
            el("a", { href: "/admin?tab=settings" }, "Open Settings")])]))));
        refreshIcons();
      } }, [icon("history"), "Restore"]),
      el("button", { class: "btn btn--ghost btn--sm danger-text", type: "button", onclick: () => {
        row.nextElementSibling?.classList.contains("confirm-row-tr") && row.nextElementSibling.remove();
        row.after(el("tr", { class: "confirm-row-tr" }, el("td", { colspan: 6 }, confirmBox(`Delete the backup file ${b.name}? Type DELETE to confirm.`, "DELETE", "Delete file", async () => {
          await api(`/api/admin/backups/${encodeURIComponent(b.name)}`, { method: "DELETE" });
          toast("Backup deleted");
          loadBackups();
        }))));
        refreshIcons();
      } }, [icon("trash-2"), "Delete"]),
    ]);
    row.append(
      el("th", { scope: "row" }, [el("div", {}, b.created_at ? new Date(b.created_at).toLocaleString() : b.name), el("div", { class: "muted mono small" }, b.name)]),
      el("td", {}, el("span", { class: `tag ${b.reason === "auto" ? "tag--cyan" : b.reason === "pre-restore" ? "tag--amber" : "tag--muted"}` }, b.reason || "?")),
      el("td", {}, b.made_by || "-"),
      el("td", {}, b.error ? el("span", { class: "danger-text" }, b.error) : `${formatNumber(b.rows)} rows · ${b.database}`),
      el("td", {}, bytes(b.size_bytes)),
      el("td", {}, actions),
    );
    return row;
  });

  const upload = el("input", { type: "file", accept: ".zip,application/zip", class: "sr-only", id: "backup-upload" });
  upload.addEventListener("change", async () => {
    const file = upload.files[0];
    if (!file) return;
    try {
      await api("/api/admin/backups/upload", { method: "POST", raw: file });
      toast("Backup file added");
      loadBackups();
    } catch (error) {
      toast(error.message, "error");
    } finally {
      upload.value = "";
    }
  });

  const archiveRows = data.archives.map((a) => el("tr", {}, [
    el("th", { scope: "row" }, [el("div", {}, a.created_at ? new Date(a.created_at).toLocaleString() : a.name), el("div", { class: "muted mono small" }, a.name)]),
    el("td", {}, `${formatNumber(a.tables.network_data || 0)} requests, ${formatNumber(a.tables.detections || 0)} detections, ${formatNumber(a.tables.audit_logs || 0)} audit entries`),
    el("td", {}, bytes(a.size_bytes)),
    el("td", {}, el("a", { class: "btn btn--secondary btn--sm", href: `/api/admin/archives/${encodeURIComponent(a.name)}/download`, download: a.name }, [icon("download"), "Download"])),
  ]));
  const r = data.retention;

  mount(panel, [
    card("Database backups", "database-backup", [
      el("div", { class: "admin-toolbar" }, [
        button("Back up now", "save", async () => {
          const info = await api("/api/admin/backups", { method: "POST" });
          toast(`Backup made: ${formatNumber(info.rows)} rows, ${bytes(info.size_bytes)}`);
          loadBackups();
        }, "btn--primary"),
        el("label", { class: "btn btn--secondary", for: "backup-upload" }, [icon("upload"), "Add a backup file"]), upload,
        el("span", { class: "muted" }, data.daily_backup
          ? ["Automatic daily backup is on, keeping the newest ", String(data.keep_backups), ". Last one: ", data.last_auto_backup ? when(data.last_auto_backup) : "not yet"]
          : "Automatic daily backup is off (Settings tab)."),
      ]),
      table(["Made", "Kind", "By", "Contents", "Size", ""], backupRows,
        `Saved in the ${data.folder} folder. A backup holds every table, including password hashes: keep copies as private as the database.`),
      el("p", { class: "muted intel-note" }, "Restore needs maintenance mode on and no simulation running. It works across SQLite and MySQL as long as both are at the same database version."),
    ]),
    card("Retention and archiving", "archive", [
      el("div", { class: "tiers" }, [
        el("div", { class: "tier" }, [el("strong", {}, "Hot"), el("span", {}, `The live database: the last ${r.keep_network_days} days of captured requests and ${r.keep_audit_days} days of audit log.`)]),
        el("div", { class: "tier" }, [el("strong", {}, "Warm"), el("span", {}, `Archive files in ${data.archive_folder}: older data, moved out of the database, still readable (JSON lines).`)]),
        el("div", { class: "tier" }, [el("strong", {}, "Cold"), el("span", {}, "Backup and archive files you copy off this computer, e.g. to a USB drive. That step is yours.")]),
      ]),
      el("div", { class: "admin-toolbar" }, [
        button("Archive old data now", "archive", async () => {
          const result = await api("/api/admin/archive", { method: "POST" });
          toast(result.file ? `Archived ${formatNumber(result.network_data)} requests and ${formatNumber(result.audit_logs)} audit entries` : "Nothing old enough to archive");
          loadBackups();
        }),
        el("span", { class: "muted" }, [data.auto_archive ? "Runs automatically once a day. " : "Automatic archiving is off. ",
          "Last run: ", data.last_archive ? when(data.last_archive) : "not yet", `. Notifications older than ${r.keep_notifications_days} days are deleted.`]),
      ]),
      table(["Made", "Contains", "Size", ""], archiveRows),
    ]),
  ]);
  refreshIcons();
}

// ----------------------------------------------------------------------------- logs
const auditState = { action: "", user: "", days: 7, page: 1 };
const auditBox = el("div");
const appLogBox = el("div");
const appState = { level: "INFO", q: "" };

function details(obj) {
  const text = Object.entries(obj || {}).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ");
  return text.length > 160 ? `${text.slice(0, 160)}…` : text;
}

async function loadAudit() {
  const params = new URLSearchParams({ action: auditState.action, user: auditState.user, days: auditState.days, page: auditState.page });
  const data = await api(`/api/admin/logs/audit?${params}`);
  const select = document.getElementById("audit-action");
  if (select && select.options.length <= 1) {
    data.action_groups.forEach((g) => select.append(el("option", { value: `${g}.`, selected: auditState.action === `${g}.` }, g)));
  }
  const rows = data.entries.map((e) => el("tr", {}, [
    el("td", { class: "nowrap" }, new Date(e.time).toLocaleString()),
    el("td", { class: "mono" }, e.action),
    el("td", {}, e.user || "-"),
    el("td", { class: "mono" }, e.ip || "-"),
    el("td", { class: "muted small", title: JSON.stringify(e.details) }, details(e.details)),
  ]));
  const csv = `/api/admin/logs/audit.csv?${new URLSearchParams({ action: auditState.action, user: auditState.user, days: auditState.days })}`;
  mount(auditBox, [table(["Time", "Action", "User", "IP", "Details"], rows), el("div", { class: "pager" }, [
    el("a", { class: "btn btn--ghost btn--sm", href: csv, download: "cyberguard-audit-log.csv" }, [icon("download"), "CSV"]),
    el("span", { class: "muted" }, `${formatNumber(data.total)} entries · page ${data.page} of ${data.pages}`),
    el("button", { class: "btn btn--ghost btn--sm", type: "button", disabled: data.page <= 1, onclick: () => { auditState.page -= 1; loadAudit(); } }, "Previous"),
    el("button", { class: "btn btn--ghost btn--sm", type: "button", disabled: data.page >= data.pages, onclick: () => { auditState.page += 1; loadAudit(); } }, "Next"),
  ])]);
  refreshIcons();
}

async function loadAppLog() {
  const data = await api(`/api/admin/logs/app?${new URLSearchParams({ level: appState.level, q: appState.q, limit: 300 })}`);
  mount(appLogBox, [
    el("p", { class: "muted" }, `${data.file}: ${bytes(data.size_bytes)}${data.rotated_files ? `, plus ${data.rotated_files} older file${data.rotated_files === 1 ? "" : "s"}` : ""}. Showing the newest ${data.entries.length} of ${formatNumber(data.total_matching || 0)} matching entries.`),
    data.entries.length
      ? el("ol", { class: "log-list" }, data.entries.map((e) => el("li", { class: `log-${e.level.toLowerCase()}` }, [
        el("span", { class: "mono log-time" }, e.time), el("span", { class: "log-level" }, e.level), el("span", { class: "mono log-source" }, e.source),
        el("pre", { class: "log-message" }, e.message)])))
      : el("p", { class: "muted" }, "No entries at this level."),
  ]);
}

async function loadLogs() {
  const auditFilters = el("form", { class: "alert-filters admin-filters", role: "search" }, [
    field("Action", el("select", { class: "input", name: "action", id: "audit-action" }, el("option", { value: "" }, "Any"))),
    field("User", el("input", { class: "input", name: "user", value: auditState.user, maxlength: 20, placeholder: "username" })),
    field("Period", el("select", { class: "input", name: "days" }, [[1, "Last 24 hours"], [7, "Last 7 days"], [30, "Last 30 days"], [0, "All"]]
      .map(([v, t]) => el("option", { value: v, selected: auditState.days === v }, t)))),
    el("button", { class: "btn btn--secondary", type: "submit" }, [icon("filter"), "Filter"]),
  ]);
  auditFilters.addEventListener("submit", (event) => {
    event.preventDefault();
    const f = auditFilters.elements;
    Object.assign(auditState, { action: f.action.value, user: f.user.value, days: Number(f.days.value), page: 1 });
    loadAudit();
  });
  const appFilters = el("form", { class: "alert-filters admin-filters", role: "search" }, [
    field("At least", el("select", { class: "input", name: "level" }, ["DEBUG", "INFO", "WARNING", "ERROR"].map((l) => el("option", { value: l, selected: appState.level === l }, l)))),
    field("Containing", el("input", { class: "input", name: "q", value: appState.q, maxlength: 100 })),
    el("button", { class: "btn btn--secondary", type: "submit" }, [icon("filter"), "Show"]),
    el("a", { class: "btn btn--ghost", href: "/api/admin/logs/app/download", download: "cyberguard.log" }, [icon("download"), "Download file"]),
  ]);
  appFilters.addEventListener("submit", (event) => {
    event.preventDefault();
    Object.assign(appState, { level: appFilters.elements.level.value, q: appFilters.elements.q.value });
    loadAppLog();
  });
  mount(panel, [
    card("Audit log", "shield-check", [el("p", { class: "muted" }, "Who did what, and when: logins, password changes, simulations, alert handling and every administrator action."),
      auditFilters, auditBox]),
    card("Application log", "scroll-text", [el("p", { class: "muted" }, "What the CyberGuard server itself reported: start-ups, background jobs, errors. The detail level is a setting. The file rotates at 1 MB and keeps 5 old files."),
      appFilters, appLogBox]),
  ]);
  refreshIcons();
  await Promise.all([loadAudit(), loadAppLog()]);
}

// ----------------------------------------------------------------------------- models
async function loadModels() {
  const data = await api("/api/admin/models");
  const rows = data.versions.map((v) => el("tr", {}, [
    el("th", { scope: "row" }, `v${v.version}`),
    el("td", {}, v.trained_at ? new Date(v.trained_at).toLocaleString() : "-"),
    el("td", {}, pct(v.accuracy)), el("td", {}, pct(v.macro_f1)), el("td", {}, pct(v.hard_detection)),
    el("td", {}, v.is_active ? el("span", { class: "tag tag--green" }, "In use")
      : button("Use this version", "power", async () => {
        await api(`/api/admin/models/${v.version}/activate`, { method: "POST" });
        toast(`Model v${v.version} is now in use`);
        loadModels();
      })),
  ]));
  mount(panel, card("AI model versions", "brain-circuit", [
    table(["Version", "Trained", "Accuracy", "Macro F1", "Hard-test detection"], rows,
      "Scores are on the held-out test set of the training data. Train a new version with train-model.bat; details are on the AI Threat Intelligence page."),
  ]));
  refreshIcons();
}

// ----------------------------------------------------------------------------- tabs
const LOADERS = { overview: loadOverview, users: loadUsersTab, settings: loadSettings, backups: loadBackups, logs: loadLogs, models: loadModels };

async function show(tab) {
  current = tab;
  clearInterval(refreshTimer);
  for (const [key, b] of Object.entries(tabButtons)) {
    b.setAttribute("aria-selected", key === tab ? "true" : "false");
    b.tabIndex = key === tab ? 0 : -1;
  }
  const url = new URL(window.location.href);
  url.searchParams.set("tab", tab);
  history.replaceState(null, "", url);
  mount(panel, el("div", { class: "card skeleton skeleton--block" }));
  try {
    await LOADERS[tab]();
  } catch (error) {
    mount(panel, el("div", { class: "alert alert--error" }, [icon("circle-x"), error.message]));
    refreshIcons();
  }
  if (tab === "overview") {
    refreshTimer = setInterval(() => loadOverview(true).catch(() => {}), 30000);
  }
}

function start() {
  const bar = el("div", { class: "tabs-bar admin-tabs", role: "tablist", "aria-label": "Admin sections" }, TABS.map(([key, label, iconName]) => {
    const b = el("button", { class: "tab-btn", type: "button", role: "tab", "aria-controls": "admin-panel", id: `tab-${key}` }, [icon(iconName), label]);
    b.addEventListener("click", () => show(key));
    tabButtons[key] = b;
    return b;
  }));
  bar.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    const keys = TABS.map(([k]) => k);
    const next = keys[(keys.indexOf(current) + (event.key === "ArrowRight" ? 1 : keys.length - 1)) % keys.length];
    tabButtons[next].focus();
    show(next);
  });
  mount(root, [
    el("div", { class: "missions-hero" }, [el("div", {}, [el("span", { class: "eyebrow" }, "Admin"), el("h1", {}, "Admin Panel"),
      el("p", { class: "muted" }, "Keep CyberGuard healthy: users and roles, settings and maintenance mode, backups, logs and AI model versions. Every change here is recorded in the audit log.")])]),
    bar, panel,
  ]);
  root.removeAttribute("aria-busy");
  refreshIcons();
  const wanted = new URLSearchParams(window.location.search).get("tab");
  show(LOADERS[wanted] ? wanted : "overview");
}

start();
