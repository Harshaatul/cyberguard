/**
 * The CyberGuard Terminal, in plain JavaScript (no terminal library).
 *
 *   const term = createTerminal({ url: "/ws/terminal", onResult: (reply) => { ... } });
 *   page.append(term.root);
 *
 * It opens a WebSocket to the server and sends each command line as one message:
 *   {"type": "exec", "id": 3, "line": "ls -la"}
 * The server runs it in the simulated machine and answers with the output. This file only
 * DRAWS: it never decides whether a challenge is solved or what reward is paid.
 *
 * Keys: Enter runs, Up/Down browse history, Tab completes names, Ctrl+L clears the screen,
 * Ctrl+C abandons the line you are typing.
 *
 * Output can contain colour codes ("ANSI escape codes", like a real terminal). parseAnsi()
 * turns them into <span class="ansi-fg-34"> elements using textContent only, so nothing the
 * server or a file contains can ever become HTML.
 */

import { el, icon } from "../core/dom.js";
import { refreshIcons, toast } from "../core/ui.js";

const MAX_LINES = 4000;          // scrollback kept on screen
const RETRY_DELAYS = [1000, 2000, 4000, 8000];
const CONTROL_CHARS = /[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]/g;

/** "\x1b[01;34mnotes\x1b[0m" -> [<span class="ansi-b ansi-fg-34">notes</span>] */
export function parseAnsi(text) {
  const nodes = [];
  const state = { bold: false, dim: false, fg: null };
  const parts = String(text).replace(/\r/g, "").split(/\x1b\[([0-9;]*)m/);
  parts.forEach((part, index) => {
    if (index % 2 === 1) {
      (part === "" ? ["0"] : part.split(";")).forEach((code) => {
        const n = Number(code);
        if (n === 0) Object.assign(state, { bold: false, dim: false, fg: null });
        else if (n === 1) state.bold = true;
        else if (n === 2) state.dim = true;
        else if (n === 22) Object.assign(state, { bold: false, dim: false });
        else if (n === 39) state.fg = null;
        else if ((n >= 30 && n <= 37) || (n >= 90 && n <= 97)) state.fg = n;
      });
      return;
    }
    const clean = part.replace(CONTROL_CHARS, "");
    if (!clean) return;
    const classes = [state.bold && "ansi-b", state.dim && "ansi-d", state.fg && `ansi-fg-${state.fg}`].filter(Boolean);
    nodes.push(classes.length ? el("span", { class: classes.join(" ") }, clean) : document.createTextNode(clean));
  });
  return nodes;
}

function commonPrefix(words) {
  if (!words.length) return "";
  let prefix = words[0];
  for (const word of words) while (!word.startsWith(prefix)) prefix = prefix.slice(0, -1);
  return prefix;
}

export function createTerminal({ url, title = "CyberGuard Terminal", onResult = () => {}, onReady = () => {}, compact = false }) {
  const promptUser = el("span", { class: "term-p-user" }, "trainee@analyst-ws");
  const promptPath = el("span", { class: "term-p-path" }, "~");
  const prompt = el("span", { class: "term-prompt", "aria-hidden": "true" }, [promptUser, ":", promptPath, "$ "]);
  const input = el("input", {
    class: "term-input", type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false",
    "aria-label": "Type a command and press Enter", enterkeyhint: "send", maxlength: "512",
  });
  const inputRow = el("form", { class: "term-input-row" }, [prompt, input]);
  const scroll = el("div", { class: "term-lines", role: "log", "aria-live": "polite", "aria-relevant": "additions" });
  const screen = el("div", { class: "term-screen" }, [scroll, inputRow]);

  const statusLabel = el("span", { class: "term-status-label" }, "Connecting");
  const status = el("span", { class: "term-status", "data-state": "connecting" }, [el("span", { class: "term-dot" }), statusLabel]);
  const retryButton = el("button", { class: "btn btn--secondary btn--sm", type: "button", hidden: true }, [icon("refresh-cw"), "Reconnect"]);
  const copyButton = el("button", { class: "icon-btn", type: "button", title: "Copy everything on screen", "aria-label": "Copy terminal text" }, icon("copy"));
  const clearButton = el("button", { class: "icon-btn", type: "button", title: "Clear the screen (Ctrl+L)", "aria-label": "Clear the screen" }, icon("eraser"));
  const titleText = el("span", { class: "term-title-text" }, title);
  const bar = el("div", { class: "term-bar" }, [
    el("span", { class: "term-title" }, [icon("terminal-square"), titleText]),
    el("div", { class: "term-actions" }, [status, retryButton, copyButton, clearButton]),
  ]);
  const root = el("div", { class: `term${compact ? " term--compact" : ""}` }, [bar, screen]);

  let socket = null;
  let nextId = 1;
  let busy = false;
  let closedByUs = false;
  let attempts = 0;
  let greeted = false;
  let history = [];
  let historyIndex = 0;
  let draft = "";
  const pending = new Map(); // message id -> callback

  // ------------------------------------------------------------------ drawing

  function trim() {
    while (scroll.childElementCount > MAX_LINES) scroll.firstElementChild.remove();
  }

  function stickToBottom() {
    screen.scrollTop = screen.scrollHeight;
  }

  function print(text, extraClass = "") {
    if (!text) return;
    scroll.append(el("div", { class: `term-out ${extraClass}`.trim() }, parseAnsi(text)));
    trim();
    stickToBottom();
  }

  function echo(line, suffix = "") {
    scroll.append(el("div", { class: "term-echo" }, [prompt.cloneNode(true), el("span", { class: "term-cmd" }, line), suffix]));
    trim();
    stickToBottom();
  }

  function setPrompt(p) {
    if (!p) return;
    promptUser.textContent = `${p.user}@${p.host}`;
    promptPath.textContent = p.cwd;
  }

  function setStatus(state, label) {
    status.dataset.state = state;
    statusLabel.textContent = label;
    root.dataset.state = state;
  }

  function setBusy(value) {
    busy = value;
    inputRow.classList.toggle("is-busy", value);
  }

  function clearScreen() {
    scroll.replaceChildren();
  }

  // ------------------------------------------------------------------ connection

  function connect() {
    closedByUs = false;
    setStatus("connecting", attempts ? "Reconnecting" : "Connecting");
    retryButton.hidden = true;
    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    socket = new WebSocket(`${scheme}://${window.location.host}${url}`);
    socket.addEventListener("message", (event) => {
      let message;
      try { message = JSON.parse(event.data); } catch { return; }
      handle(message);
    });
    socket.addEventListener("close", (event) => {
      setBusy(false);
      pending.clear();
      if (closedByUs) return;
      if (event.code === 4401) {
        setStatus("offline", "Logged out");
        toast("Your session ended. Please log in again.", "error");
        setTimeout(() => { window.location.href = "/login"; }, 1500);
        return;
      }
      if (event.code === 4403 || event.code === 1008) {
        setStatus("offline", "Closed");
        return;
      }
      if (attempts < RETRY_DELAYS.length) {
        setStatus("connecting", "Reconnecting");
        setTimeout(connect, RETRY_DELAYS[attempts]);
        attempts += 1;
      } else {
        setStatus("offline", "Offline");
        retryButton.hidden = false;
        print("Connection lost. Is the CyberGuard server still running? Press Reconnect to try again.", "term-note");
      }
    });
  }

  function handle(message) {
    if (message.type === "ready") {
      attempts = 0;
      setStatus("online", "Connected");
      setPrompt(message.prompt);
      titleText.textContent = `${title} · ${message.machine.hostname}`;
      history = message.history || [];
      historyIndex = history.length;
      if (!greeted) {
        print(message.motd, "term-motd");
        greeted = true;
      } else {
        print("[reconnected]", "term-note");
      }
      onReady(message);
      return;
    }
    if (message.type === "error") {
      print(message.message, "term-error");
      if (message.fatal) closedByUs = true;
    }
    const callback = pending.get(message.id);
    if (callback) {
      pending.delete(message.id);
      callback(message);
    }
  }

  function send(payload) {
    if (!socket || socket.readyState !== WebSocket.OPEN) return null;
    const id = nextId++;
    return new Promise((resolve) => {
      pending.set(id, resolve);
      socket.send(JSON.stringify({ ...payload, id }));
    });
  }

  // ------------------------------------------------------------------ running commands

  async function run(line) {
    if (busy) return;
    const reply = send({ type: "exec", line });
    if (!reply) {
      print("Not connected yet. Wait a moment, then try again.", "term-note");
      return;
    }
    echo(line);
    if (line.trim()) {
      if (history[history.length - 1] !== line) history.push(line);
      historyIndex = history.length;
    }
    setBusy(true);
    const message = await reply;
    setBusy(false);
    if (message.type === "result") {
      if (message.clear) clearScreen();
      print(message.output, message.exit_code === 0 ? "" : "is-failed");
      setPrompt(message.prompt);
      if (message.reset) print("Machine restored to its original state.", "term-note");
      onResult(message);
    }
    input.focus({ preventScroll: true });
  }

  async function complete() {
    const line = input.value;
    const reply = send({ type: "complete", line });
    if (!reply) return;
    const message = await reply;
    if (message.type !== "completion" || input.value !== line) return;
    const { start, token, matches, kind } = message;
    if (!matches.length) return;
    const replaceWith = (text) => {
      input.value = line.slice(0, start) + text;
      input.setSelectionRange(input.value.length, input.value.length);
    };
    if (matches.length === 1) {
      const only = matches[0];
      replaceWith(only + (kind === "command" || !only.endsWith("/") ? " " : ""));
      return;
    }
    const prefix = commonPrefix(matches);
    if (prefix.length > token.length) {
      replaceWith(prefix);
      return;
    }
    echo(line);
    print(matches.map((m) => m.replace(/^.*\/(?=.)/, "")).join("  "));
  }

  // ------------------------------------------------------------------ keyboard

  inputRow.addEventListener("submit", (event) => {
    event.preventDefault();
    const line = input.value;
    input.value = "";
    draft = "";
    run(line);
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Tab") {
      event.preventDefault();
      if (!busy) complete();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      if (historyIndex === history.length) draft = input.value;
      if (historyIndex > 0) {
        historyIndex -= 1;
        input.value = history[historyIndex];
      }
      requestAnimationFrame(() => input.setSelectionRange(input.value.length, input.value.length));
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      if (historyIndex < history.length) {
        historyIndex += 1;
        input.value = historyIndex === history.length ? draft : history[historyIndex];
      }
    } else if (event.ctrlKey && (event.key === "l" || event.key === "L")) {
      event.preventDefault();
      clearScreen();
    } else if (event.ctrlKey && (event.key === "c" || event.key === "C")) {
      if (input.selectionStart !== input.selectionEnd) return; // text is selected: let Ctrl+C copy it
      event.preventDefault();
      echo(input.value, el("span", { class: "term-ctrl" }, "^C"));
      input.value = "";
      historyIndex = history.length;
    }
  });

  // Clicking anywhere in the terminal focuses the input, unless the user is selecting text.
  screen.addEventListener("mouseup", () => {
    if (!window.getSelection().toString()) input.focus({ preventScroll: true });
  });

  copyButton.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(scroll.innerText);
      toast("Terminal text copied.");
    } catch {
      toast("Your browser blocked copying. Select the text and press Ctrl+C instead.", "error");
    }
  });
  clearButton.addEventListener("click", () => { clearScreen(); input.focus(); });
  retryButton.addEventListener("click", () => { attempts = 0; connect(); });

  connect();
  refreshIcons();

  return {
    root,
    focus: () => input.focus({ preventScroll: true }),
    /** Put text in the input line (for example "man grep") without running it. */
    insert(text) {
      input.value = text;
      input.focus();
      input.setSelectionRange(text.length, text.length);
    },
    run,
    destroy() {
      closedByUs = true;
      if (socket) socket.close(1000);
    },
  };
}
