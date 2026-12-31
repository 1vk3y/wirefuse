package hitl

import "net/http"

const approvalUIHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WireFuse Approval Console</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #121a2e;
    --panel-2: #18233d;
    --border: #263554;
    --text: #e6edf7;
    --muted: #8fa3c4;
    --accent: #38bdf8;
    --amber: #f59e0b;
    --green: #10b981;
    --green-hover: #059669;
    --red: #ef4444;
    --red-hover: #dc2626;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  header {
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    padding: 16px 24px;
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
    align-items: center;
    justify-content: space-between;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .badge {
    font-family: var(--mono);
    font-size: 11px;
    padding: 3px 8px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--panel-2);
    color: var(--accent);
  }
  .status-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--muted);
    display: inline-block;
  }
  .status-dot.ok { background: var(--green); box-shadow: 0 0 8px var(--green); }
  .status-dot.err { background: var(--red); }
  .auth-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  input[type="password"], input[type="text"] {
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 13px;
    font-family: var(--mono);
  }
  input:focus { outline: 1px solid var(--accent); border-color: var(--accent); }
  button {
    cursor: pointer;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 600;
    color: #fff;
    background: #2563eb;
  }
  button:hover { opacity: 0.92; }
  button.secondary { background: var(--panel-2); border-color: var(--border); color: var(--text); }
  button.approve { background: var(--green); }
  button.approve:hover { background: var(--green-hover); }
  button.deny { background: var(--red); }
  button.deny:hover { background: var(--red-hover); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  main {
    max-width: 960px;
    margin: 24px auto;
    padding: 0 20px 48px;
  }
  .summary-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 16px;
    color: var(--muted);
    font-size: 13px;
  }
  .notice {
    padding: 12px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--panel);
    margin-bottom: 16px;
    font-size: 13px;
    color: var(--muted);
  }
  .notice.error { border-color: var(--red); color: #fecaca; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 4px solid var(--amber);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }
  .card-top {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 12px;
  }
  .amount {
    font-size: 24px;
    font-weight: 700;
    color: #fff;
    font-family: var(--mono);
  }
  .service-pill {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--amber);
    background: rgba(245, 158, 11, 0.12);
    padding: 3px 8px;
    border-radius: 6px;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px 16px;
    margin-bottom: 14px;
    font-size: 13px;
  }
  .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  .val { font-family: var(--mono); word-break: break-all; margin-top: 2px; }
  .intent-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--accent);
    word-break: break-all;
    margin-bottom: 14px;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  .actions input { flex: 1; min-width: 220px; }
  .empty {
    text-align: center;
    padding: 48px 20px;
    background: var(--panel);
    border: 1px dashed var(--border);
    border-radius: 10px;
    color: var(--muted);
  }
  .log {
    margin-top: 28px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
  }
  .log-item { padding: 6px 0; border-bottom: 1px solid rgba(38, 53, 84, 0.5); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="dot" class="status-dot"></span>
    <strong>WireFuse</strong>
    <span class="badge">Per-Intent Single-Use HITL</span>
  </div>
  <div class="auth-bar">
    <input id="tokenInput" type="password" placeholder="Admin Bearer Token" autocomplete="off" size="28">
    <button id="connectBtn" type="button">Connect</button>
    <button id="refreshBtn" class="secondary" type="button">Refresh</button>
  </div>
</header>

<main>
  <div class="summary-bar">
    <span id="statusText">Enter Admin Bearer Token to connect.</span>
    <span id="pollText">Auto-refresh: 2s</span>
  </div>
  <div id="errorBox" class="notice error" style="display:none"></div>
  <div id="ticketList"></div>
  <div id="activityLog" class="log" style="display:none">
    <div class="label" style="margin-bottom:6px">Session Decisions</div>
    <div id="logEntries"></div>
  </div>
</main>

<script>
(function () {
  const tokenInput = document.getElementById("tokenInput");
  const connectBtn = document.getElementById("connectBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const dot = document.getElementById("dot");
  const statusText = document.getElementById("statusText");
  const errorBox = document.getElementById("errorBox");
  const ticketList = document.getElementById("ticketList");
  const activityLog = document.getElementById("activityLog");
  const logEntries = document.getElementById("logEntries");

  let token = sessionStorage.getItem("wirefuse_admin_token") || "";
  if (token) {
    tokenInput.value = token;
  }

  // Incremental DOM registry preserves input focus, cursor position, and
  // in-flight submit states across 2s refreshes (fixes F-P2-07).
  const cardsById = new Map();
  const submittingIds = new Set();
  let emptyEl = null;
  let pollSeq = 0;

  function showError(msg) {
    if (!msg) {
      errorBox.style.display = "none";
      errorBox.textContent = "";
      return;
    }
    errorBox.style.display = "block";
    errorBox.textContent = msg;
  }

  function appendLog(line) {
    activityLog.style.display = "block";
    const row = document.createElement("div");
    row.className = "log-item";
    row.textContent = "[" + new Date().toLocaleTimeString() + "] " + line;
    logEntries.prepend(row);
  }

  function formatRemaining(expiresAt) {
    const ms = new Date(expiresAt).getTime() - Date.now();
    if (isNaN(ms) || ms <= 0) return "expired";
    const sec = Math.floor(ms / 1000);
    const min = Math.floor(sec / 60);
    const rem = sec % 60;
    return min > 0 ? (min + "m " + rem + "s") : (rem + "s");
  }

  function makeField(labelText, valueText) {
    const box = document.createElement("div");
    const l = document.createElement("div");
    l.className = "label";
    l.textContent = labelText;
    const v = document.createElement("div");
    v.className = "val";
    v.textContent = valueText || "-";
    box.appendChild(l);
    box.appendChild(v);
    return box;
  }

  async function decide(ticketId, action, note, approveBtn, denyBtn) {
    submittingIds.add(ticketId);
    approveBtn.disabled = true;
    denyBtn.disabled = true;
    showError("");
    try {
      const resp = await fetch("/v1/approvals/" + encodeURIComponent(ticketId) + "/" + action, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + token
        },
        body: JSON.stringify({ note: note || ("web-ui:" + action) })
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.error || ("HTTP " + resp.status));
      }
      appendLog(action.toUpperCase() + " " + ticketId + " (status=" + (data.status || action) + ")");
      submittingIds.delete(ticketId);
      await loadPending(true);
    } catch (err) {
      submittingIds.delete(ticketId);
      showError("Action failed for " + ticketId + ": " + err.message);
      approveBtn.disabled = false;
      denyBtn.disabled = false;
    }
  }

  function buildCard(tk) {
    const card = document.createElement("div");
    card.className = "card";
    card.dataset.ticketId = tk.id;

    const top = document.createElement("div");
    top.className = "card-top";

    const amt = document.createElement("div");
    amt.className = "amount";
    const amtLabel = tk.amount_display
      ? (tk.currency ? (tk.currency + " " + tk.amount_display) : tk.amount_display)
      : (tk.method + " " + tk.path);
    amt.textContent = amtLabel;

    const svc = document.createElement("span");
    svc.className = "service-pill";
    svc.textContent = tk.service + "  |  TTL " + formatRemaining(tk.expires_at);

    top.appendChild(amt);
    top.appendChild(svc);
    card.appendChild(top);

    const grid = document.createElement("div");
    grid.className = "grid";
    grid.appendChild(makeField("Ticket ID", tk.id));
    if (tk.agent_id) {
      grid.appendChild(makeField("Agent", tk.agent_id));
    }
    grid.appendChild(makeField("Payee", tk.payee || "(none)"));
    grid.appendChild(makeField("Target", tk.method + " " + tk.host + tk.path));
    grid.appendChild(makeField("Reason", tk.reason));
    card.appendChild(grid);

    const intent = document.createElement("div");
    intent.className = "intent-box";
    intent.textContent = "Single-Use Intent Binding: " + tk.intent_hash;
    card.appendChild(intent);

    const actions = document.createElement("div");
    actions.className = "actions";

    const noteInput = document.createElement("input");
    noteInput.type = "text";
    noteInput.placeholder = "Operator audit note (optional, e.g. invoice #42)";
    noteInput.dataset.ticketId = tk.id;

    const approveBtn = document.createElement("button");
    approveBtn.type = "button";
    approveBtn.className = "approve";
    approveBtn.textContent = "Approve (Single-Use)";

    const denyBtn = document.createElement("button");
    denyBtn.type = "button";
    denyBtn.className = "deny";
    denyBtn.textContent = "Deny";

    approveBtn.addEventListener("click", () => decide(tk.id, "approve", noteInput.value, approveBtn, denyBtn));
    denyBtn.addEventListener("click", () => decide(tk.id, "deny", noteInput.value, approveBtn, denyBtn));

    actions.appendChild(noteInput);
    actions.appendChild(approveBtn);
    actions.appendChild(denyBtn);
    card.appendChild(actions);

    return { card, svc, approveBtn, denyBtn };
  }

  function renderTickets(tickets) {
    const list = Array.isArray(tickets) ? tickets.slice() : [];
    list.sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
    const activeIds = new Set(list.map((t) => t.id));

    for (const [id, entry] of cardsById.entries()) {
      if (!activeIds.has(id)) {
        entry.card.remove();
        cardsById.delete(id);
      }
    }

    if (list.length === 0) {
      if (!emptyEl) {
        emptyEl = document.createElement("div");
        emptyEl.className = "empty";
        emptyEl.textContent = "No pending single-use approval tickets.";
        ticketList.appendChild(emptyEl);
      }
      return;
    }
    if (emptyEl) {
      emptyEl.remove();
      emptyEl = null;
    }

    for (const tk of list) {
      let entry = cardsById.get(tk.id);
      if (!entry) {
        entry = buildCard(tk);
        cardsById.set(tk.id, entry);
        ticketList.appendChild(entry.card);
      } else {
        entry.svc.textContent = tk.service + "  |  TTL " + formatRemaining(tk.expires_at);
      }
      const busy = submittingIds.has(tk.id);
      entry.approveBtn.disabled = busy;
      entry.denyBtn.disabled = busy;
    }
  }

  let lastAppliedSeq = 0;
  let pollInFlight = false;
  let pollTimer = null;
  let activeController = null;

  function scheduleNextPoll() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (!token) return;
    pollTimer = setTimeout(() => {
      pollTimer = null;
      loadPending(false);
    }, 2000);
  }

  async function loadPending(force) {
    if (!token) {
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
      dot.className = "status-dot";
      statusText.textContent = "Enter Admin Bearer Token to connect.";
      return;
    }
    // Keep strictly one automatic poll request in flight so slow responses (>2s)
    // are never superseded and dropped by overlapping timers (fixes RC-P2-04).
    if (pollInFlight && !force) {
      return;
    }
    if (force && activeController) {
      try { activeController.abort(); } catch (_) {}
      activeController = null;
    }
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }

    const seq = ++pollSeq;
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    activeController = controller;
    pollInFlight = true;
    try {
      const fetchOpts = { headers: { "Authorization": "Bearer " + token } };
      if (controller) fetchOpts.signal = controller.signal;
      const resp = await fetch("/v1/approvals", fetchOpts);
      if (seq <= lastAppliedSeq) return; // Never overwrite a newer applied snapshot.
      if (resp.status === 401) {
        lastAppliedSeq = seq;
        dot.className = "status-dot err";
        statusText.textContent = "Unauthorized — check Admin Bearer Token.";
        showError("HTTP 401 Unauthorized. Paste the token printed by wirefuse serve.");
        return;
      }
      if (!resp.ok) {
        throw new Error("HTTP " + resp.status);
      }
      const data = await resp.json();
      if (seq <= lastAppliedSeq) return;
      lastAppliedSeq = seq;
      const pending = Array.isArray(data.pending) ? data.pending : [];
      dot.className = "status-dot ok";
      statusText.textContent = "Connected — " + pending.length + " pending ticket(s)";
      showError("");
      renderTickets(pending);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq <= lastAppliedSeq) return;
      dot.className = "status-dot err";
      statusText.textContent = "Disconnected";
      showError("Failed to fetch approvals: " + err.message);
    } finally {
      if (activeController === controller) {
        activeController = null;
        pollInFlight = false;
      }
      scheduleNextPoll();
    }
  }

  connectBtn.addEventListener("click", () => {
    token = tokenInput.value.trim();
    if (token) {
      sessionStorage.setItem("wirefuse_admin_token", token);
    } else {
      sessionStorage.removeItem("wirefuse_admin_token");
    }
    loadPending(true);
  });
  refreshBtn.addEventListener("click", () => loadPending(true));
  tokenInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") connectBtn.click();
  });

  if (token) {
    loadPending(true);
  }
})();
</script>
</body>
</html>
`

func serveApprovalUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(approvalUIHTML))
}
