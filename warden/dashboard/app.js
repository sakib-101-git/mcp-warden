// MCP Warden dashboard. Plain JS, no framework, no build step.
//
// Everything shown here can contain text an attacker wrote (a tool name, a
// reason quoting a matched snippet, a diff of a poisoned description), so the
// page never uses innerHTML with data: every value goes in via textContent.
"use strict";

const state = {
  filter: "all",
  token: sessionStorage.getItem("wardenToken") || "",
  writeEnabled: true,
  stream: null,
  refreshTimer: null,
  pollTimer: null,
  locked: false, // the API answered 401: wait for a token, open no stream
};

const $ = (sel) => document.querySelector(sel);

function el(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
  if (opts.title) node.title = opts.title;
  for (const c of children) if (c) node.appendChild(c);
  return node;
}

function fmtTime(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay ? d.toLocaleTimeString() : d.toLocaleString();
}

function ago(ts) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

const LABELS = {
  allowed: "allowed",
  blocked: "blocked",
  integrity_block: "integrity block",
  pending: "pending",
  injection_flag: "injection",
  pii_flag: "secret / PII",
  sampling_flag: "anomaly",
};
const GROUPS = {
  allowed: ["allowed"],
  blocked: ["blocked", "integrity_block"],
  flagged: ["injection_flag", "pii_flag", "sampling_flag"],
};

function badge(verdict) {
  return el("span", { className: `badge v-${verdict}`, text: LABELS[verdict] || verdict });
}

// ---- HTTP ------------------------------------------------------------------

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  if (opts.method === "POST") headers["X-Warden-Request"] = "1";
  const resp = await fetch(path, { method: opts.method || "GET", headers, cache: "no-store" });
  if (resp.status === 401) {
    showAuth();
    throw new Error("unauthorized");
  }
  if (opts.raw) return resp;
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok && !opts.allowError) throw Object.assign(new Error(body.error || resp.statusText), { body });
  return body;
}

function showAuth() {
  const tried = Boolean(state.token);
  state.locked = true;
  if (state.stream) { state.stream.close(); state.stream = null; }
  $("#auth").classList.remove("hidden");
  // A token that was entered (or saved from earlier) and still got a 401 is wrong.
  $("#auth-err").classList.toggle("hidden", !tried);
  if (!tried) $("#token").focus();
  setConn("down", "Locked");
}

$("#auth-form").addEventListener("submit", (e) => {
  e.preventDefault();
  state.token = $("#token").value.trim();
  if (state.token) sessionStorage.setItem("wardenToken", state.token);
  else sessionStorage.removeItem("wardenToken");
  state.locked = false;
  $("#auth").classList.add("hidden");
  $("#auth-err").classList.add("hidden");
  setConn("", "Connecting…");
  start();
});

// ---- connection status -------------------------------------------------------

function setConn(kind, label) {
  const c = $("#conn");
  c.classList.remove("live", "down");
  if (kind) c.classList.add(kind);
  c.querySelector(".conn-label").textContent = label;
}

// ---- KPIs, chart, top tools --------------------------------------------------

async function loadAnalytics() {
  const a = await api("/api/analytics");
  for (const [k, v] of Object.entries(a.kpis)) {
    const n = document.querySelector(`[data-kpi="${k}"]`);
    if (n) n.textContent = v;
  }
  const bars = $("#bars");
  bars.replaceChildren();
  const max = Math.max(1, ...a.last7days);
  const now = new Date();
  a.last7days.forEach((n, i) => {
    const day = new Date(now.getTime() - (6 - i) * 86400000);
    const fill = el("div", { className: "bar-fill", title: `${n} call(s)` });
    fill.style.height = `${Math.round((n / max) * 100)}%`;
    bars.appendChild(el("div", { className: "bar" },
      el("span", { className: "bar-n", text: n }), fill,
      el("span", { className: "bar-d", text: day.toLocaleDateString(undefined, { weekday: "short" }) })));
  });
  const top = $("#top-tools");
  top.replaceChildren();
  if (!a.top_tools.length) top.appendChild(el("li", { text: "No calls yet." }));
  for (const t of a.top_tools) {
    top.appendChild(el("li", {}, el("span", { className: "mono", text: t.name }), el("span", { text: t.count })));
  }
}

// ---- servers -------------------------------------------------------------------

async function loadServers() {
  const list = await api("/api/servers");
  const ul = $("#servers");
  ul.replaceChildren();
  for (const s of list) {
    const status = el("span", { className: `badge s-${s.status}`, text: s.status });
    const tools = `${s.tools} pinned tool${s.tools === 1 ? "" : "s"}` +
      (s.quarantined ? `, ${s.quarantined} changed` : "");
    ul.appendChild(el("li", {},
      el("div", { className: "srv-top" }, el("span", { className: "srv-name", text: s.name }), status),
      el("div", { className: "srv-ep mono", text: s.endpoint }),
      el("div", { className: "srv-ep", text: tools })));
  }
}

// ---- live traffic ----------------------------------------------------------------

function trafficRow(r, fresh) {
  const tr = el("tr", { className: fresh ? "fresh" : "" },
    el("td", { className: "when", text: fmtTime(r.ts) }),
    el("td", { text: r.agent || "" }),
    el("td", { className: "mono", text: r.server ? `${r.server}/${r.tool}` : r.tool }),
    el("td", {}, badge(r.verdict)),
    el("td", { className: "reason", text: r.reason || "" }),
    el("td", { className: "num", text: r.latency_ms ?? "" }));
  tr.dataset.verdict = r.verdict;
  return tr;
}

function passesFilter(verdict) {
  return state.filter === "all" || (GROUPS[state.filter] || []).includes(verdict);
}

async function loadTraffic() {
  const rows = await api(`/api/traffic?limit=150&filter=${encodeURIComponent(state.filter)}`);
  const body = $("#traffic-body");
  body.replaceChildren(...rows.map((r) => trafficRow(r, false)));
  $("#traffic-empty").classList.toggle("hidden", rows.length > 0);
}

function pushTraffic(r) {
  if (!passesFilter(r.verdict)) return;
  const body = $("#traffic-body");
  body.prepend(trafficRow(r, true));
  while (body.children.length > 150) body.lastChild.remove();
  $("#traffic-empty").classList.add("hidden");
}

for (const chip of document.querySelectorAll(".chip")) {
  chip.addEventListener("click", () => {
    document.querySelectorAll(".chip").forEach((c) => c.classList.toggle("active", c === chip));
    state.filter = chip.dataset.filter;
    loadTraffic().catch(console.error);
  });
}

// ---- pending approvals -----------------------------------------------------------

async function loadPending() {
  const items = await api("/api/pending");
  const ul = $("#pending-list");
  ul.replaceChildren();
  for (const p of items) {
    const node = $("#tpl-pending").content.firstElementChild.cloneNode(true);
    node.querySelector(".what").textContent = p.what_will_happen || `${p.server}/${p.tool}`;
    node.querySelector(".meta").textContent =
      `${p.agent} wants ${p.server}/${p.tool} · ${p.created ? ago(p.created) : ""}`;
    node.querySelector(".args").textContent = p.args_summary || "";
    for (const btn of node.querySelectorAll("button")) {
      btn.disabled = !state.writeEnabled;
      btn.addEventListener("click", () => resolvePending(p.id, btn.dataset.act, node));
    }
    ul.appendChild(node);
  }
  $("#pending-panel").classList.toggle("hidden", items.length === 0);
}

async function resolvePending(id, action, node) {
  node.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    const r = await api(`/api/pending/${encodeURIComponent(id)}/${action}`, { method: "POST", allowError: true });
    if (!r.ok) alert("That call was already answered or has timed out.");
  } catch (e) {
    alert(`Could not ${action}: ${e.message}`);
  }
  refreshSoon();
}

// ---- quarantine --------------------------------------------------------------------

function renderDiff(pre, diff) {
  pre.replaceChildren();
  for (const line of (diff || "(no diff available)").split("\n")) {
    let cls = "";
    if (line.startsWith("+") && !line.startsWith("+++")) cls = "add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls = "del";
    else if (line.startsWith("@@")) cls = "hunk";
    pre.appendChild(el("span", { className: cls, text: line + "\n" }));
  }
}

async function loadQuarantine() {
  const items = await api("/api/quarantine");
  const ul = $("#quarantine-list");
  ul.replaceChildren();
  for (const q of items) {
    const node = $("#tpl-quarantine").content.firstElementChild.cloneNode(true);
    node.querySelector(".what").textContent = `${q.server}/${q.tool} changed after it was approved`;
    node.querySelector(".meta").textContent =
      `pinned sha256:${(q.pinned_hash || "").slice(0, 12)} → live sha256:${(q.live_hash || "").slice(0, 12)} · seen ${fmtTime(q.seen)}`;
    renderDiff(node.querySelector(".diff"), q.diff);
    const btn = node.querySelector("button");
    btn.disabled = !state.writeEnabled;
    btn.addEventListener("click", async () => {
      const ok = confirm(
        `Trust the NEW definition of ${q.server}/${q.tool}?\n\n` +
        "Only do this if you read the diff and the change is expected. This is recorded in the audit log.");
      if (!ok) return;
      btn.disabled = true;
      try {
        const r = await api(
          `/api/quarantine/${encodeURIComponent(q.server)}/${encodeURIComponent(q.tool)}/reapprove`,
          { method: "POST", allowError: true });
        if (!r.ok) alert(r.reason || r.error || "Re-approval failed.");
      } catch (e) {
        alert(`Re-approval failed: ${e.message}`);
      }
      refreshSoon();
    });
    ul.appendChild(node);
  }
  $("#quarantine-panel").classList.toggle("hidden", items.length === 0);
}

// ---- audit -------------------------------------------------------------------------

async function loadAudit() {
  const rows = await api("/api/audit?limit=200");
  rows.reverse(); // newest first
  const body = $("#audit-body");
  body.replaceChildren(...rows.map((r) => el("tr", {},
    el("td", { className: "num", text: r.seq }),
    el("td", { className: "when", text: fmtTime(r.ts) }),
    el("td", { text: r.agent }),
    el("td", { className: "mono", text: r.server ? `${r.server}/${r.tool}` : r.tool }),
    el("td", {}, badge(r.verdict)),
    el("td", { className: "reason", text: r.reason }),
    el("td", { className: "mono", text: (r.entry_hash || "").slice(0, 16), title: r.entry_hash }))));
  $("#audit-empty").classList.toggle("hidden", rows.length > 0);
}

$("#verify-btn").addEventListener("click", async () => {
  const out = $("#verify-result");
  out.className = "verify-result";
  out.textContent = "Verifying…";
  try {
    const r = await api("/api/audit/verify", { method: "POST" });
    out.classList.add(r.ok ? "ok" : "bad");
    out.textContent = r.ok
      ? `Chain intact · ${r.count} entries`
      : `Chain broken at #${r.broken_seq}: ${r.detail || "tampered"}`;
  } catch (e) {
    out.classList.add("bad");
    out.textContent = `Could not verify: ${e.message}`;
  }
});

async function download(format, filename) {
  const resp = await api(`/api/audit/export?format=${format}`, { raw: true });
  const blob = await resp.blob();
  const a = el("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
$("#export-jsonl").addEventListener("click", () => download("jsonl", "warden-audit.jsonl").catch(console.error));
$("#export-csv").addEventListener("click", () => download("csv", "warden-audit-unverified.csv").catch(console.error));

// ---- refresh + stream ----------------------------------------------------------------

async function refreshAll(withTraffic = true) {
  const results = await Promise.allSettled([
    loadAnalytics(), loadServers(), withTraffic ? loadTraffic() : null, loadPending(), loadQuarantine(), loadAudit(),
  ]);
  const failed = results.filter((r) => r.status === "rejected");
  if (failed.length && !state.stream && !state.locked) setConn("down", "Gateway unreachable");
}

function refreshSoon(withTraffic = true) {
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => refreshAll(withTraffic).catch(console.error), 250);
}

function openStream() {
  if (state.stream) state.stream.close();
  const qs = state.token ? `?token=${encodeURIComponent(state.token)}` : "";
  const es = new EventSource(`/api/stream${qs}`);
  state.stream = es;
  es.onopen = () => setConn("live", "Live");
  es.onerror = () => {
    if (state.locked || state.stream !== es) return;
    // CLOSED means the browser gave up (an HTTP error, not a dropped line);
    // the safety-net poll below opens a new stream.
    setConn("down", es.readyState === EventSource.CLOSED ? "Disconnected" : "Reconnecting…");
  };
  es.onmessage = (msg) => {
    let ev;
    try { ev = JSON.parse(msg.data); } catch { return; }
    if (ev.type === "call") {
      pushTraffic(ev);
      refreshSoon(false); // the row is already in the table; refresh the rest
    } else if (ev.type === "pending" || ev.type === "resolved") {
      loadPending().catch(console.error);
      loadAnalytics().catch(console.error);
    }
  };
}

async function start() {
  try {
    const h = await api("/api/health");
    state.writeEnabled = h.write_enabled;
    $("#health").textContent =
      `Store: ${h.backend} · ${h.auth ? "token required" : "local only"}` +
      (h.write_enabled ? "" : " · approvals disabled (set WARDEN_API_TOKEN)");
  } catch (e) {
    setConn("down", "Gateway unreachable");
  }
  await refreshAll().catch(() => {});
  if (state.locked) return; // the token form is showing; start() runs again on submit
  openStream();
  if (state.pollTimer) return;
  // A slow safety-net poll: the stream drives updates, this catches anything
  // the stream missed (e.g. while the tab was asleep) and reopens a stream the
  // browser gave up on.
  state.pollTimer = setInterval(() => {
    if (state.locked) return;
    refreshAll().catch(() => {});
    if (!state.stream || state.stream.readyState === EventSource.CLOSED) openStream();
  }, 15000);
}

start();
