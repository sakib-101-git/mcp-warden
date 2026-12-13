// Drive the real dashboard page (served by a running Warden) in jsdom:
// run app.js against the live API and SSE stream, click every control.
import { JSDOM, VirtualConsole } from "jsdom";
import { EventSource as NodeES } from "eventsource";

const port = process.argv[2];
const base = `http://127.0.0.1:${port}/`;
const problems = [];
const log = (...a) => console.log("[check]", ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, what, ms = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { const v = fn(); if (v) return v; await sleep(150); }
  problems.push(`timed out waiting for: ${what}`); return null;
}

const vc = new VirtualConsole();
vc.on("error", (...a) => problems.push("console.error: " + a.map(String).join(" ")));
vc.on("jsdomError", (e) => problems.push("page error: " + (e.stack || e.message)));
const alerts = []; const downloads = [];
const dom = await JSDOM.fromURL(base, {
  runScripts: "dangerously", resources: "usable", pretendToBeVisual: true, virtualConsole: vc,
  beforeParse(w) {
    w.fetch = (p, o) => fetch(new URL(p, base), o);
    w.EventSource = class extends NodeES { constructor(u, o) { super(new URL(u, base).href, o); } };
    w.alert = (m) => alerts.push(m);
    w.confirm = () => true;
    w.URL.createObjectURL = (blob) => { downloads.push(blob); return "blob:x"; };
    w.URL.revokeObjectURL = () => {};
    w.HTMLAnchorElement.prototype.click = function () { downloads.push(this.download); };
  },
});
const w = dom.window, d = w.document, $ = (s) => d.querySelector(s), $$ = (s) => [...d.querySelectorAll(s)];
await new Promise((r) => (d.readyState === "complete" ? r() : w.addEventListener("load", r)));

// connection + KPIs
await until(() => $("#conn").classList.contains("live"), "stream to connect (Live)");
log("conn:", $("#conn").textContent.trim());
await until(() => $('[data-kpi="total"]').textContent !== "–", "KPIs to fill");
log("kpis:", $$(".kpi").map((k) => k.textContent.replace(/\s+/g, " ").trim()).join(" | "));
log("health footer:", $("#health").textContent);

// traffic table
await until(() => $$("#traffic-body tr").length >= 4, "traffic rows");
const rows = () => $$("#traffic-body tr").map((r) => r.dataset.verdict + ":" + r.children[2].textContent);
log("traffic:", rows().join(", "));
if (!$("#traffic-empty").classList.contains("hidden")) problems.push("empty-state text shown next to rows");

// filter chips
for (const f of ["blocked", "flagged", "allowed", "all"]) {
  $(`.chip[data-filter="${f}"]`).click();
  await sleep(600);
  const vs = $$("#traffic-body tr").map((r) => r.dataset.verdict);
  const ok = { all: () => true, allowed: (v) => v === "allowed", blocked: (v) => /block/.test(v), flagged: (v) => /flag/.test(v) }[f];
  log(`filter ${f}: ${vs.length} rows`, [...new Set(vs)].join(","));
  if (vs.some((v) => !ok(v))) problems.push(`filter ${f} shows ${vs}`);
  if (!$(`.chip[data-filter="${f}"]`).classList.contains("active")) problems.push(`chip ${f} not marked active`);
}

// servers + chart
log("servers:", $$("#servers li").map((l) => l.textContent.replace(/\s+/g, " ").trim()).join(" | "));
log("bars:", $$("#bars .bar").length, "top tools:", $$("#top-tools li").map((l) => l.textContent).join(", "));
if ($$("#bars .bar").length !== 7) problems.push("chart does not have 7 bars");

// quarantine + re-approve
await until(() => !$("#quarantine-panel").classList.contains("hidden"), "quarantine panel");
const qcard = $("#quarantine-list .card");
if (qcard) {
  log("quarantine:", qcard.querySelector(".what").textContent, "| diff lines:", qcard.querySelectorAll(".diff span").length,
      "| +lines:", qcard.querySelectorAll(".diff .add").length);
  qcard.querySelector('[data-act="reapprove"]').click();
  await until(() => $("#quarantine-panel").classList.contains("hidden"), "quarantine to clear after re-approve");
  log("quarantine after re-approve hidden:", $("#quarantine-panel").classList.contains("hidden"));
}

// pending approvals: approve one, deny one
await until(() => $$("#pending-list .card").length >= 2, "two pending cards");
log("pending:", $$("#pending-list .card .what").map((n) => n.textContent).join(" | "));
log("pending args:", $$("#pending-list .card .args").map((n) => n.textContent).join(" | "));
const [c1, c2] = $$("#pending-list .card");
if (c1 && c2) {
  c1.querySelector('[data-act="approve"]').click();
  c2.querySelector('[data-act="deny"]').click();
}
await until(() => $$("#pending-list .card").length === 0 && $("#pending-panel").classList.contains("hidden"), "pending to clear");
log("pending panel hidden after answering:", $("#pending-panel").classList.contains("hidden"));

// a live call pushed over SSE, without a reload
await until(() => rows().some((r) => r.includes("list_directory")), "live row for list_directory over SSE", 20000);
log("live rows marked fresh:", $$("#traffic-body tr.fresh").map((r) => r.children[2].textContent).join(","));

// audit: verify + exports
await until(() => $$("#audit-body tr").length > 0, "audit rows");
log("audit rows:", $$("#audit-body tr").length, "| first:", $("#audit-body tr").textContent.replace(/\s+/g, " ").slice(0, 120));
$("#verify-btn").click();
await until(() => /intact|broken|Could not/.test($("#verify-result").textContent), "verify result");
log("verify:", $("#verify-result").textContent, $("#verify-result").className);
$("#export-jsonl").click(); $("#export-csv").click();
await until(() => downloads.length >= 4, "two downloads");
for (const b of downloads.filter((x) => typeof x !== "string")) log("download blob:", b.size, "bytes", JSON.stringify((await b.text()).slice(0, 80)));
log("download names:", downloads.filter((x) => typeof x === "string").join(", "));
log("alerts:", JSON.stringify(alerts));

await sleep(800);
log("kpis end:", $$(".kpi").map((k) => k.textContent.replace(/\s+/g, " ").trim()).join(" | "));
w.close();
console.log(problems.length ? "PROBLEMS:\n- " + problems.join("\n- ") : "NO PROBLEMS");
process.exit(problems.length ? 1 : 0);
