// Token-protected Warden: the page should ask for the token, then go live after it is entered.
import { JSDOM, VirtualConsole } from "jsdom";
import { EventSource as NodeES } from "eventsource";

const [port, token] = process.argv.slice(2);
const base = `http://127.0.0.1:${port}/`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const vc = new VirtualConsole();
vc.on("error", (...a) => console.log("[console.error]", ...a.map(String)));
vc.on("jsdomError", (e) => console.log("[page error]", e.message));
const dom = await JSDOM.fromURL(base, {
  runScripts: "dangerously", resources: "usable", pretendToBeVisual: true, virtualConsole: vc,
  beforeParse(w) {
    w.fetch = (p, o) => fetch(new URL(p, base), o);
    w.EventSource = class extends NodeES { constructor(u, o) { super(new URL(u, base).href, o); } };
  },
});
const w = dom.window, $ = (s) => w.document.querySelector(s);
const state = () => `auth shown=${!$("#auth").classList.contains("hidden")} err shown=${!$("#auth-err").classList.contains("hidden")} conn="${$("#conn").textContent.trim()}" total=${$('[data-kpi="total"]').textContent}`;
for (const t of [1000, 3000, 6000]) { await sleep(t === 1000 ? 1000 : 2000); console.log(`[token] after ${t}ms:`, state()); }
$("#token").value = "wrong-token";
$("#auth-form").dispatchEvent(new w.Event("submit", { cancelable: true }));
await sleep(2500);
console.log("[token] after wrong token:", state());
$("#token").value = token;
$("#auth-form").dispatchEvent(new w.Event("submit", { cancelable: true }));
await sleep(3000);
console.log("[token] after right token:", state());
w.close();
process.exit(0);
