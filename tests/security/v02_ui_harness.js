// Offline harness: runs src/ultron/ui/chat.js against a tiny fake DOM and a scripted fetch. Prints one JSON object. No network, no browser.
// usage: node v02_ui_harness.js <ui dir> '<scenario json>'
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const uiDir = process.argv[2];
const sc = JSON.parse(process.argv[3] || "{}");
const html = fs.readFileSync(path.join(uiDir, "chat.html"), "utf8");
const code = fs.readFileSync(path.join(uiDir, "chat.js"), "utf8");

function mkEl(id) {
  const cls = new Set();
  const el = {
    id: id || "", textContent: "", value: "", disabled: false, children: [], listeners: {}, attrs: {}, scrollTop: 0, scrollHeight: 0,
    classList: {
      add: (c) => cls.add(c), remove: (c) => cls.delete(c), contains: (c) => cls.has(c),
      toggle: (c, on) => { const want = on === undefined ? !cls.has(c) : !!on; if (want) cls.add(c); else cls.delete(c); return want; },
    },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k]; },
    focus() {}, blur() {},
  };
  Object.defineProperty(el, "className", { get: () => Array.from(cls).join(" "), set: (v) => { cls.clear(); String(v).split(/\s+/).filter(Boolean).forEach((c) => cls.add(c)); } });
  return el;
}

const els = {};
for (const m of html.matchAll(/\bid="([^"]+)"/g)) { els[m[1]] = mkEl(m[1]); }
const body = mkEl("body");
const docL = {};
const timers = [];
const fetches = [];
const store = Object.assign({}, sc.stored || {});
const replaced = [];

function resp(spec) {
  return Promise.resolve({ ok: spec.status >= 200 && spec.status < 300, status: spec.status, json: () => Promise.resolve(spec.json) });
}

const ctx = {
  document: {
    getElementById: (i) => els[i] || null, createElement: () => mkEl(""), body,
    addEventListener: (t, f) => { docL[t] = f; }, hidden: false,
  },
  location: { hash: sc.hash || "", pathname: "/" },
  history: { replaceState: (a, b, u) => replaced.push(u) },
  sessionStorage: { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } },
  navigator: {}, console,
  matchMedia: () => ({ matches: false }),
  setTimeout: (f, ms) => { timers.push({ f, ms, kind: "t" }); return timers.length; },
  setInterval: (f, ms) => { timers.push({ f, ms, kind: "i" }); return timers.length; },
  clearTimeout: () => {}, clearInterval: () => {},
  AbortController: global.AbortController, Int16Array, Math, JSON, Promise, Error, Date: { now: () => (sc.now || 0) }, performance: { now: () => (sc.now || 0) },
  decodeURIComponent, encodeURIComponent,
  fetch: (url, opts) => {
    fetches.push({ url, headers: (opts && opts.headers) || {}, signal: !!(opts && opts.signal), body: opts && opts.body });
    const spec = (sc.fetch || {})[url];
    if (!spec) { return Promise.reject(new Error("no route " + url)); }
    if (spec.pending) {   // never answers; rejects with AbortError when the page aborts it
      return new Promise((res, rej) => {
        const sig = opts && opts.signal;
        if (sig) { sig.addEventListener("abort", () => rej(Object.assign(new Error("aborted"), { name: "AbortError" }))); }
      });
    }
    return resp(spec);
  },
};
ctx.window = ctx;
ctx.window.matchMedia = ctx.matchMedia;
ctx.window.setTimeout = ctx.setTimeout;
ctx.window.setInterval = ctx.setInterval;
ctx.window.requestAnimationFrame = () => 0;
vm.createContext(ctx);

const tick = () => new Promise((r) => setImmediate(r));
async function flush() { for (let i = 0; i < 8; i++) { await tick(); } }

(async () => {
  vm.runInContext(code, ctx);
  await flush();
  for (const act of sc.actions || []) {
    if (act.type === "type") { els.msg.value = act.text; }
    if (act.type === "click") { for (const f of els[act.id].listeners.click || []) { f({}); } }
    if (act.type === "interval") { for (const t of timers.filter((x) => x.kind === "i")) { t.f(); } }
    if (act.type === "now") { ctx.Date.now = () => act.value; ctx.performance.now = () => act.value; }
    if (act.type === "poll") { const t = timers.filter((x) => x.kind === "t" && x.ms === 500).pop(); if (t) { t.f(); } }
    if (act.type === "route") { sc.fetch[act.url] = act.spec; }
    await flush();
  }
  const log = els.log.children.map((c) => c.className + "|" + c.textContent);
  console.log(JSON.stringify({
    banner: els.banner ? { text: els.banner.textContent, cls: els.banner.className } : null,
    status: els.status ? els.status.textContent : null,
    avatar: els.avatar ? els.avatar.className : null,
    mic: els.mic.textContent, micDisabled: els.mic.disabled, send: { disabled: els.send.disabled },
    bodyCls: body.className, stored: store, replaced, log,
    fetches: fetches.map((f) => ({ url: f.url, token: f.headers["X-Ultron-Token"], signal: f.signal, body: f.body })),
  }));
})().catch((e) => { console.log(JSON.stringify({ harness_error: String(e && e.stack || e) })); process.exit(1); });
