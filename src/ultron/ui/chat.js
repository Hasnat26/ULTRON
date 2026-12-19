(function () {
  "use strict";
  var KEY = "ultron-token";
  var EXPIRED = "Session expired, restart ULTRON";
  // UI labels are English for everyone; the model still replies in the user's language
  var LABEL = {
    ready: "Ready",
    listen: "Listening...",
    think: "Thinking...",
    write: "Speaking...",
    error: "Error",
    unknown: "Unknown",
    stopped: "Stopped",
    mic: "Mic"
  };
  var SERVER_STATES = { idle: 1, listening: 1, thinking: 1, speaking: 1, killed: 1, unknown: 1 };
  var token = "";
  try { token = decodeURIComponent((location.hash || "").replace(/^#/, "")); } catch (e) { token = ""; }
  if (token) {
    try { sessionStorage.setItem(KEY, token); } catch (e) { /* storage blocked: the token then lives only in this page */ }
    history.replaceState(null, "", location.pathname);
  } else {
    try { token = sessionStorage.getItem(KEY) || ""; } catch (e) { token = ""; }
  }
  var logEl = document.getElementById("log");
  var msg = document.getElementById("msg");
  var send = document.getElementById("send");
  var mic = document.getElementById("mic");
  var statusEl = document.getElementById("status");
  var banner = document.getElementById("banner");
  var avatar = document.getElementById("avatar");
  var busy = false, halted = false, errored = false, expired = false, netdown = false, sttBusy = false;
  var srv = { state: "unknown", kill: "unknown", slow: false };
  // S4: a draft is shown as plain text with a Copy button. Nothing is sent; the owner pastes it themselves. Copy only runs inside the click handler.
  function addDraft(text) {
    var d = document.createElement("div"), body = document.createElement("div"), b = document.createElement("button");
    d.className = "m a";
    body.textContent = text;
    b.type = "button";
    b.textContent = "Copy";
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(text).then(function () { b.textContent = "Copied"; }, function () { b.textContent = "Copy failed: select the text and press Ctrl+C"; });
    });
    d.appendChild(body);
    d.appendChild(b);
    logEl.appendChild(d);
    logEl.scrollTop = logEl.scrollHeight;
  }

  var turnId = 0, ctl = null, t0 = 0, ticker = null;
  var rec = null;
  var MAX_SAMPLES = 16000 * 60;

  function add(cls, text) {
    var d = document.createElement("div");
    d.className = "m " + cls;
    d.textContent = text;
    logEl.appendChild(d);
    logEl.scrollTop = logEl.scrollHeight;
  }

  var mem = document.getElementById("mem");
  var rem = document.getElementById("rem");
  var memb = document.getElementById("memb");

  function memLine(parent, text) {
    var row = document.createElement("div"), sp = document.createElement("span");
    row.className = "mi";
    sp.textContent = text;
    row.appendChild(sp);
    parent.appendChild(row);
  }

  function memHead(text) {
    var h = document.createElement("h3");
    h.textContent = text;
    mem.appendChild(h);
  }

  // The panel only lists. To correct a note, type: forget <id>, forget last, <id> change: <text>. Restore, purge and bulk delete run in scripts\\memory-console.ps1 on the owner's own account.
  function loadMem() {
    fetch("/memory", { headers: { "X-Ultron-Token": token }, cache: "no-store" })
      .then(function (r) { if (r.status === 401) { expired = true; render(); } if (!r.ok) { throw new Error("HTTP " + r.status); } return r.json(); })
      .then(function (d) {
        var i, n;
        mem.textContent = "";
        memHead("Remembered (" + d.saved.length + ")");
        if (!d.saved.length) { memLine(mem, "Nothing saved yet."); }
        for (i = 0; i < d.saved.length; i++) { memLine(mem, (i + 1) + ". " + d.saved[i].text + " (id " + d.saved[i].id + ")"); }
        n = document.createElement("div");
        n.className = "note";
        n.textContent = (d.error ? "Memory problem: " + d.error + ". " : "") + "Type: forget <id>, forget last, or <id> change: <text>. Restore, purge and bulk delete run in scripts\\memory-console.ps1 on your own account.";
        mem.appendChild(n);
      })
      .catch(function (e) { mem.textContent = "Could not load memory (" + e.message + ")."; });
  }

  // After a reply is shown, the server runs the one auto-save for it and tells us what it kept. A failure shows nothing.
  function remembered(id) {
    return fetch("/memory/extract", { method: "POST", headers: { "Content-Type": "application/json", "X-Ultron-Token": token }, body: "{}", cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : { saved: [] }; })
      .then(function (d) {
        var i;
        if (id !== turnId) { return; }
        for (i = 0; i < d.saved.length; i++) { add("t", "Remembered: " + d.saved[i].text + " (" + d.saved[i].id + ")"); }
      })
      .catch(function () { return null; });
  }

  function toggleMem() {
    if (mem.className.indexOf("hidden") >= 0) { mem.className = ""; loadMem(); } else { mem.className = "hidden"; }
  }

  function secs() { return Math.max(0, Math.floor((Date.now() - t0) / 1000)); }

  // One place decides what the page shows. Priority: real kill > expired session > unknown > own mic/request > engine state.
  function render() {
    var kill = srv.kill === "active" || srv.state === "killed";
    var unknown = netdown || srv.state === "unknown" || srv.kill === "unknown";
    var av, label;
    if (kill) { av = "stopped"; } else if (expired) { av = "error"; } else if (unknown) { av = "unknown"; }
    else if (rec) { av = "listening"; } else if (busy) { av = "thinking"; } else if (errored) { av = "error"; }
    else { av = SERVER_STATES[srv.state] ? srv.state : "unknown"; }
    label = { idle: LABEL.ready, listening: LABEL.listen, thinking: LABEL.think, speaking: LABEL.write, error: LABEL.error, stopped: LABEL.stopped, unknown: LABEL.unknown }[av];
    if (av === "thinking" && busy) { if (srv.slow) { label = "Slow model, trying another..."; } label += " " + secs() + "s"; }   // srv.slow comes from /state: set by the engine only for a chat turn that has waited a full attempt
    avatar.className = "avatar av-" + av;
    statusEl.textContent = label;
    if (kill) { banner.textContent = "KILL SWITCH ACTIVE - nothing will run"; banner.className = "kill"; }
    else if (expired) { banner.textContent = EXPIRED; banner.className = "expired"; }
    else if (unknown) { banner.textContent = "STATE UNKNOWN - ULTRON status is not confirmed"; banner.className = "unknown"; }
    else { banner.textContent = ""; banner.className = "hidden"; }
    mic.textContent = sttBusy ? "..." : (rec ? LABEL.listen : LABEL.mic);
  }

  function poll() {
    fetch("/state", { headers: { "X-Ultron-Token": token }, cache: "no-store" })
      .then(function (r) {
        if (r.status === 401) { expired = true; netdown = false; return null; }
        if (!r.ok) { netdown = true; return null; }
        expired = false; netdown = false;
        return r.json();
      })
      .then(function (d) {
        if (d) { srv = { state: SERVER_STATES[d.state] ? d.state : "unknown", kill: (d.kill === "active" || d.kill === "clear") ? d.kill : "unknown", slow: d.slow === true }; }
        render();
      })
      .catch(function () { netdown = true; render(); })
      .then(function () { window.setTimeout(poll, expired ? 3000 : 500); });
  }

  // Reminders: the server returns each due reminder exactly once (the broker marks it fired). Late ones (page was closed) are listed as Missed, no desktop alert.
  function showReminders(items) {
    var i;
    for (i = 0; i < items.length; i++) { addReminder(items[i]); }
    if (items.length) { rem.className = ""; }
  }

  function addReminder(it) {
    var row = document.createElement("div"), t = document.createElement("span"), x = document.createElement("button");
    row.className = "ri" + (it.missed ? " missed" : "");
    t.textContent = (it.missed ? "Missed: " : "Reminder: ") + it.text + " (" + it.at + ")";
    x.type = "button";
    x.textContent = "OK";
    x.addEventListener("click", function () { rem.removeChild(row); if (!rem.firstChild) { rem.className = "hidden"; } });
    row.appendChild(t);
    row.appendChild(x);
    rem.appendChild(row);
    if (!it.missed && window.Notification && Notification.permission === "granted") { try { new Notification("ULTRON reminder", { body: it.text }); } catch (e) { /* no desktop alert */ } }
  }

  function remindPoll() {
    fetch("/remind/due", { method: "POST", headers: { "Content-Type": "application/json", "X-Ultron-Token": token }, body: "{}", cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : { items: [] }; })
      .then(function (d) { if (d && d.items && !d.killed) { showReminders(d.items); } })
      .catch(function () { return null; })
      .then(function () { window.setTimeout(remindPoll, 30000); });
  }

  function finish() {
    busy = false;
    ctl = null;
    if (ticker !== null) { window.clearInterval(ticker); ticker = null; }
    send.disabled = false;
    render();
    msg.focus();
  }

  function submit() {
    var text = msg.value.trim();
    var id;
    if (!text || busy || halted) { return; }
    busy = true;
    errored = false;
    send.disabled = true;
    msg.value = "";
    add("u", text);
    id = ++turnId;
    ctl = new AbortController();
    t0 = Date.now();
    ticker = window.setInterval(render, 1000);
    render();
    fetch("/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Ultron-Token": token },
      body: JSON.stringify({ text: text }),
      cache: "no-store",
      signal: ctl.signal
    })
      .then(function (r) {
        if (r.status === 401) { expired = true; throw new Error("expired"); }
        if (!r.ok) { throw new Error("HTTP " + r.status); }
        return r.json();
      })
      .then(function (d) {
        var i, s, line;
        if (id !== turnId) { return; }
        for (i = 0; i < d.steps.length; i++) {
          s = d.steps[i];
          line = "tool " + s.tool + " " + s.detail + " -> " + (s.decision === "allow" ? "allowed by broker" : "DENIED by broker: " + s.reason_code);
          add(s.decision === "allow" ? "t" : "t deny", line);
        }
        if (d.draft === true) { addDraft(d.reply); } else { add("a", d.reply); }
        if (d.model) { add("t", "model: " + d.model + " \u00b7 " + Number(d.elapsed || 0).toFixed(1) + "s"); }
        if (d.timing) {
          add("t", "time: total " + ((Date.now() - t0) / 1000).toFixed(1) + "s \u00b7 engine " + (d.timing.engine_ms / 1000).toFixed(1) + "s \u00b7 model call " + (d.timing.llm_ms / 1000).toFixed(1) +
            "s \u00b7 router first byte " + (d.timing.router_ms / 1000).toFixed(1) + "s \u00b7 tokens in/out " + d.timing.tin + "/" + d.timing.tout + (d.timing.retries ? " \u00b7 retried " + d.timing.retries : ""));
        }
        return remembered(id);
      })
      .catch(function (e) {
        if (id !== turnId) { return; }
        if (expired) { add("t deny", EXPIRED); return; }
        errored = true;
        add("t deny", "No answer from ULTRON (" + e.message + ") after " + secs() + "s. It may have been stopped or killed.");
      })
      .then(function () { if (id === turnId) { finish(); } });
  }

  function micToggle() {
    if (rec) { recStop(); } else if (!mic.disabled) { micStart(); }
  }

  function micStart() {
    if (!navigator.mediaDevices || !window.AudioContext || !window.AudioWorkletNode) {
      add("t deny", "Microphone capture is not available in this browser.");
      return;
    }
    mic.disabled = true;
    navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true } })
      .then(function (stream) {
        var ctx = null;
        return Promise.resolve().then(function () {
          ctx = new AudioContext({ sampleRate: 16000 });
          return ctx.audioWorklet.addModule("/stt-worklet.js");
        }).then(function () {
          var node = new AudioWorkletNode(ctx, "pcm-capture");
          var mute = ctx.createGain();
          var r = { ctx: ctx, stream: stream, chunks: [], n: 0 };
          mute.gain.value = 0;
          node.port.onmessage = function (ev) {
            r.chunks.push(ev.data);
            r.n += ev.data.length;
            if (r.n >= MAX_SAMPLES) { recStop(); }
          };
          ctx.createMediaStreamSource(stream).connect(node);
          node.connect(mute);
          mute.connect(ctx.destination);
          rec = r;
          mic.classList.add("rec");
          render();
        }).catch(function (e) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          if (ctx) { ctx.close(); }
          throw e;
        });
      })
      .catch(function (e) { add("t deny", "Microphone not started (" + (e && e.name ? e.name : "error") + ")."); })
      .then(function () { mic.disabled = false; render(); });
  }

  function recStop() {
    var r = rec, pcm, i, j, k, off = 0, x;
    if (!r) { return; }
    var tStop = Date.now(), tReady = 0;
    rec = null;
    r.stream.getTracks().forEach(function (t) { t.stop(); });
    r.ctx.close();
    mic.classList.remove("rec");
    if (r.n < 1600) { add("t", "Recording too short, nothing sent."); render(); return; }
    pcm = new Int16Array(Math.min(r.n, MAX_SAMPLES));
    for (i = 0; i < r.chunks.length && off < pcm.length; i++) {
      for (j = 0; j < r.chunks[i].length && off < pcm.length; j++) {
        x = Math.max(-1, Math.min(1, r.chunks[i][j]));
        k = x < 0 ? x * 32768 : x * 32767;
        pcm[off++] = k;
      }
    }
    r.chunks = [];
    tReady = Date.now();
    mic.disabled = true;
    sttBusy = true;
    render();
    fetch("/stt", { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Ultron-Token": token }, body: pcm.buffer, cache: "no-store" })
      .then(function (resp) {
        if (resp.status === 401) { expired = true; throw new Error("expired"); }
        if (!resp.ok) { throw new Error(resp.status === 429 ? "busy, try again" : "HTTP " + resp.status); }
        return resp.json();
      })
      .then(function (d) {
        msg.value = (msg.value ? msg.value + " " : "") + d.text;
        add("t", "Transcript (" + (d.language || "?") + ", " + d.duration + " s) is in the box. Check it, edit it, then press SEND yourself.");
        add("t", "mic time: prepare " + (tReady - tStop) + " ms \u00b7 upload+transcribe " + ((Date.now() - tReady) / 1000).toFixed(1) + "s \u00b7 server " + (Number(d.server_ms || 0) / 1000).toFixed(1) + "s");
        msg.focus();
      })
      .catch(function (e) { add("t deny", expired ? EXPIRED : "Speech-to-text failed (" + e.message + "). Nothing was sent."); })
      .then(function () { mic.disabled = false; sttBusy = false; render(); });
  }

  function stop() {
    if (halted) { return; }
    if (busy) {   // while a request is pending STOP only cancels the wait; press it again when idle to stop the engine
      turnId++;
      if (ctl) { ctl.abort(); }
      add("t deny", "Request cancelled. The model may still be finishing in the background; a new ask may answer busy until it ends (at most the model time limit).");
      finish();
      return;
    }
    fetch("/stop", { method: "POST", headers: { "X-Ultron-Token": token }, cache: "no-store" })
      .then(function (r) {
        if (r.status === 401) { expired = true; render(); add("t deny", EXPIRED); return; }
        add("t deny", "ULTRON engine stopped. Close this tab. (The broker is stopped by the run window or stop-ultron.ps1.)");
      })
      .catch(function () { add("t deny", "Could not reach ULTRON; it may already be stopped."); });
    send.disabled = true;
    halted = true;
  }

  document.getElementById("stop").addEventListener("click", stop);
  send.addEventListener("click", submit);
  memb.addEventListener("click", toggleMem);
  mic.addEventListener("click", micToggle);
  msg.addEventListener("keydown", function (ev) { if (ev.key === "Enter") { submit(); } });
  document.addEventListener("visibilitychange", function () { document.body.classList.toggle("paused", document.hidden); });
  add("a", "ULTRON v0.2 ready. Type: list files, read <name>, create <name> with <text>.");
  render();
  poll();
  remindPoll();
  msg.focus();
})();
