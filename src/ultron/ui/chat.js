(function () {
  "use strict";
  var token = "";
  try { token = decodeURIComponent((location.hash || "").replace(/^#/, "")); } catch (e) { token = ""; }
  var logEl = document.getElementById("log");
  var msg = document.getElementById("msg");
  var send = document.getElementById("send");
  var busy = false;

  function add(cls, text) {
    var d = document.createElement("div");
    d.className = "m " + cls;
    d.textContent = text;
    logEl.appendChild(d);
    logEl.scrollTop = logEl.scrollHeight;
  }

  function submit() {
    var text = msg.value.trim();
    if (!text || busy) { return; }
    busy = true;
    send.disabled = true;
    msg.value = "";
    add("u", text);
    fetch("/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Ultron-Token": token },
      body: JSON.stringify({ text: text }),
      cache: "no-store"
    })
      .then(function (r) { if (!r.ok) { throw new Error("HTTP " + r.status); } return r.json(); })
      .then(function (d) {
        var i, s, line;
        for (i = 0; i < d.steps.length; i++) {
          s = d.steps[i];
          line = "tool " + s.tool + " " + s.detail + " -> " + (s.decision === "allow" ? "allowed by broker" : "DENIED by broker: " + s.reason_code);
          add(s.decision === "allow" ? "t" : "t deny", line);
        }
        add("a", d.reply);
        if (d.model) { add("t", "model: " + d.model); }
      })
      .catch(function (e) { add("t deny", "No answer from ULTRON (" + e.message + "). It may have been stopped or killed."); })
      .then(function () { busy = false; send.disabled = false; msg.focus(); });
  }

  var mic = document.getElementById("mic");
  var rec = null;
  var MAX_SAMPLES = 16000 * 60;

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
          mic.textContent = "REC";
        }).catch(function (e) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          if (ctx) { ctx.close(); }
          throw e;
        });
      })
      .catch(function (e) { add("t deny", "Microphone not started (" + (e && e.name ? e.name : "error") + ")."); })
      .then(function () { mic.disabled = false; });
  }

  function recStop() {
    var r = rec, pcm, i, j, k, off = 0, x;
    if (!r) { return; }
    rec = null;
    r.stream.getTracks().forEach(function (t) { t.stop(); });
    r.ctx.close();
    mic.classList.remove("rec");
    mic.textContent = "MIC";
    if (r.n < 1600) { add("t", "Recording too short, nothing sent."); return; }
    pcm = new Int16Array(Math.min(r.n, MAX_SAMPLES));
    for (i = 0; i < r.chunks.length && off < pcm.length; i++) {
      for (j = 0; j < r.chunks[i].length && off < pcm.length; j++) {
        x = Math.max(-1, Math.min(1, r.chunks[i][j]));
        k = x < 0 ? x * 32768 : x * 32767;
        pcm[off++] = k;
      }
    }
    r.chunks = [];
    mic.disabled = true;
    mic.textContent = "...";
    fetch("/stt", { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Ultron-Token": token }, body: pcm.buffer, cache: "no-store" })
      .then(function (resp) { if (!resp.ok) { throw new Error(resp.status === 429 ? "busy, try again" : "HTTP " + resp.status); } return resp.json(); })
      .then(function (d) {
        msg.value = (msg.value ? msg.value + " " : "") + d.text;
        add("t", "Transcript (" + (d.language || "?") + ", " + d.duration + " s) is in the box. Check it, edit it, then press SEND yourself.");
        msg.focus();
      })
      .catch(function (e) { add("t deny", "Speech-to-text failed (" + e.message + "). Nothing was sent."); })
      .then(function () { mic.disabled = false; mic.textContent = "MIC"; });
  }

  function stop() {
    fetch("/stop", { method: "POST", headers: { "X-Ultron-Token": token }, cache: "no-store" })
      .then(function () { add("t deny", "ULTRON engine stopped. Close this tab. (The broker is stopped by the run window or stop-ultron.ps1.)"); })
      .catch(function () { add("t deny", "Could not reach ULTRON; it may already be stopped."); });
    send.disabled = true;
    busy = true;
  }

  document.getElementById("stop").addEventListener("click", stop);
  send.addEventListener("click", submit);
  mic.addEventListener("click", micToggle);
  msg.addEventListener("keydown", function (ev) { if (ev.key === "Enter") { submit(); } });
  add("a", "ULTRON v0.1 ready. Type: list files, read <name>, create <name> with <text>.");
  msg.focus();
})();
