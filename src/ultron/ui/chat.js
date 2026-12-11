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
      })
      .catch(function (e) { add("t deny", "No answer from ULTRON (" + e.message + "). It may have been stopped or killed."); })
      .then(function () { busy = false; send.disabled = false; msg.focus(); });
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
  msg.addEventListener("keydown", function (ev) { if (ev.key === "Enter") { submit(); } });
  add("a", "ULTRON v0.1 ready. Type: list files, read <name>, create <name> with <text>.");
  msg.focus();
})();
