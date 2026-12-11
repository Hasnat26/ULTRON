(function () {
  "use strict";
  var LABELS = { idle: "IDLE", listening: "LISTENING", thinking: "THINKING", speaking: "SPEAKING", killed: "KILLED", unknown: "UNKNOWN" };
  var token = "";
  try { token = decodeURIComponent((location.hash || "").replace(/^#/, "")); } catch (e) { token = ""; }
  history.replaceState(null, "", location.pathname);
  var canvas = document.getElementById("orb");
  var ctx = canvas.getContext("2d");
  var statusEl = document.getElementById("status");
  var state = "unknown", kill = "unknown";
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var visible = true;
  var t = 0;
  var speed = { idle: 0.004, listening: 0.008, thinking: 0.02, speaking: 0.012, killed: 0, unknown: 0 };

  function setState(s, k) {
    state = LABELS[s] ? s : "unknown";
    kill = (k === "active" || k === "clear") ? k : "unknown";
    statusEl.textContent = LABELS[state];
    document.body.classList.toggle("clear", kill === "clear");
  }

  function poll() {
    fetch("/state", { headers: { "X-Ultron-Token": token }, cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d) { setState(d.state, d.kill); } else { setState("unknown", "unknown"); } })
      .catch(function () { setState("unknown", "unknown"); })
      .then(function () { window.setTimeout(poll, 500); });
  }

  function project(x, y, z, a) {
    var ca = Math.cos(a), sa = Math.sin(a);
    var X = x * ca + z * sa, Z = -x * sa + z * ca;
    var f = 1.6 / (2.6 - Z);
    return [450 + X * f * 330, 450 + y * f * 330, Z];
  }

  function shell(r, lat, lon, a, alpha, color) {
    var i, j, p, q;
    ctx.strokeStyle = color;
    ctx.globalAlpha = alpha;
    ctx.beginPath();
    for (i = 1; i < lat; i++) {
      var phi = Math.PI * i / lat;
      for (j = 0; j <= 48; j++) {
        var th = 2 * Math.PI * j / 48;
        p = project(r * Math.sin(phi) * Math.cos(th), r * Math.cos(phi), r * Math.sin(phi) * Math.sin(th), a);
        if (j === 0) { ctx.moveTo(p[0], p[1]); } else { ctx.lineTo(p[0], p[1]); }
      }
    }
    for (i = 0; i < lon; i++) {
      var th2 = Math.PI * i / lon;
      for (j = 0; j <= 48; j++) {
        var ph = 2 * Math.PI * j / 48;
        q = project(r * Math.sin(ph) * Math.cos(th2), r * Math.cos(ph), r * Math.sin(ph) * Math.sin(th2), a);
        if (j === 0) { ctx.moveTo(q[0], q[1]); } else { ctx.lineTo(q[0], q[1]); }
      }
    }
    ctx.stroke();
  }

  function frame() {
    var bad = kill !== "clear";
    var main = bad ? "#ff3b30" : "#ffa733";
    var alt = bad ? "#ff8a80" : "#ffd27a";
    ctx.globalCompositeOperation = "source-over";
    ctx.globalAlpha = 1;
    ctx.clearRect(0, 0, 900, 900);
    ctx.globalCompositeOperation = "lighter";
    ctx.lineWidth = 1;
    ctx.shadowBlur = 12;
    ctx.shadowColor = main;
    shell(1.0, 14, 18, t, 0.45, main);
    ctx.translate(2, 0);
    shell(1.0, 14, 18, t, 0.18, alt);
    ctx.translate(-2, 0);
    ctx.shadowBlur = 8;
    shell(0.62, 8, 10, -t * 1.4, 0.5, alt);
    var g = ctx.createRadialGradient(450, 450, 4, 450, 450, 120 + 10 * Math.sin(t * 6));
    g.addColorStop(0, bad ? "rgba(255,80,60,0.95)" : "rgba(255,200,110,0.95)");
    g.addColorStop(1, "rgba(0,0,0,0)");
    ctx.globalAlpha = 1;
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(450, 450, 130, 0, 2 * Math.PI);
    ctx.fill();
    var k;
    for (k = 0; k < 24; k++) {
      var p = project(1.25 * Math.cos(t * 2 + k), 0.5 * Math.sin(k * 1.7), 1.25 * Math.sin(t * 2 + k), 0);
      ctx.fillStyle = alt;
      ctx.fillRect(p[0], p[1], 3, 3);
    }
    ctx.shadowBlur = 0;
    if (!reduce) { t += speed[state] || 0; }
  }

  function loop() {
    if (visible) { frame(); }
    window.requestAnimationFrame(loop);
  }

  document.addEventListener("visibilitychange", function () { visible = !document.hidden; });
  setState("unknown", "unknown");
  poll();
  loop();
}());
