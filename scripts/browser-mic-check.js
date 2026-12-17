// Drives headless Chrome/Edge over CDP (Node 22+, no packages): opens the ULTRON chat page, clicks MIC twice (fake mic device),
// reports console/CSP errors, whether the transcript landed in #msg, and whether anything was sent as a chat turn.
// Called by browser-mic-check.py: node browser-mic-check.js <cdpPort> <url>
const [cdpPort, url] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  let targets;
  for (let i = 0; i < 40; i++) { try { targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json(); break; } catch (e) { await sleep(250); } }
  const page = targets.find((t) => t.type === 'page');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let id = 0; const pending = new Map(); const events = [];
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } else if (d.method) events.push(d); };
  const send = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
  const ev = async (expr) => (await send('Runtime.evaluate', { expression: expr, awaitPromise: true, userGesture: true, returnByValue: true })).result.result.value;
  await send('Runtime.enable'); await send('Log.enable'); await send('Page.enable');
  await send('Page.navigate', { url });
  await sleep(2000);
  const out = { micButton: await ev("!!document.getElementById('mic')") };
  await ev("document.getElementById('mic').click()");
  await sleep(2500);
  out.recording = await ev("document.getElementById('mic').className");
  await sleep(1500);
  await ev("document.getElementById('mic').click()");
  for (let i = 0; i < 40 && !(await ev("document.getElementById('msg').value")); i++) await sleep(250);
  out.msgValue = await ev("document.getElementById('msg').value");
  out.logLines = await ev("Array.from(document.querySelectorAll('#log .m')).map(function (e) { return e.className + ': ' + e.textContent; })");
  out.micAfter = await ev("document.getElementById('mic').textContent + (document.getElementById('mic').disabled ? ' (disabled)' : '')");
  out.errors = events.filter((e) => e.method === 'Runtime.exceptionThrown' || (e.method === 'Log.entryAdded' && ['error', 'warning'].includes(e.params.entry.level)))
    .map((e) => (e.params.entry ? e.params.entry.text + ' ' + (e.params.entry.url || '') : e.params.exceptionDetails.text + ' ' + JSON.stringify(e.params.exceptionDetails.exception && e.params.exceptionDetails.exception.description)));
  console.log(JSON.stringify(out, null, 1));
  ws.close(); process.exit(0);
})().catch((e) => { console.log('SCRIPT ERROR ' + e); process.exit(1); });
