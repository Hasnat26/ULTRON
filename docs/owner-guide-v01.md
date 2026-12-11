# ULTRON v0.1 owner guide (2026-12-11)

## Start (one command, normal PowerShell, NOT admin)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\run-ultron.ps1
```
1. It checks things (engine ACL CLEAN, no KILL flag, no broker running). If a check fails it says STOPPED and starts nothing.
2. Windows asks for two passwords, one at a time: `ultron-broker`, then `ultron-agent`. You type them there; nothing stores or shows them.
3. Expect: `OK: broker READY (pid N)`, `OK: engine READY (pid N, port P)`, then the chat address `http://127.0.0.1:P/#...` and your browser opens.
4. Chat page: orb in the background, chat box at the bottom. Try: `list files`, `create hello.txt with my first file`, `read hello.txt`, `read ..\x` (denied by the broker), `create hello.txt with again` (denied: no overwrite), `delete hello.txt` (not available).
5. The tool lines above each answer show what the broker decided (allowed / DENIED by broker: code).

## Stop
Press Enter in the launcher window, or click STOP on the page (engine only), or:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stop-ultron.ps1
```
Emergency: the kill switch `schtasks /run /tn ULTRON\KillSwitch` (also sets the KILL flag; delete `D:\ULTRON\runtime\kill\KILL` yourself before the next start, after you checked why).

## If something goes wrong
Stop, do not retry in a loop. Read `D:\ULTRON\logs\ultron-run-<stamp>.broker.err` and `.engine.err` and tell Claude. Most likely first-run finding (UNVERIFIED): the agent account may not be allowed to listen on 127.0.0.1 under the firewall rules; the engine's `.err` would say so.

## Real model (optional, later): Ollama, local
The engine can talk to a local Ollama (127.0.0.1:11434 only). Nothing is installed by Claude. To switch it on you:
1. Install Ollama yourself (https://ollama.com), then in a normal prompt: `ollama pull llama3.2:3b` (about 2 GB; this PC has 16 GB RAM and no dedicated GPU, so answers are slow but work).
2. Start ULTRON with `-Model ollama:llama3.2:3b`:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\run-ultron.ps1 -Model ollama:llama3.2:3b
```
Small models follow the tool format badly; if a reply looks like noise, that is the model, not the security layer (the broker still decides everything). Only public or synthetic files in `workspace\`.
Free web APIs (e.g. the Gemini key on this PC) are NOT used: the engine account has no internet by design, and a broker-side model gateway is not built.
