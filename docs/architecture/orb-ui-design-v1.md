# ULTRON orb UI and local gateway: design v1 (architect agent 2026-12-11; orb scope + Canvas2D APPROVED by owner, DL-055; questions c-e still open)

Status: design only. No code, no install. Reference only (nothing copied): public MIT repo SAGAR-TAMANG/ultron-by-sagar-builds (Three.js shells, spiral core, bloom, amber on black, MediaPipe gestures that load WASM/model from CDNs).

## 1. Slice
- A DISPLAY-ONLY orb page served by a new local gateway (FastAPI/uvicorn, both already in requirements.txt; presence in runtime\python-agent is UNVERIFIED).
- State comes from the engine through a one-way in-process enum: `idle|listening|thinking|speaking|killed|unknown` plus `kill: active|clear|unknown`, served at `GET /state`, polled every 500 ms. No free text crosses this channel.
- The gateway holds no broker pipe handle, adds no broker op and no write route: the broker attack surface does not grow.
- Kill state = the engine's last broker result (E_KILLED, or pipe missing/failing). Missing or unparseable state shows `unknown` plus the KILL label, never `clear` (fail closed). The KILL state is a fixed DOM text banner, not only canvas colour.

## 2. Rendering
- Recommended: hand-written Canvas2D, zero dependencies (projected rotating wireframe shells, spiral core, orbiting points, `lighter` compositing + shadowBlur glow, two offset amber/red passes for chromatic aberration; pause on visibilitychange; honour prefers-reduced-motion).
- Rejected: vendored three.js (about 1 MB to review and hash-pin, ASSUMPTION; plus bloom addons; uses budget).
- Even Canvas2D needs the owner's approval as cosmetic UI scope (timebox 3 h, logged as P3 chat-UI hours, after G0 is signed).

## 3. Gateway rules
- Bind 127.0.0.1 only; per-start `secrets.token_urlsafe(32)`, compared with `hmac.compare_digest`; token passed in the URL #fragment, sent as `X-Ultron-Token`, then cleared with history.replaceState (ASSUMPTION: Edge/Chrome do not send fragments).
- Exact Host required; foreign Origin refused; `Sec-Fetch-Site` same-origin or absent; methods GET/HEAD only; routes exactly `/`, `/orb.js`, `/orb.css`, `/state`; assets loaded into a dict at start (never served from disk by path); SHA-256 pins in a test.
- Headers on EVERY response (200/401/404/405): `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'`, nosniff, Referrer-Policy no-referrer, Cache-Control no-store, COOP/CORP same-origin; no CORS headers ever; no CDN, inline script/style or eval.
- Client maps enum values to fixed labels and writes with `textContent` only.
- Refused requests go to the audit log; if the audit append fails the server refuses all requests.

## 4. Failing tests first (tests\security\test_gw_sec09.py, test_gw_plaintext.py; real uvicorn on an ephemeral 127.0.0.1 port, http.client)
1. `/state` without or with a wrong token -> 401, empty body (09-G0).
2. `Host: evil.test:<port>` -> 421/403 (DNS rebinding).
3. Foreign Origin or cross-site -> 403; OPTIONS 405; no Access-Control-Allow-Origin anywhere.
4. Socket bound to 127.0.0.1; LAN IP refused.
5. Route table equals the allowlist; POST/PUT/DELETE 405; gateway module never imports broker_pipe/broker_frames (AST).
6. Path traversal forms -> 404.
7. Hostile or unknown engine state -> `unknown`; E_KILLED or dead pipe -> kill active/unknown, never clear.
8. Identical security headers on 200/401/404/405.
9. Static lint of served assets: no innerHTML/outerHTML/insertAdjacentHTML/document.write/eval/Function(/string timers/on*=/inline script or style/http(s)://.
10. Asset hashes equal pins.
11. Audit write failure -> all requests refused.
Manual (UNVERIFIED until the owner looks): the KILL banner is visible in the browser.

## 5. Out of scope
Webcam/MediaPipe gestures (CDN loads, camera), voice, device control, any chat text in the orb.

## 6. Order and open questions for the owner
Gateway + tests can close 09-G0 and the plain-text rule, so they belong with the G0 closing work; the orb visuals come after G0 is signed.
(a) Approve the cosmetic orb as UI scope, 3 h timebox? (b) Canvas2D (recommended) or vendored three.js with a pinned hash? (c) Which account runs the gateway (ultron-agent?) and are FastAPI/uvicorn approved inside runtime\python-agent (loopback listen under the stage 3a firewall rules UNVERIFIED)? (d) Show the KILL banner also when the gateway cannot reach the engine (recommended yes)? (e) Close 09-G0 with this gateway, or wait for the full chat UI?
