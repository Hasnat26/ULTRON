# PROJECT ULTRON — Obsidian Command Interface
## Visual Identity, User Interface & Experience Design Directive v1.0

**Owner:** MD. Abul Hasnat  
**Purpose:** Handoff to Claude CLI for review and incremental implementation.  
**Status:** Design specification and illustrative mockups; not a working backend or approved charter amendment.  
**Budget:** 0 BDT additional expenditure.  
**Target:** Lenovo Windows 11 Pro, Intel Core i5-1245U, 16 GB RAM, Intel Iris Xe, 1920×1200 display.

## 1. Objective

Create a practical personal AI interface that feels like a distinct digital intelligence living inside the owner's computer, not a generic administrative dashboard or chatbot wearing a dark theme. The experience must be professional, calm, precise and futuristic, with an original industrial robotic avatar, restrained cinematic motion and a useful command interface.

Express five capabilities: **Listen, Think, Observe, Act, Learn**. These must represent implemented functionality, not merely labels or animations. This directive complements the existing blueprint and charter and does not authorize changes to security, cost, installation, development order or owner decisions.

## 2. Original visual references and interactive preview

The first two PNGs are the original generated images from the previous ChatGPT discussion, supplied for atmosphere, not exact production assets. Remaining PNGs are newly reconstructed static wireframes of the previous conversation's designs; all data is illustrative.

### 2.1 Avatar appearance

![Original android reference](assets/01-android-reference.png)

Use metallic materials, mechanical precision, crimson illumination and dimensional depth as inspiration. Create an original symmetrical, angular gunmetal face, with mechanical eyes, subtle red circuit lines and a calm expression. Avoid an unnecessarily frightening persona. Do not copy Marvel's exact movie model or actor voice.

### 2.2 Laptop atmosphere

![Original laptop reference](assets/02-laptop-reference.png)

A dark workspace, luminous intelligent presence and an advanced but professional personal assistant. Do not reproduce an exact movie interface.

### 2.3 Interactive animation demo

Open [ULTRON_UI_Preview.html](ULTRON_UI_Preview.html) in Chrome or Edge after extracting the ZIP. The standalone HTML/CSS/JS preview has nine selectable avatar states, animated rings, eyes, mouth and waveform, navigation, startup and compact views. No API keys, server, external dependency or microphone permission is needed. The Mic, Send and STOP controls simulate visual states only. Do not deploy the prototype directly: integrate its design into the actual app and its real backend events. JavaScript syntax was checked, but live browser rendering could not be tested in the preparation environment.

## 3. Main Command Center

![Command Center mockup](assets/03-command-center.png)

Design for the 1920×1200 laptop display and make the layout responsive.

- **Top bar:** ULTRON logo, actual operational/connection state, and emergency STOP linked to the existing authorized KillSwitch. Show cancellation pending until confirmed, and do not falsely report success.
- **Left navigation (about 220px):** Command Center, Conversation, My Projects, Task Manager, Memory, Skills & Learning, Activity Monitor, System Health, Settings. Hide unavailable features or explicitly mark them planned.
- **Center (flexible):** avatar, real state label, current task summary, conversation history, bilingual text input, mic, Send, optional voice-output toggle, actual waveform. Keep the input easily accessible and allow conversation space to expand.
- **Right (about 300px):** live CPU, RAM, disk availability, battery and network; FreeLLMAPI / auto provider, request count, verified quota where available, cost status, current task and pending approval count. Unknown values must say unavailable or unverified; no fake metrics.
- **Local status:** show verified broker health, microphone/observer status, and meaningful errors.

At small widths collapse navigation and relocate telemetry below the conversation or to System Health. Keep labels readable, keyboard focus visible, and state information accessible without reliance on color alone.

## 4. Visual system

| Token | Hex | Use |
|---|---|---|
| Obsidian Black | #080B10 | Main background |
| Gunmetal | #151C26 | Panels; #10151D alternate |
| Technical border | #283442 | Thin restrained dividers |
| ULTRON Crimson | #FF304C | Signature accent |
| Intelligence Blue | #35A5FF | Reasoning |
| Operational Green | #30DCA0 | Verified operation |
| Approval Amber | #FFB547 | Approval and warnings |
| Platinum White | #E4EAF2 | Main text |
| Secondary | #8996A6 | Supporting text |

Use Segoe UI/system fonts and available Bengali fonts. No paid fonts, images, icons or external CDN. Prefer readable typography, subtle holographic elements, technical borders, restrained animation, and generous spacing. Avoid neon overload and game-like visuals.

## 5. Avatar and animation system

![Avatar states](assets/09-avatar-states.png)

The original geometric avatar or locally stored original static image should be enhanced with lightweight CSS/SVG. No real-time 3D engine. The avatar responds to actual application state.

| State | Visual design | Behavior |
|---|---|---|
| STANDBY | Dim crimson eyes, subtle rings, almost still waveform | Awaiting instruction |
| LISTENING | Bright crimson, visible microphone status and active waveform | Real mic input only; stop when disabled |
| THINKING | Blue glow, slow rotating rings | Real model request in progress |
| SPEAKING | Crimson mouth glow and audio waveform | Actual audio playback; stop on interruption |
| EXECUTING | Green accents, task and tool label | Real authorized operation |
| AWAITING APPROVAL | Amber glow and clear pending message | Direct owner to separate approval console |
| ERROR | Amber warning and concise error/recovery text | Actual error |
| STOPPED | Grey eyes, no moving animation | Confirmed cancellation, unresolved processes disclosed |
| OFFLINE | Muted grey, local-only indicator | Cloud unavailable; supported deterministic tools still available |

Motion requirements:
- Use opacity, transforms and lightweight CSS/SVG transitions, not constant expensive rendering.
- Drive production waveform from actual microphone input or audio playback (e.g. Web Audio API); demo bars are illustrative only.
- Respect reduced motion, visibility, resource settings and owner preference. Stop unnecessary animation when hidden.
- Listening indicator always visible during recording; no hidden recording.
- Push-to-talk transcription goes into input, owner presses Send under C2 policy.
- Conversation mode, interruption and wake word depend on approved voice milestones. Wake word disabled by default.
- Define explicit state transitions for mic start/stop, request start/end/error, playback start/end/interruption, tool start/end, approval pending/resolved, stop requested/confirmed, offline/online. Cancellation and safety/approval states take priority; unknown status must be explicit.
- Keep the avatar calm and responsive. Use local image assets or the geometric SVG example, not a movie character clone.

## 6. Additional screens

### 6.1 Memory & Learning Center

![Memory Center](assets/04-memory-center.png)

Show approved vs proposed local memories, categories (personal, project, procedural, experience, improvement), sources and timestamps, search, edit, delete and export. Include approved skills, proposed workflows, test results, prior failures and lessons. Approval follows existing policy; do not upload the full memory database.

### 6.2 Task Execution Center

![Task Center](assets/05-task-center.png)

Queued, running, completed, failed and cancelled tasks; actual execution steps, selected tool, elapsed time, verification evidence and approval dependencies. No fake progress. Sensitive approval remains in separate console.

### 6.3 System Health Center

![System Health](assets/06-system-health.png)

Actual CPU/RAM/disk/battery/network metrics, broker and service status, verified provider status, request and quota usage where available, cost guard, security state and redacted logs. Values shown in the preview are illustrative. 500 requests is a proposed internal ceiling, not an actual provider quota or an assurance of zero billing.

### 6.4 Other screen specifications

- **Conversation:** searchable history, text/voice transcript, distinguish user and ULTRON, show failed transcription or interrupted playback.
- **My Projects:** approved workspaces, GitHub information only when actual integration is enabled, project status and recent tasks.
- **Skills & Learning:** approved skills, proposed workflows, tests, success/failure history and suggested improvements; never self-modify permissions.
- **Activity Monitor:** approved local metadata, explicit opt-in, pause and exclusion/retention controls. No hidden recording, keystrokes, clipboard, passwords or sensitive screens.
- **Settings:** Bengali/English, voice input/output, speed, conversation mode, silence threshold, optional wake word (off), animation intensity, reduced motion, data retention and approved workspace settings. Only expose controls wired to supported backend state.

## 7. Startup experience

![Startup screen concept](assets/07-startup.png)

Optional Windows startup integration requires separate permission. Do not change it in this UI assignment.

1. Reveal ULTRON logo.
2. Initialize core.
3. Check actual system resources.
4. Verify Tool Broker.
5. Check approved memory availability.
6. Check intelligence gateway.
7. Open Command Center.

Use actual outcomes, not a canned sequence of green checkmarks. Provide Skip and no artificial startup delay. If a service fails, identify the failure. Optional voice greeting after authorized TTS milestone: “Good evening, Hasnat. I'm ready for your instructions.” / “শুভ সন্ধ্যা, হাসনাত। আমি প্রস্তুত। আজ কী নিয়ে কাজ করতে চান?” Say all systems operational only if verified.

## 8. Future Compact Assistant Mode

![Compact assistant](assets/08-compact.png)

A small optional companion window for other work: original avatar or orb, mic, current task, expand and stop. Keep it on the future roadmap. Do not create an always-on-top desktop hub or change system startup without separate authorization.

## 9. Hardware and architecture constraints

- Preserve existing repository, Python core version, HTML/CSS/JS UI, broker, separate approval console, audit chain, workspace boundaries, CSP and pinned asset hashes.
- Development through Claude CLI and PowerShell. Claude Desktop integration not required; Claude CLI remains development-only under current charter.
- Runtime FreeLLMAPI auto under authorized zero-cost policy. No local generative LLM, billing, paid fallback or unauthorized provider changes.
- Use HTML5, CSS3, vanilla JavaScript, SVG, optional Canvas 2D, Web Audio API; locally hosted assets.
- Avoid Electron, Unity, Unreal, heavy 3D, large frameworks and paid assets. Do not loosen CSP or invalidate asset integrity checks for visual convenience.
- No raw credentials or sensitive logs shown. Do not grant new tool access merely for telemetry.
- Benchmark actual incremental RAM/CPU usage on target laptop. Blueprint resource goals remain targets rather than measurements. Ensure normal work and speech recognition remain responsive.
- Do not install anything or change security/power/startup settings outside approvals. Never introduce additional financial cost.

## 10. Implementation stages

A. Existing UI inspection, design specification and static mockup.  
B. Lightweight theme and current chat UI improvement.  
C. Real state-driven avatar and voice visualization as backend voice features arrive.  
D. Functional navigation, memory, task and system panels as corresponding capabilities become available.  
E. Future startup and compact assistant mode, separately approved.

Do not delay the approved functional roadmap for decorative work. Preserve completed work, use existing repository structure, implement incrementally and run relevant tests.

## 11. Acceptance criteria

- Recognizable original ULTRON identity, practical command interface and responsive layout at target display.
- Bengali/English text renders correctly. Visible focus and usable keyboard/mouse navigation.
- All operational readings originate from real backend state or are marked unknown/unavailable. No fake production telemetry.
- Real audio state only during mic/playback; C2 transcript does not auto-send.
- Separate approval console preserved. STOP calls actual KillSwitch, reports cancellation truthfully.
- No additional financial cost, remote visual dependencies, local LLM or unauthorized installation.
- CSP and asset integrity intact; no secrets exposed.
- Reduced motion and hidden-window animation pause supported.
- Existing tests pass; actual UI and resource measurements verified on target machine.
- Planned features hidden or clearly identified; completed features demonstrated individually.

## 12. Instructions to Claude CLI

Read this Markdown document and inspect the supplied assets and HTML preview. Use PNGs as visual references and the HTML as a standalone design demonstration, not production code. Inspect the current repository, actual charter, existing UI, approved milestones and decision log. Reconcile the design with existing decisions.

Before changing the repository, provide:

1. Current UI architecture assessment.
2. Proposed visual specification, layout and original avatar strategy.
3. Responsive behavior.
4. Avatar state transitions and required real backend events/data.
5. Performance and resource assessment.
6. Security, CSP and asset hash compatibility.
7. Staged implementation plan mapped to current milestones.
8. Estimated effort and dependencies.
9. Existing files requiring modification and test strategy.
10. Owner decisions requiring approval.

Do not blindly implement the demo. Explain technical disagreements and suggest simpler alternatives. Do not edit or push the repo during design review; do not install or change charter without required approvals. After approval, implement incrementally, test and document. Preserve CLI-only development, FreeLLMAPI auto, no local LLM, zero expenditure, owner control and existing repository. Functionality takes priority over decorative effects.

The final experience should feel like a real digital intelligence system: **ULTRON — Obsidian Command Interface**.

## 13. Handoff

Keep this Markdown document, ULTRON_UI_Preview.html and the assets directory together. The ZIP contains the complete folder. Earlier generic chat image-search inspirations are represented by new local mockups rather than exact downloaded images. These are reference assets, not proof of completed features.
