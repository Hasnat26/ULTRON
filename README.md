<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:080B10,55:151C26,100:FF304C&height=230&section=header&text=ULTRON&fontSize=90&fontColor=E4EAF2&fontAlignY=38&animation=fadeIn&desc=Obsidian%20Command%20Interface&descSize=20&descAlignY=62" width="100%" alt="ULTRON"/>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=22&pause=1200&color=FF304C&center=true&vCenter=true&width=760&lines=Local-first+AI+assistant+for+Windows;Talks+in+Bangla+and+English;Runs+on+free+LLM+routers;Every+action+behind+a+kill+switch" alt="typing"/>

<p>
<a href="https://hasnat26.github.io/ULTRON/design/ULTRON_Visual_Design/ULTRON_UI_Preview.html"><img src="https://img.shields.io/badge/LIVE%20DEMO-Open%20the%20interface-FF304C?style=for-the-badge&logo=githubpages&logoColor=white" alt="Live demo"/></a>
<a href="https://github.com/Hasnat26/ULTRON/stargazers"><img src="https://img.shields.io/github/stars/Hasnat26/ULTRON?style=for-the-badge&color=35A5FF&logo=github" alt="Stars"/></a>
</p>

<p>
<img src="https://img.shields.io/badge/Windows%2011-0078D6?style=flat-square&logo=windows11&logoColor=white" alt="Windows 11"/>
<img src="https://img.shields.io/badge/Python-3.14-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python"/>
<img src="https://img.shields.io/badge/Voice-faster--whisper-30DCA0?style=flat-square" alt="faster-whisper"/>
<img src="https://img.shields.io/badge/Bangla-%E0%A6%AC%E0%A6%BE%E0%A6%82%E0%A6%B2%E0%A6%BE-FFB547?style=flat-square" alt="Bangla"/>
<img src="https://img.shields.io/badge/CDN-none-151C26?style=flat-square" alt="No CDN"/>
<img src="https://img.shields.io/badge/status-alpha-FF304C?style=flat-square" alt="Alpha"/>
<img src="https://img.shields.io/github/license/Hasnat26/ULTRON?style=flat-square&color=283442" alt="License"/>
<img src="https://img.shields.io/github/last-commit/Hasnat26/ULTRON?style=flat-square&color=8996A6" alt="Last commit"/>
</p>

<br/>

<img src="docs/design/ULTRON_Visual_Design/assets/03-command-center.png" width="100%" alt="ULTRON Command Center"/>

<sub><i>Command Center, the main screen of the Obsidian Command Interface</i></sub>

</div>

<br/>

## ⚡ What is ULTRON

**ULTRON is a personal AI assistant that lives on your own laptop.** You talk to it in Bangla or English, it answers through any OpenAI-compatible LLM router (free models included), and anything it does on the computer goes through a separate tool broker that runs under its own Windows account and stops instantly with a kill switch.

<table>
<tr>
<td width="33%" valign="top">

### 🛡️ Local-first
Chat page served only on `127.0.0.1`. Strict Content Security Policy, pinned asset hashes, no CDN, no telemetry.

</td>
<td width="33%" valign="top">

### 🎙️ Bangla voice
Speech to text with faster-whisper on the CPU. Language forced to Bangla by default, English on demand. Text lands in the box; nothing is sent without you.

</td>
<td width="33%" valign="top">

### 🧠 Free brain
Any OpenAI-compatible router, such as FreeLLMAPI with automatic model routing. Swap providers without touching the UI.

</td>
</tr>
<tr>
<td width="33%" valign="top">

### 🔐 Tool broker
Actions run in a separate process under a dedicated Windows account, inside a job object, with an audit log.

</td>
<td width="33%" valign="top">

### 🛑 Kill switch
One STOP ends the broker, blocks its network and leaves a flag that keeps it down until you clear it.

</td>
<td width="33%" valign="top">

### 🎨 Obsidian UI
Black, gunmetal and crimson. An original geometric avatar whose states come from real events only.

</td>
</tr>
</table>

## 🖼️ Gallery

<div align="center">
<table>
<tr>
<td align="center"><img src="docs/design/ULTRON_Visual_Design/assets/04-memory-center.png" width="100%" alt="Memory Center"/><br/><b>Memory Center</b></td>
<td align="center"><img src="docs/design/ULTRON_Visual_Design/assets/05-task-center.png" width="100%" alt="Task Center"/><br/><b>Task Center</b></td>
</tr>
<tr>
<td align="center"><img src="docs/design/ULTRON_Visual_Design/assets/06-system-health.png" width="100%" alt="System Health"/><br/><b>System Health</b></td>
<td align="center"><img src="docs/design/ULTRON_Visual_Design/assets/07-startup.png" width="100%" alt="Startup"/><br/><b>Startup</b></td>
</tr>
<tr>
<td align="center"><img src="docs/design/ULTRON_Visual_Design/assets/08-compact.png" width="100%" alt="Compact mode"/><br/><b>Compact mode</b></td>
<td align="center"><img src="docs/design/ULTRON_Visual_Design/assets/09-avatar-states.png" width="100%" alt="Avatar states"/><br/><b>Avatar states</b></td>
</tr>
</table>
<sub>Design mockups. Figures shown in them are illustrative, not live data.</sub>
</div>

## 🚀 Quick start

> **What is tested.** Chat (FreeLLMAPI) and memory are working and have been tested by the owner. Tasks, reminders, drafts, sites and document reading are built and pass the automated tests (1606), but have **not yet been tested by the owner**. Expect rough edges there.
>
> **Current limits (read before you start).** The setup scripts are hard-wired to the author's machine: the repo must live at `D:\ULTRON` (so you need a `D:` drive), Python 3.14 must be the per-user install, and 50 of the 59 scripts check that your Windows account is named `hasna`. On any other account name those checks stop the script before it changes anything. Making them account-neutral is not done yet. The order below was derived from each script's header and the launcher's checks; it has **not** been run end to end on a clean PC.

### 1. Prerequisites
- Windows 11, a local administrator account (Admin is needed for the isolation scripts in step 4), **Windows PowerShell 5.1** (`powershell.exe`, not `pwsh`).
- **Python 3.14.10**, installed "for me only" from python.org (default per-user location). Check with `py -3.14 --version`.
- **Git**.
- **FreeLLMAPI** running on `127.0.0.1:31415` with its own API key (set up on its own project page; ULTRON only calls it at `http://127.0.0.1:31415/v1` and uses free models only).

### 2. Clone
```powershell
git clone https://github.com/Hasnat26/ULTRON.git D:\ULTRON
cd D:\ULTRON
New-Item -ItemType Directory D:\ULTRON\workspace | Out-Null   # git-ignored, the stage 2 script needs it
```

### 3. Python environment
```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
# optional, to run the tests: .\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements-dev.txt; .\.venv\Scripts\python.exe -m pytest -q
```

### 4. Two local accounts and isolation (Admin, one script at a time)
ULTRON runs the engine as `ultron-agent` and the tool broker as `ultron-broker`, two standard Windows accounts, so the model cannot touch your files. Every script below opens its own admin window (click **Yes** on the UAC prompt), prints what it will do, and waits for you to type `YES`. **If any script prints FAIL or STOPPED, stop and read it; do not retry in a loop.** Transcripts go to `D:\ULTRON\logs\`. Start each one from a normal PowerShell with:

```powershell
function Start-Admin($name, $extra = @()) { Start-Process powershell.exe -Verb RunAs -ArgumentList (@('-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File',"D:\ULTRON\scripts\$name") + $extra) }
```

| # | Script (Admin unless noted) | What it does |
|---|---|---|
| 1 | `Start-Admin stage1-accounts-and-runtime.ps1` | Creates `ultron-agent` and `ultron-broker` (it asks you to choose and confirm two passwords; keep them, the launcher asks for them later) and copies Python into `runtime\python-agent` and `runtime\python-broker` |
| 2 | `Start-Admin stage2-acls.ps1`, then `Start-Admin stage2-verify.ps1` | Folder permissions: the agent account is denied almost everything, the broker may write only the workspace and audit |
| 3 | `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s4-audit-append-probe.ps1` (**normal, not Admin**), then `Start-Admin s4-acls.ps1 @('-ProbeVerdict','<verdict>')` | Audit log is append-only. Use the verdict the probe prints on its `PROBE VERDICT:` line (`NATIVE-APPEND-ONLY` or `PYTHON-APPEND-OK`; any other value is refused) |
| 4 | `Start-Admin s5-sidfile.ps1`, then `Start-Admin s5-state-apply.ps1` | Pins the two account identities and creates the broker state folder |
| 5 | `Start-Admin stage4-kill-apply.ps1`, then `Start-Admin stage4-kill-task.ps1` | Locks the scripts folder and creates the emergency kill switch (`schtasks /run /tn ULTRON\KillSwitch`) |
| 6 | `Start-Admin memory-acl-apply.ps1` | Folders for memory |
| 7 | `Start-Admin todo-acl-apply.ps1` | Folder for tasks and reminders (`-VerifyOnly` only checks, still needs Admin) |

Optional extra hardening the author also ran, not needed to chat: `stage3a-firewall-apply.ps1`, `s1-firewall.ps1`, `s56-batch-apply.ps1`, `kill-copy-apply.ps1`, `kill-task-harden.ps1`. Every script has an undo (`*-rollback.ps1`); each header says how to run it.

### 5. Store your FreeLLMAPI key
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\llm-key-set.ps1
```
Normal PowerShell, not Admin. It asks for the key with hidden input and saves it to `runtime\secrets\llm.key`, readable only by you, SYSTEM, Admins and the broker. The key is never printed, logged or committed. Run it again to replace the key.

### 6. Start ULTRON
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\run-ultron.ps1 -Model freellm
```
Normal PowerShell, not Admin. To check everything without starting anything, add `-DryRun`: it should end with `DRY RUN: all read-only checks passed`. A real start asks for the `ultron-broker` and `ultron-agent` passwords from step 1 in Windows' own prompts, prints `broker READY` and `engine READY`, and opens the chat page in your browser. Stop with Enter in that window, the STOP button, or `scripts\stop-ultron.ps1`.

### 7. First messages to try
Working and owner-tested:
- `hello`, then any question (answered by FreeLLMAPI)
- `list files`, `create hello.txt with my first file`, `read hello.txt` (each tool line shows what the broker allowed or denied)
- `remember that my printer is on the second floor`, `what do you remember`, `forget <id>`

Built, tests pass, **not yet owner-tested**:
- `add task buy milk due friday`, `list tasks`, `done <id>`, `remind me in 10 minutes to stretch`, `what's due today`
- `draft email to my landlord about the tap` (shows a **Copy** button; nothing is ever sent)
- `open notepad`, `open gmail` (sites come from `policy\computer.json`)
- `summarise notes.txt` after putting the file in `workspace\inbox` (create that folder yourself; PDF, docx, xlsx, txt and md up to 10 MB)

## 🏗️ Architecture

```mermaid
flowchart LR
    U([You]) -- voice / text --> UI[Obsidian chat page<br/>127.0.0.1]
    UI -- audio --> STT[STT service<br/>faster-whisper]
    STT -- text --> UI
    UI --> E[ULTRON engine<br/>own Windows account]
    E -- llm.ask --> B[Tool broker<br/>own Windows account]
    B --> R[(OpenAI-compatible<br/>LLM router)]
    B --> T[Desktop tools<br/>allow-listed apps]
    K{{Kill switch}} -. stops .-> B
    K -. stops .-> E
    classDef red fill:#FF304C,stroke:#FF304C,color:#fff
    classDef dark fill:#151C26,stroke:#283442,color:#E4EAF2
    class K red
    class UI,STT,E,B,R,T dark
```

## 📊 Status

| Part | State |
|---|---|
| Obsidian Command Interface | 🟡 Design and live preview done, moving into the real chat page |
| Local chat page (127.0.0.1, strict CSP) | 🟢 Working |
| Voice input, Bangla + English | 🟢 Working, speed tuning in progress |
| Tool broker + kill switch | 🟢 Working |
| Real LLM replies via router (FreeLLMAPI) | 🟢 Working, owner-tested |
| Memory | 🟢 Working, owner-tested |
| Tasks, reminders, drafts, sites, document reading | 🟡 Built, tests pass, not yet owner-tested |
| Skills, watching your work | ⚪ Planned |

## 🗺️ Roadmap

- [x] Locked-down local chat page and launcher
- [x] Tool broker on its own account, job object, kill switch
- [x] Bangla speech to text, local, no cloud
- [x] Obsidian Command Interface design and live preview
- [ ] Obsidian UI in the real chat page
- [x] Real replies through a free LLM router
- [x] Long-term memory
- [ ] Skills and watching your work
- [ ] Spoken replies

## 🧩 Built with

<p>
<img src="https://img.shields.io/badge/Python-stdlib%20server-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
<img src="https://img.shields.io/badge/JavaScript-plain-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="JavaScript"/>
<img src="https://img.shields.io/badge/PowerShell-launcher-5391FE?style=for-the-badge&logo=powershell&logoColor=white" alt="PowerShell"/>
<img src="https://img.shields.io/badge/faster--whisper-STT-30DCA0?style=for-the-badge" alt="faster-whisper"/>
</p>

## 🤝 Contributing

Ideas, issues and pull requests are welcome. If the design caught your eye, a ⭐ helps others find it.

<div align="center">

<a href="https://star-history.com/#Hasnat26/ULTRON&Date"><img src="https://api.star-history.com/svg?repos=Hasnat26/ULTRON&type=Date&theme=dark" width="640" alt="Star history"/></a>

<br/><br/>

**MIT licensed.** Vendored code in `vendor/` keeps its own license and notice.

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:FF304C,45:151C26,100:080B10&height=120&section=footer" width="100%" alt=""/>

</div>
