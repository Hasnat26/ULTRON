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
| Real LLM replies via router | 🟡 In progress (a stub model answers today) |
| Memory, skills, watching your work | ⚪ Planned |

## 🗺️ Roadmap

- [x] Locked-down local chat page and launcher
- [x] Tool broker on its own account, job object, kill switch
- [x] Bangla speech to text, local, no cloud
- [x] Obsidian Command Interface design and live preview
- [ ] Obsidian UI in the real chat page
- [ ] Real replies through a free LLM router
- [ ] Long-term memory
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
