<div align="center">

# ULTRON

### A personal AI assistant for Windows, local-first, voice-ready (Bangla + English), with an Obsidian Command Interface

[**Live UI demo**](https://hasnat26.github.io/ULTRON/design/ULTRON_Visual_Design/ULTRON_UI_Preview.html) · [Design directive](docs/design/ULTRON_Visual_Design/ULTRON_UI_Design_Directive.md) · [Vision blueprint](docs/ultron-vision-blueprint.md)

![ULTRON Command Center](docs/design/ULTRON_Visual_Design/assets/03-command-center.png)

</div>

## What it is

ULTRON is a personal assistant that runs on your own laptop. The chat page is served only on `127.0.0.1`, voice is transcribed locally, and every action on the computer goes through a separate tool broker with its own Windows account and a kill switch. The brain is any OpenAI-compatible LLM router, so it can run on free models.

## Status (honest)

| Part | State |
|---|---|
| Obsidian Command Interface | Design and interactive preview done; moving into the real chat page |
| Local chat page (127.0.0.1, strict CSP, no CDN) | Working |
| Voice input, Bangla + English (faster-whisper small, CPU) | Working, speed tuning in progress |
| Tool broker on a separate Windows account + kill switch | Working |
| Real LLM replies via an OpenAI-compatible router | In progress (chat uses a stub model today) |
| Memory, skills, watching your work | Planned |

## Design gallery

These are design mockups. Numbers in them are illustrative, not live data.

| | |
|---|---|
| ![Memory center](docs/design/ULTRON_Visual_Design/assets/04-memory-center.png) | ![Task center](docs/design/ULTRON_Visual_Design/assets/05-task-center.png) |
| ![System health](docs/design/ULTRON_Visual_Design/assets/06-system-health.png) | ![Startup](docs/design/ULTRON_Visual_Design/assets/07-startup.png) |
| ![Compact mode](docs/design/ULTRON_Visual_Design/assets/08-compact.png) | ![Avatar states](docs/design/ULTRON_Visual_Design/assets/09-avatar-states.png) |

## Design principles

- Avatar states come from real backend events only: standby, listening, thinking, speaking, error, stopped.
- No fake metrics. A panel with no real data says "planned" or "unavailable".
- No CDN, pinned asset hashes, strict Content Security Policy.
- Reduced-motion support and animation pause in hidden tabs.

## Stack

Python standard library server, plain JavaScript UI, faster-whisper for speech to text, PowerShell launcher and security scripts for Windows 11.

## Contributing

Ideas, issues and pull requests are welcome. If you like the design, a star helps others find it.

## License

MIT for ULTRON's own code and design files. Vendored code in `vendor/` keeps its own license and notice.