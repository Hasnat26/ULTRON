<div align="center">

<img src="workspace/cover.svg" alt="ULTRON, a private local-first personal AI assistant project with owner-controlled tools" width="100%">

# ULTRON

**A security-first, local-first personal AI assistant learning project.**

![Private repository](https://img.shields.io/badge/Repository-Private-344054?style=for-the-badge&logo=github&logoColor=white)
![Python](https://img.shields.io/badge/Python-Project%20runtime-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Status](https://img.shields.io/badge/Status-Work%20in%20progress-d89a36?style=for-the-badge)

[Overview](#overview) · [Safety principles](#safety-principles) · [Project status](#project-status) · [Start here](#start-here)

</div>

---

## Overview

ULTRON is a personal learning and productivity project exploring a local-first AI assistant. The repository records its project charter, architecture decisions, implementation progress and verification evidence.

The project is intentionally developed in small, reviewed stages. It is an experimental work in progress—not a production-ready assistant.

## Safety principles

- Use only public or synthetic data; never include employer or customer material.
- Keep actions constrained, reviewable and owner-controlled.
- Require the relevant safety checks before enabling a capability.
- Keep credentials outside tracked files and use approved secret storage.
- Treat project status and test evidence as authoritative; do not infer readiness.

## Project status

The initial foundation is under development. Several capabilities and release checks remain incomplete. See the [current status](docs/STATUS.md) before making changes or drawing conclusions about what is ready.

## Start here

| Document | Purpose |
|---|---|
| [`docs/STATUS.md`](docs/STATUS.md) | Current project state, open work and handoff notes |
| [`docs/charter.md`](docs/charter.md) | Scope, data rules and project gates |
| [`docs/security/threat-model-v1.md`](docs/security/threat-model-v1.md) | Security assumptions and threat model |
| [`CLAUDE.md`](CLAUDE.md) | Repository-specific working rules |

## Scope

The current learning path covers a security foundation, a local chat experience, carefully gated tools and document intelligence using public or synthetic material. Features outside the approved charter stay out of scope until the project owner approves a new direction.
