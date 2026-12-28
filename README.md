<div align="center">
<img src="./assets/veklom-logo.svg" alt="VEKLOM" width="240" />

# Veklom ActiveCore

### Local-first Stateful Agent Cloud unifying CoW branching, isolated Python, Ollama/BYOK AI routing, and governed runtime controls.

A VEKLOM Technology Product

[Website](https://veklom.com/) |
[Architecture](./ARCHITECTURE.md) |
[Edition Guide](./EDITION_OPERATING_MANUAL.md) |
[Security](./SECURITY.md) |
[Manifest](./veklom.yaml)
</div>

---

# 01. Corporate & Product Identity

| Field | Value |
|---|---|
| Legal Entity | Veklom Inc. |
| Jurisdiction | Canada (Ontario) |
| Corporate Statute | Canada Business Corporations Act (CBCA) |
| Product | Veklom ActiveCore |
| Product ID | VKLM-ACTIVECORE-001 |
| Division | Active Data & Stateful Agent Cloud |
| Repository Type | Source & Distribution |
| Product Version | 3.0.0 |
| Documentation Version | 1.0.0-draft (VGS-004) |
| Development Status | PREVIEW |
| Verification Status | DEVELOPER_VERIFIED |
| Ownership Status | PENDING_VERIFICATION |
| License | Apache-2.0 |
| Maintainer | `anthony@veklom.com` |
| Last Reviewed | `2026-12-28` |

Corporate identity verification:
- Legal name: **Veklom Inc.**
- Incorporation number: **CBCA #1846466-9** (CRA BN: `731336178 RC0001`)
- Corporate record reference: [Corporations Canada Federal Search (#18464669)](http://ised-isde.canada.ca/cc/lgcy/fdrlCrpDtls.html?corpId=18464669&locale=en_CA)
- Verification date: `2026-12-28`

Corporate identity does not establish ownership of every asset contained in this repository.

---

# 02. Executive Overview

## What is Veklom ActiveCore?
Veklom ActiveCore is a self-contained desktop and local server runtime (`127.0.0.1:9500`) built for developers and engineering teams deploying stateful AI agents. It combines Copy-on-Write (CoW) SQLite workspace branching and binary rollback, isolated Python 3.12 execution, 1-click local Ollama and OpenAI-compatible Bring-Your-Own-Key (BYOK) AI provider switching, a PTX-to-CPU x86-64 compilation pipeline, and ASD/ACSC ISM-aligned runtime security controls (strict CSP, default-deny Electron outbound firewall, tamper-evident SHA-256 audit chain). ActiveCore v3.0.0 is currently in **PREVIEW** status with developer-verified automated test suites and packaged Windows x64 binaries.

## Why does it exist?
AI agent stacks are typically fragmented across separate cloud databases, remote sandboxes, and proprietary APIs — introducing cold-start latency, runaway token costs, and data-exfiltration risk. ActiveCore consolidates stateful branching, local execution, and governed AI routing onto one local-first control plane.

## Who is it for?
- Solo developers, indie builders, and AI engineers who want a 1-click local sandbox with zero cloud hosting cost.
- Security-conscious teams requiring local Ollama execution, default-deny egress, and verifiable audit trails.
- Enterprise evaluators piloting Veklom ActiveCore Standalone before expanding to Veklom Sovereign Suite.

## Who is it not for?
- Teams requiring multi-host distributed Redis locking, remote GPU cluster scheduling, or live production Postgres/MySQL write-delta proxying out of the standalone `.exe` (those capabilities live in **Veklom Sovereign Suite** — see [EDITION_OPERATING_MANUAL.md](./EDITION_OPERATING_MANUAL.md)).

---

# 03. Problem, Solution & Differentiation

## The Problem
Running autonomous agents against local or enterprise state without isolation leads to unrecoverable mutations, credential leakage, and unpredictable cloud bills.

## The VEKLOM Approach
ActiveCore binds strictly to `127.0.0.1`, isolates every workspace branch in its own CoW SQLite file with binary snapshots, enforces a 50% physical RAM CoW ceiling with FDP/NOMAD tiered memory controls, and routes intra-node hot paths separately from cross-host batched settlement.

## Differentiation

| Capability | VEKLOM Approach | Evidence |
|---|---|---|
| Local-First Stateful Branching | CoW SQLite branching + binary rollback with zero cloud dependency | `VKLM-EVD-001` |
| Zero-Key Local AI + BYOK | Auto-detects local Ollama (`127.0.0.1:11434/v1`) + 1-click OpenAI-compatible BYOK presets | `VKLM-EVD-002` |
| PTX-to-CPU x86-64 Pipeline | Uniform-instruction scalarization + 64B-aligned CPU heap mapping + native GCC x86-64 execution | `VKLM-EVD-003` |
| FDP + NOMAD Tiered Memory | Isolated Reclaim Unit stream tagging (`WAF 1.00`) + O(1) clean-shadow discards (`4.14x` benchmark speedup) | `VKLM-EVD-004` |

No competitive superiority is implied without documented comparative testing.

---

# 04. Capabilities & Maturity

| ID | Capability | Status | Evidence |
|---|---|---|---|
| VKLM-CAP-001 | CoW SQLite Branching & Binary Rollback | VERIFIED | [verify-packaged-exe.mjs](./tests/verify-packaged-exe.mjs) |
| VKLM-CAP-002 | Ollama-First & OpenAI-Compatible BYOK AI Router | VERIFIED | [e2e-ai-ollama.mjs](./tests/e2e-ai-ollama.mjs) |
| VKLM-CAP-003 | PTX-to-CPU x86-64 Compilation Pipeline | VERIFIED | [ptxToCpuPipeline.test.ts](./src/server/ptxToCpuPipeline.test.ts) |
| VKLM-CAP-004 | CoW 50% RAM Cap + FDP/NOMAD Tiered Memory | VERIFIED | [fdpNomadTieringEngine.test.ts](./src/server/fdpNomadTieringEngine.test.ts) |
| VKLM-CAP-005 | EV Code-Signed Windows/macOS/Linux Installers | PLANNED | N/A |

A `VERIFIED` designation reflects developer-run reproducible tests within the documented scope and does not constitute independent certification or production readiness.

---

# 05. System Architecture

See [ARCHITECTURE.md](./ARCHITECTURE.md) and [SOVEREIGN_BRIDGE_MANIFEST.json](./SOVEREIGN_BRIDGE_MANIFEST.json).

| Component | Responsibility | Interface |
|---|---|---|
| Hardened Electron Shell (`desktop/electron-main.cjs`) | Sandboxed UI, default-deny outbound firewall, CSPRNG session token injection | Local IPC / `http://127.0.0.1:9500` |
| Express v3 Control Plane (`server.ts`, `src/server/v3Router.ts`) | CoW SQLite, Python sandbox, AI/Ollama router, PTX-to-CPU, CoW/FDP memory, MCP | REST `/api/v3/*` & JSON-RPC 2.0 `/api/v3/mcp` |
| 3D Spatial OS Frontend (`src/App.tsx`, `src/components/os/`) | Real-time 3D telemetry, AI Models modal, Compliance Hub | React + Vite + Three.js |

---

# 06. Product Boundaries & Limitations

## Supported
- Windows 10/11 x64 (Portable `.exe` and Node.js 22+ source) and Linux x64 / WSL2.
- Local Ollama (`127.0.0.1:11434`) and OpenAI-compatible BYOK endpoints.

## Not Supported
- Distributed multi-host Redis locking or remote GPU cluster bursting in Standalone edition.

## Known Limitations

| ID | Limitation | Impact | Mitigation |
|---|---|---|---|
| VKLM-LIM-001 | Single-node Standalone scope | No multi-host production clustering | Upgrade to Veklom Sovereign Suite |
| VKLM-LIM-002 | Unsigned `.exe` preview binaries | Windows SmartScreen prompt | Verify against `SHA256SUMS.txt` |

---

# 07. System Requirements

| Requirement | Specification |
|---|---|
| Operating System | Windows 10/11 (x64) or Linux x64 (Ubuntu 24.04 / WSL2) |
| CPU | 64-bit x86_64 (4+ cores recommended) |
| Memory | 8 GB RAM minimum (16 GB recommended for local Ollama) |
| Storage | 2 GB free disk space |
| Runtime | Node.js >= 22.12 LTS (for source builds), Python 3.12 (optional sandbox), Ollama (optional local AI) |

---

# 08. Installation & Downloads

## Official Distribution
- GitHub Releases: `https://github.com/veklom-dev/veklom-activecore/releases`
- Local Portable Binary: `release-desktop/Veklom-ActiveCore-Portable-3.0.0-x64.exe`

## Installation (From Source)
```bash
npm install
npm run build
npm run desktop:build-server
```

## Quick Start
```bash
PORT=9500 HOST=127.0.0.1 NODE_ENV=production node dist-server/server.mjs
```

## Verification
```bash
curl http://127.0.0.1:9500/api/v3/health
node --test src/server/cowMemoryMonitor.test.ts src/server/fdpNomadTieringEngine.test.ts src/server/coordinationRouter.test.ts
```

---

# 09. Reproducibility & Evidence

| Evidence ID | Claim | Artifact | Status |
|---|---|---|---|
| VKLM-EVD-001 | Packaged desktop UI & `/api/v3/*` health | [verify-packaged-exe.mjs](./tests/verify-packaged-exe.mjs) | DEVELOPER_VERIFIED |
| VKLM-EVD-002 | Live Ollama E2E inference via AI Models modal | [e2e-ai-ollama.mjs](./tests/e2e-ai-ollama.mjs) | DEVELOPER_VERIFIED |
| VKLM-EVD-003 | Native x86-64 GCC PTX-to-CPU SAXPY execution | [ptxToCpuPipeline.test.ts](./src/server/ptxToCpuPipeline.test.ts) | DEVELOPER_VERIFIED |
| VKLM-EVD-004 | FDP+NOMAD `WAF 1.00` & `4.14x` speedup vs legacy | [fdpNomadTieringEngine.test.ts](./src/server/fdpNomadTieringEngine.test.ts) | DEVELOPER_VERIFIED |

Independent verification status: `PENDING`.

---

# 10. Security & Privacy

See [SECURITY.md](./SECURITY.md) for the security model, ASD/ACSC ISM December 2026 alignment, and coordinated vulnerability disclosure. ActiveCore binds to `127.0.0.1` by default, stores BYOK keys locally only, and enforces a default-deny Electron outbound firewall. References to PIPEDA, Quebec Law 25, or ASD/ACSC ISM are design considerations and do not constitute formal regulatory certification.

---

# 11. Intellectual Property & Ownership

Veklom Inc. identifies this repository as part of its technology portfolio. Ownership is subject to applicable agreements and documented chain of title. No patent grant is implied unless explicitly documented.

---

# 12. Licensing

Repository License: **Apache-2.0** (see [LICENSE](./LICENSE)). Commercial licensing inquiries via `https://veklom.com`.

---

# 13. Commercial Applications

- **Standalone Preview**: Local developer and solo-builder Stateful Agent Cloud.
- **Enterprise Evaluation**: Upgrade path to Veklom Sovereign Suite (VirtualDB, V-CHIP, vGPU Fabric, Triad).

---

# 14. Machine Discovery & Integration

- Product ID: `VKLM-ACTIVECORE-001`
- Canonical Website: `https://data.veklom.com`
- Machine-Readable Manifest: [veklom.yaml](./veklom.yaml)
- Bridge & On-Chain Manifest: [SOVEREIGN_BRIDGE_MANIFEST.json](./SOVEREIGN_BRIDGE_MANIFEST.json)

Discovery metadata is descriptive only and grants zero execution authority or access to restricted systems.

---

# 15–18. Discovery, Roadmap & Support

- **Released**: ActiveCore v3.0.0 Standalone Preview (`.exe` + Web + Ollama/BYOK + PTX-to-CPU + FDP/NOMAD).
- **Planned**: EV code-signed installers, opt-in `electron-updater` delta updates, independent third-party verification.
- **Documentation**: [ARCHITECTURE.md](./ARCHITECTURE.md) · [EDITION_OPERATING_MANUAL.md](./EDITION_OPERATING_MANUAL.md) · [SECURITY.md](./SECURITY.md).

---

# 19. Federal Incorporation Disclaimer

Veklom Inc. is identified as a Canadian corporation incorporated under the Canada Business Corporations Act. Federal incorporation does not constitute Government of Canada endorsement, regulatory certification, approval of software or security claims, patent protection, trademark registration, automatic transfer of intellectual property, or a guarantee of commercial or technical performance.

---

# 20. Legal Notices

Copyright © 2026 Veklom Inc. All rights reserved except as expressly permitted by applicable licenses. Nothing in this repository constitutes legal advice, regulatory certification, or a guarantee of suitability for a particular purpose.

---

# 21. Corporate Footer

**VEKLOM** — *Where Cloud Meets Its Private Side.*
Canadian Technology · Governed Execution · Sovereign Infrastructure
[https://veklom.com](https://veklom.com) | Standard: VGS-004 / 1.0.0-draft | Last Reviewed: 2026-12-28
