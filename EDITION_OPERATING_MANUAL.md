# Veklom ActiveCore — Edition Operating Manual & Buyer's Guide

**Clear, transparent breakdown of what each edition is, what you can actually run on it, what it does NOT do, and which one to choose.**

---

## Edition 1: Veklom ActiveCore — Standalone (Desktop App)

### What It Is
A self-contained Windows/macOS/Linux desktop application (`.exe` installer or portable binary) that gives you a **local Stateful Agent Cloud & 3D Spatial Control Plane** on your own machine — with zero cloud lock-in, zero trackers, and zero required external services.

### What You Can Actually Do With It
- **Branch & Rollback Local Databases Instantly (CoW SQLite)**: Create isolated workspace branches, run real SQL queries and triggers, take binary snapshots, and roll back instantaneously if an AI agent or script makes a mistake.
- **Run Isolated Python Workloads**: Execute Python 3.12 scripts inside confined workspace directories with enforceable CPU/timeout/output guardrails and read-only mode.
- **Run AI Locally for Free (Ollama) or Bring Your Own Keys (BYOK)**:
  - **Ollama Instant (Zero Key)**: Auto-detects local Ollama (`127.0.0.1:11434/v1`) and lets you pick installed models (`llama3.2`, `veklom-sec`, `qwen2.5`, etc.) in 1 click.
  - **100% OpenAI-Compatible BYOK**: 1-click presets for Google Gemini Free Tier, OpenAI/Codex, OpenRouter Free Models, Groq Free Tier, or any custom `/v1` endpoint. Keys stay strictly on your local disk.
- **Inspect & Enforce Security Posture**: Built-in ASD/ACSC ISM December 2026 OSCAL baselines (SECRET & TOP SECRET), X.509/PQC certificate inspector (`ye1.der`), tamper-evident SHA-256 audit log chain, constant-time session auth, and a default-deny Electron outbound firewall (blocks all trackers/analytics).
- **Expose Local M2M & MCP Endpoints**: Connect external coding agents or scripts to `http://127.0.0.1:3042/api/v3/*` (REST, OpenAI-compatible `/api/v3/ai/chat`, and JSON-RPC 2.0 `/api/v3/mcp`).

### Who Should Opt Into Standalone
- Solo developers, indie builders, students, and AI engineers who want **1-click installation** and an instant local sandbox for branching state, running Python/SQL, and testing Ollama or BYOK agents privately.

### What Standalone Does NOT Include
- Does **not** include distributed multi-host Redis locking, remote GPU cluster scheduling, or external production Postgres/MySQL write-delta proxying. (Those live in the Sovereign Suite.)

---

## Edition 2: Veklom Sovereign Suite (Modular Enterprise Platform)

### What It Is
Everything in **Veklom ActiveCore Standalone**, plus **4 modular, production-grade infrastructure engines** that enforce security, zero-mutation data isolation, GPU scheduling, and multi-host concurrency *outside* the LLM.

### What You Get Over Standalone (Module by Module)
1. **VirtualDB + LockerPhycer (Zero-Mutation Database Proxy)**
   - *What it does*: Sits transparently in front of real MySQL/PostgreSQL databases. Reads pass through; writes (`INSERT`/`UPDATE`/`DELETE`) are captured in an in-memory `TxDelta` buffer.
   - *Why it matters over Standalone*: Lets AI agents test queries against live production schemas with **Ed25519 + RFC 8785 cryptographic receipts proving 0 bytes were written to persistent storage** until explicitly committed.
2. **V-CHIP (Software Silicon & Governed Compute Substrate)**
   - *What it does*: Enforces hard architectural invariants — *Identity ≠ Authority* (monotonic epochs) and *Execution ≠ Consequence* (speculative execution in memory, atomic commitment at the Physical Reality Sink WAL).
   - *Why it matters over Standalone*: You don't rely on an LLM obeying a system prompt; unauthorized actions are blocked mechanically at the substrate layer.
3. **vGPU Fabric OS (Virtualized GPU Slice Scheduler)**
   - *What it does*: Preflight checks and schedules compute/inference workloads onto virtualized GPU slices.
   - *Why it matters over Standalone*: Breaks free of local laptop CPU latency (~9–10s on local Ollama) by bursting heavy inference and parallel agent jobs onto GPU hardware.
4. **Triad by Veklom (`triad-core` Rust + `triadd` Go + Sharded Redis Locks)**
   - *What it does*: Compiled Rust core (BLAKE3 Sparse-Dirty Merkle DAG, 23-byte CRC32C wire frames, `triad-core-mcp` stdio server) + Go daemon + FNV-1a sharded atomic Redis locks (fail-closed `503`).
   - *Why it matters over Standalone*: Built for high-concurrency multi-agent fleets, robotics/fintech/defense workloads, and strict multi-host auditability under ACSC ISM December 2026.

### Who Should Opt Into Sovereign Suite
- Engineering teams, enterprises, fintech, robotics, and regulated/defense organizations running **multi-host production agents** that require cryptographic proof of non-mutation, hard authority gates, GPU burst scheduling, and distributed concurrency locks.

---

## Quick Decision Guide (Zero Ambiguity)

| If you want to... | Choose |
|---|---|
| Download 1 `.exe`, run local Ollama / BYOK agents, branch local SQLite & Python safely | **ActiveCore Standalone** |
| Run AI agents against production Postgres/MySQL with cryptographic 0-write proof | **Sovereign Suite (+ VirtualDB)** |
| Guarantee an AI agent cannot execute unauthorized side effects even if prompt-injected | **Sovereign Suite (+ V-CHIP)** |
| Burst heavy AI inference off a local CPU onto virtualized GPU slices | **Sovereign Suite (+ vGPU Fabric)** |
| Coordinate high-concurrency multi-agent fleets with Rust/Go + sharded Redis locks | **Sovereign Suite (+ Triad)** |
