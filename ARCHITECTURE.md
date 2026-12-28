# Veklom ActiveCore — System Architecture & Engineer Handoff

## 1. High-Level Topology
Veklom ActiveCore is a single-repository, offline-capable Sovereign Control Plane & 3D Spatial Hardware OS distributed as both a web control plane and native Electron desktop installers (`.exe` / `.dmg` / `.AppImage`).

- **Frontend (`src/`)**: React 19 + Vite 8 + Tailwind CSS 4 + Three.js 3D Spatial Viewport (`src/scene/activeCoreScene.ts`, `src/scene/seasonalAtmosphere.ts`, `src/components/os/*`).
- **Control Plane (`server.ts`, `src/server/*`)**: Express 4 + Node 22 built-in `node:sqlite` (WAL mode) serving `/api/v3/*`:
  - `store.ts` — SQLite WAL persistence, workspace/branch CoW state, and SHA-256 hash-chained `audit_events`.
  - `sovereignSwitchboardEngine.ts` — Canadian Private Vault (TorIX/QIX/VanIX), CR0–CR4 registers, Cedar+Vault PII blinding, Bucket B Write Fence, Ed25519 VFRAC-1 receipts, x402 settlement, SmartBridge, and 3-Layer Pod P&L.
  - `oscalPkiSecurityEngine.ts` — OSCAL ASD ISM SECRET (1,141) & TOP SECRET (1,150) parser, `certs/ye1.der` X.509/PQC inspector, AI 10-Dimension risk/injection/evidence guards, Windows Network/DoH posture, and Live ISM December 2026 Audit.
  - `ismHardeningMiddleware.ts` — Strict CSP/HTTP security headers, fail-closed constant-time Bearer/`X-ActiveCore-Token` auth, 5-attempt brute-force lockout (`429`), `ISM-2169` AI training opt-out, and `ISM-2229` secret redaction.
  - `jurisdictionComplianceEngine.ts` — 6-region global compliance watchdog (`CA` default, `US`, `EU`, `ASIA`, `AU`, `RU`) + multi-OS native binary download manifest (`release-desktop/`).
  - `pythonRunner.ts` — Isolated Python 3 (`-I` flag, stripped env, hard timeout) branch execution sandbox.
- **Native Desktop Shell (`desktop/`)**:
  - `electron-main.cjs` — Boots embedded `dist-server/server.mjs` on `127.0.0.1` with a per-launch 256-bit CSPRNG `ACTIVECORE_SESSION_TOKEN`, enforces `installZeroTrackerNetworkFirewall` (default-deny outbound allowlist), and locks renderer permissions.
  - `electron-builder.yml` & `build-windows-exe.ps1` — Builds Windows NSIS Setup `.exe`, Portable `.exe`, macOS `.dmg`, and Linux `.AppImage` / `.deb`.
- **Enterprise CLI (`cli/activecore.ts`)**: Full terminal client for `/api/v3/*`.

## 2. Core Commands
- `npm run dev` — Run local dev server (`127.0.0.1:3000`).
- `npm run build` — Build Vite production SPA + PWA service worker (`dist/`).
- `npm run desktop:build-server` — Bundle `server.ts` into `dist-server/server.mjs`.
- `npm run desktop:pack` — Build native Windows `.exe` installers into `release-desktop/`.
- `npx tsx cli/activecore.ts help` — List all CLI commands.
- `npx tsx --test src/models/activeFabricEngine.test.ts src/models/spatialTelemetry.test.ts src/server/fabricMonitor.test.ts src/server/sovereignLifecycle.test.ts src/server/jurisdictionCompliance.test.ts src/server/v3Api.test.ts src/scene/seasonalAtmosphere.test.ts` — Run full test suite.
