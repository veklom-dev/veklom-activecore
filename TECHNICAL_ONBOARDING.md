# Veklom ActiveCore — Technical Reviewer & Engineering Onboarding Brief

Welcome to **Veklom ActiveCore v3.0.0 (RC1+)** — a Sovereign Control Plane, Copy-on-Write SQLite/Python Runtime, M2M Agent Economy Hub, and 3D Spatial Hardware OS distributed as both a web control plane and native Windows `.exe` desktop application.

---

## 1. 60-Second Local Run (or Native `.exe`)
- **Native Windows Desktop App (Zero Setup)**:
  - Run `release-desktop\Veklom-ActiveCore-Setup-3.0.0-x64.exe` (NSIS installer) or `release-desktop\Veklom-ActiveCore-Portable-3.0.0-x64.exe` (portable single-file `.exe`).
  - Launches an isolated Electron shell (`sandbox: true`, `webviewTag: false`, default-deny zero-tracker firewall) + embedded local Express/SQLite server on `127.0.0.1` authenticated with a per-launch 256-bit CSPRNG `ACTIVECORE_SESSION_TOKEN`.
- **Developer Mode**:
  ```powershell
  npm install --legacy-peer-deps
  npm run dev
  ```
  Opens on `http://127.0.0.1:3000`.

---

## 2. Core Architecture for Technical & AI Reviewers
- **Sovereign Data & Hardware Fabric (`src/server/`)**:
  - `branchEngine.ts` + `store.ts`: Isolated on-disk SQLite WAL CoW branching, binary snapshots/rollbacks, Starburst ECA triggers, and SHA-256 hash-chained `audit_events`.
  - `pythonRunner.ts`: Isolated Python 3 (`-I` flag, stripped env, hard timeout) branch execution sandbox.
  - `sovereignSwitchboardEngine.ts`: Canadian Private Vault (TorIX/QIX/VanIX), CR0–CR4 register bus, Cedar+Vault PII blinding, Bucket B Write Fence (Law Zero spend cap + Instant Key-Shred Wipe vs. Ed25519 VFRAC-1 receipts), SmartBridge virtual model router, and 3-Layer Pod P&L.
- **M2M Side Economy & Agent Permissions**:
  - **Discovery**: OpenAPI 3.1.0 (`GET /api/v3/openapi.json`) + MCP JSON-RPC 2.0 (`GET /api/v3/mcp/tools`, `POST /api/v3/mcp/rpc`).
  - **Settlement**: Accountless `x402` HTTP 402 challenge (`GET /api/v3/x402/challenge`), settlement (`POST /api/v3/x402/settle`), and replay protection (`409`).
  - **Least Privilege**: Fail-closed constant-time Bearer/`X-ActiveCore-Token` auth (`401`), 5-attempt lockout (`429`), attenuated JWT delegations, Law Zero spend caps (`422`), and enforceable `readOnlyMode` guardrails (`403` on writes).
- **ASD/ACSC ISM December 2026 Security & Compliance**:
  - `ismHardeningMiddleware.ts`: Strict CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `X-AI-Training-Opt-Out: strict; ism-2169`, `ISM-2229` secret redaction.
  - `oscalPkiSecurityEngine.ts`: Live OSCAL SECRET (1,141 controls) & TOP SECRET (1,150 controls) parser, `certs/ye1.der` X.509/PQC inspector, AI 10-Dimension risk/injection/evidence guards, and honest `GET /api/v3/compliance/ism-live-audit` (separating software-enforced controls from physical/IRAP scope).

---

## 3. Reproducible Verification Commands
```powershell
# Full 42-test backend, M2M economy, security, compliance & 3D seasonal suite
npx tsx --test src/models/activeFabricEngine.test.ts src/models/spatialTelemetry.test.ts src/server/fabricMonitor.test.ts src/server/sovereignLifecycle.test.ts src/server/jurisdictionCompliance.test.ts src/server/v3Api.test.ts src/server/m2mEconomy.test.ts src/scene/seasonalAtmosphere.test.ts

# Real headless browser Playwright E2E test
node tests/e2e-playwright.mjs
```
