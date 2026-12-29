# Security Policy — Veklom ActiveCore

Veklom ActiveCore is engineered against the **Australian Signals Directorate (ASD) / ACSC Information Security Manual (ISM December 2026 + OSCAL v2026.09.4 SECRET & TOP SECRET baselines)** with zero-tracker defaults for every user (Free and Paid alike).

## Enforced Technical Controls
1. **Default-Deny Zero-Tracker Desktop Firewall (`desktop/electron-main.cjs`)**:
   - `installZeroTrackerNetworkFirewall` enforces a strict outbound allowlist (`127.0.0.1`, `localhost`, `generativelanguage.googleapis.com`, `api.stripe.com`) at the Electron session layer, blocking ad networks, telemetry beacons, and C2 hosts before packets leave the app.
   - Electron renderer runs with `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, `webviewTag: false`, `allowRunningInsecureContent: false`, and default-deny permission handlers.
2. **HTTP Hardening & Fail-Closed Session Auth (`src/server/ismHardeningMiddleware.ts`)**:
   - Enforces strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `COOP/CORP`, `X-AI-Training-Opt-Out: strict; ism-2169`, and `Cache-Control: no-store` on `/api/*`.
   - Enforces constant-time (`crypto.timingSafeEqual`) `Bearer` / `X-ActiveCore-Token` auth with a 5-attempt / 15-minute brute-force lockout (`HTTP 429`).
3. **Tamper-Evident Audit Logging (`src/server/store.ts`)**:
   - Every `audit_events` row is SHA-256 hash-chained (`prev_hash` -> `entry_hash`) and scrubbed by `redactSecretsForLog` (`ISM-2229`). Verify anytime via `GET /api/v3/compliance/ism-audit/verify-log-chain`.
4. **Honest Scope Boundary**:
   - Software controls cannot substitute for physical facility security zones, NV1/NV2/PV personnel vetting, hardware HSMs, or formal independent ASD IRAP accreditation (`ISM-0161`, `ISM-0164`, `ISM-0252`, `ISM-0810`). These are explicitly surfaced as `ORGANIZATIONAL_OR_PHYSICAL_SCOPE` in `GET /api/v3/compliance/ism-live-audit`.

## Reporting a Vulnerability
Please report security issues privately to the VEKLOM security maintainers with reproduction steps and affected component/version. Actively exploited or internet-facing critical vulnerabilities follow ASD ISM December 2026 SLAs (`ISM-2183..2192`: 1h temporary mitigation / 24h permanent remediation).

## Coordinated Private Disclosure Contact

Please report suspected security vulnerabilities privately to **`security@veklom.com`** (or via GitHub Private Vulnerability Reporting when enabled) rather than opening a public issue. Do not include live secrets, private keys, or exploitable payloads in public issues or pull requests.
