# Production Launch Runbook — Veklom ActiveCore (RC1+)

## 1. Pre-Release Verification
Run all checks before tagging a release:
```powershell
npm run build
npm run desktop:build-server
npx tsx --test src/models/activeFabricEngine.test.ts src/models/spatialTelemetry.test.ts src/server/fabricMonitor.test.ts src/server/sovereignLifecycle.test.ts src/server/jurisdictionCompliance.test.ts src/server/v3Api.test.ts src/scene/seasonalAtmosphere.test.ts
```

## 2. Environment Variables (Production Server)
Set these in your host/container environment (never commit secrets):
- `NODE_ENV=production`
- `HOST=127.0.0.1` (or `0.0.0.0` strictly behind a TLS 1.3 reverse proxy)
- `PORT=3000`
- `ACTIVECORE_API_KEY=<32+ char CSPRNG secret>` (enables fail-closed auth on `/api/v3/*`)
- `ACTIVECORE_DATA_DIR=/app/data` (persistent volume for `activecore.db` and branches)

## 3. Readiness & Health Probes
- Liveness: `GET /api/v3/health` (HTTP `200`)
- Readiness: `GET /api/v3/ready` (HTTP `200` when SQLite audit chain is intact, OSCAL ISM profiles are loaded, and `certs/ye1.der` is valid; `503` otherwise)

## 4. Signed Native `.exe` Release (GitHub Actions)
1. Add GitHub repository secrets: `WIN_CSC_LINK` (Base64 `.pfx` Authenticode certificate) and `WIN_CSC_KEY_PASSWORD`.
2. Push `main` and tag `v3.0.0`:
   ```bash
   git tag v3.0.0
   git push origin v3.0.0
   ```
3. `.github/workflows/activecore-release.yml` runs the test suite, builds Windows `.exe` (NSIS + Portable), computes `SHA256SUMS.txt`, and attaches them to the GitHub Release.
