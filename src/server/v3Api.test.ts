import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { createApiApp } from '../../server.ts';

async function startTestServer(dataDir: string) {
  const { app, store } = createApiApp({ dataDir });
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}/api/v3`;
  return {
    baseUrl,
    store,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          store.close();
          resolve();
        });
      }),
  };
}

test('v3 API 100% real execution: SQLite branching, binary rollback, real SQL, real Python 3.11, enforceable guardrails, MCP & Billing persistence', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-v3-real-'));
  let srv = await startTestServer(tmpDir);

  try {
    // 1. Health, OpenAPI & Live Host Telemetry
    const healthRes = await fetch(`${srv.baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    assert.ok(healthRes.headers.get('x-request-id'));
    assert.equal(healthRes.headers.get('x-api-version'), '3.0.0');
    const healthJson = await healthRes.json();
    assert.equal(healthJson.data.status, 'healthy');
    assert.equal(healthJson.data.database.engine, 'sqlite');

    const openapiRes = await fetch(`${srv.baseUrl}/openapi.json`);
    assert.equal(openapiRes.status, 200);
    const openapiJson = await openapiRes.json();
    assert.equal(openapiJson.openapi, '3.1.0');
    assert.ok(openapiJson.paths['/workspaces/{wsId}/branches/{branchId}/sql']);
    assert.ok(openapiJson.paths['/workspaces/{wsId}/branches/{branchId}/functions/run']);

    const telRes = await fetch(`${srv.baseUrl}/telemetry/pod`);
    assert.equal(telRes.status, 200);
    const telJson = await telRes.json();
    assert.ok(telJson.data.host.cpuCores >= 1);
    assert.ok(telJson.data.host.totalMemGB > 0);
    assert.ok(telJson.data.host.branchDiskKB > 0);
    assert.ok(telJson.data.monitor.current.cpuFrequency.coreCount >= 1);

    // 1B. Active Data Fabric Memory RSS (>50%) & AVX-512 Downclocking Monitor API
    const monRes = await fetch(`${srv.baseUrl}/monitor`);
    assert.equal(monRes.status, 200);
    const monJson = await monRes.json();
    assert.equal(monJson.data.config.rssThresholdPct, 50);
    assert.ok(monJson.data.current.cpuFrequency.avgFreqMHz > 0);

    const probeRes = await fetch(`${srv.baseUrl}/monitor/samples`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        nodeName: 'fabric-test-node',
        physicalRamBytes: 16 * 1024 * 1024 * 1024,
        rssBytes: 9 * 1024 * 1024 * 1024, // 56.25% > 50%
        coreFreqsMHz: [3200, 2500, 3200, 3200], // 21.88% AVX-512 drop
        avx512Flags: ['avx512f', 'avx512vl'],
      }),
    });
    assert.equal(probeRes.status, 201);
    const probeJson = await probeRes.json();
    assert.equal(probeJson.data.current.memory.rssViolation, true);
    assert.equal(probeJson.data.current.cpuFrequency.avx512DownclockingFlagged, true);
    assert.equal(probeJson.data.current.cpuFrequency.clockState, 'L2_HEAVY_AVX512_THROTTLE');
    assert.ok(probeJson.data.alerts.length >= 2);

    const cfgRes = await fetch(`${srv.baseUrl}/monitor/config`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rssThresholdPct: 60 }),
    });
    assert.equal(cfgRes.status, 200);
    const cfgJson = await cfgRes.json();
    assert.equal(cfgJson.data.config.rssThresholdPct, 60);
    assert.equal(cfgJson.data.current.memory.rssViolation, false);

    // Restore default 50% RSS cap and clear test alerts
    await fetch(`${srv.baseUrl}/monitor/config`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rssThresholdPct: 50 }),
    });
    const clearRes = await fetch(`${srv.baseUrl}/monitor/alerts`, { method: 'DELETE' });
    assert.equal(clearRes.status, 200);
    const clearJson = await clearRes.json();
    assert.equal(clearJson.data.alerts.length, 0);

    // 2. Workspaces GET + ETag 304 Not Modified
    const listRes = await fetch(`${srv.baseUrl}/workspaces`);
    assert.equal(listRes.status, 200);
    const etag = listRes.headers.get('etag');
    assert.ok(etag);
    const notModRes = await fetch(`${srv.baseUrl}/workspaces`, {
      headers: { 'If-None-Match': etag },
    });
    assert.equal(notModRes.status, 304);

    // 3. Init with Idempotency-Key replay protection
    const idemKey = 'test-idem-real-001';
    const init1 = await fetch(`${srv.baseUrl}/workspaces/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': idemKey },
      body: JSON.stringify({ name: 'real-client-app', region: 'eu-central-1' }),
    });
    assert.equal(init1.status, 201);
    const init1Json = await init1.json();
    const wsId = init1Json.data.workspace.id;
    const mainBranchId = init1Json.data.workspace.branches[0].id;
    assert.ok(wsId.startsWith('ws-'));

    const init2 = await fetch(`${srv.baseUrl}/workspaces/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': idemKey },
      body: JSON.stringify({ name: 'real-client-app', region: 'eu-central-1' }),
    });
    assert.equal(init2.status, 201);
    assert.equal(init2.headers.get('idempotency-replayed'), 'true');
    const init2Json = await init2.json();
    assert.equal(init2Json.data.workspace.id, wsId);

    // 4. Real OS CoW branch fork + isolated on-disk SQLite DB
    const forkRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'isolated-eval' }),
    });
    assert.equal(forkRes.status, 201);
    const forkJson = await forkRes.json();
    const forkBranchId = forkJson.data.branch.id;
    const initialCpId = forkJson.data.branch.checkpoints[0].id;
    assert.ok(forkJson.data.branch.inspection.fileSizeKB > 0);

    // 5. Real SQL: CREATE TABLE + INSERT high-risk row (fires real SQLite trigger) + SELECT
    const createRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        query:
          "CREATE TABLE custom_orders (id INTEGER PRIMARY KEY, item TEXT, price REAL); INSERT INTO custom_orders (item, price) VALUES ('widget', 42.5); SELECT * FROM custom_orders;",
      }),
    });
    assert.equal(createRes.status, 200);
    const createJson = await createRes.json();
    assert.equal(createJson.data.result.rows.length, 1);
    assert.equal(createJson.data.result.rows[0].item, 'widget');
    assert.equal(createJson.data.result.rows[0].price, 42.5);

    const triggerInsertRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        query:
          "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('tx-real-99', 'acme', 'wire', 25000, 96, 'pending', 'test'); SELECT id, status FROM active_state WHERE id = 'tx-real-99';",
      }),
    });
    assert.equal(triggerInsertRes.status, 200);
    const triggerInsertJson = await triggerInsertRes.json();
    assert.equal(triggerInsertJson.data.result.rows[0].status, 'flagged');
    assert.ok(triggerInsertJson.data.result.ecaEventsFired.length >= 1);

    // Verify isolation: main branch does NOT have custom_orders or tx-real-99
    const mainCheckRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${mainBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: "SELECT id FROM active_state WHERE id = 'tx-real-99';" }),
    });
    assert.equal(mainCheckRes.status, 200);
    const mainCheckJson = await mainCheckRes.json();
    assert.equal(mainCheckJson.data.result.rows.length, 0);

    // 6. Manual snapshot, destructive DELETE on fork, then binary rollback restores rows
    const snapRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/snapshots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'Before delete' }),
    });
    assert.equal(snapRes.status, 201);
    const snapJson = await snapRes.json();
    const beforeDeleteCpId = snapJson.data.checkpoint.id;

    const delRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'DELETE FROM active_state; SELECT COUNT(*) AS cnt FROM active_state;' }),
    });
    assert.equal(delRes.status, 200);
    const delJson = await delRes.json();
    assert.equal(delJson.data.result.rows[0].cnt, 0);

    const rbRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/rollback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ checkpointId: beforeDeleteCpId }),
    });
    assert.equal(rbRes.status, 200);

    const afterRbCheck = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: "SELECT id, status FROM active_state WHERE id = 'tx-real-99';" }),
    });
    assert.equal(afterRbCheck.status, 200);
    const afterRbJson = await afterRbCheck.json();
    assert.equal(afterRbJson.data.result.rows.length, 1);
    assert.equal(afterRbJson.data.result.rows[0].status, 'flagged');

    // Rollback to initial checkpoint removes custom_orders & tx-real-99
    const rbInitial = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/rollback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ checkpointId: initialCpId }),
    });
    assert.equal(rbInitial.status, 200);

    // 7. Real Python 3.11 execution reading & writing branch SQLite DB
    const pyCode = `
import active

@active.fn(state="branch")
def real_py_worker():
    active.sql("INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)", ("py-tx-1", "py-corp", "api", 19000.0, 91, "pending", "py-test"))
    row = active.sql("SELECT id, status FROM active_state WHERE id = ?", ("py-tx-1",))[0]
    print("PYTHON_OK", row["id"], row["status"])
    return row
`;
    const pyRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/functions/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: pyCode }),
    });
    assert.equal(pyRes.status, 200);
    const pyJson = await pyRes.json();
    assert.equal(pyJson.data.execution.exitCode, 0);
    assert.equal(pyJson.data.execution.timedOut, false);
    assert.ok(pyJson.data.execution.stdout.includes('PYTHON_OK py-tx-1 flagged'));
    assert.equal(pyJson.data.execution.returnValue.status, 'flagged');
    assert.equal(pyJson.data.execution.dbMutated, true);

    // 8. Real Portable OCI Dockerfile & Kubernetes YAML compilation
    const ociRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/oci/compile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: pyCode, fnName: 'real_py_worker' }),
    });
    assert.equal(ociRes.status, 200);
    const ociJson = await ociRes.json();
    assert.ok(ociJson.data.dockerfile.includes('FROM python:3.11-slim'));
    assert.ok(ociJson.data.k8sManifest.includes('kind: Deployment'));
    assert.equal(ociJson.data.sourceSha256.length, 64);

    // 9. Real Enforceable Runtime Guardrails (Read-Only Lock + Python Timeout Kill)
    const grLockRes = await fetch(`${srv.baseUrl}/guardrails`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ readOnlyMode: true, pythonTimeoutMs: 500 }),
    });
    assert.equal(grLockRes.status, 200);

    const blockedWrite = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: "DELETE FROM active_state WHERE id = 'py-tx-1';" }),
    });
    assert.equal(blockedWrite.status, 403);

    const timeoutPy = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/functions/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: 'import time\ntime.sleep(5)\nprint("SHOULD_NOT_PRINT")' }),
    });
    assert.equal(timeoutPy.status, 200);
    const timeoutJson = await timeoutPy.json();
    assert.equal(timeoutJson.data.execution.timedOut, true);

    // Unlock readOnlyMode and restore timeout
    await fetch(`${srv.baseUrl}/guardrails`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ readOnlyMode: false, pythonTimeoutMs: 4000 }),
    });

    // 10. Live MCP JSON-RPC 2.0 tool execution (SQL + Python)
    const mcpSql = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'workspace.exec_active_sql',
          arguments: {
            workspaceId: wsId,
            branchId: forkBranchId,
            query: "SELECT id, status FROM active_state WHERE id = 'py-tx-1';",
          },
        },
      }),
    });
    assert.equal(mcpSql.status, 200);
    const mcpSqlJson = await mcpSql.json();
    assert.equal(mcpSqlJson.result.status, 'ok');
    assert.equal(mcpSqlJson.result.execution.rows[0].status, 'flagged');

    // 11. Client Billing & Payments lifecycle + SSRF-safe allowlist
    const pmBad = await fetch(`${srv.baseUrl}/workspaces/${wsId}/billing/payment-methods`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cardholderName: 'Alex Rivera',
        brand: 'Visa',
        last4: '4111111111114242',
        expMonth: 12,
        expYear: 2029,
      }),
    });
    assert.equal(pmBad.status, 400);

    const pmOk = await fetch(`${srv.baseUrl}/workspaces/${wsId}/billing/payment-methods`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: 'card',
        cardholderName: 'Alex Rivera',
        brand: 'Visa',
        last4: '4242',
        expMonth: 12,
        expYear: 2029,
      }),
    });
    assert.equal(pmOk.status, 201);

    const subRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/billing/subscribe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ planTier: 'pro-scale' }),
    });
    assert.equal(subRes.status, 200);
    const subJson = await subRes.json();
    assert.equal(subJson.data.workspace.planTier, 'pro-scale');
    assert.equal(subJson.data.invoice.status, 'paid');

    const topupRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/billing/topup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amountUsd: 100 }),
    });
    assert.equal(topupRes.status, 200);
    const topupJson = await topupRes.json();
    assert.equal(topupJson.data.billing.account.creditBalanceUsd, 110);

    const ssrfAttempt = await fetch(`${srv.baseUrl}/workspaces/${wsId}/egress-allowlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: '169.254.169.254' }),
    });
    assert.equal(ssrfAttempt.status, 400);

    // 12. Restart server on same SQLite directory and verify full persistence on disk
    await srv.close();
    srv = await startTestServer(tmpDir);

    const persistedBilling = await fetch(`${srv.baseUrl}/workspaces/${wsId}/billing`);
    assert.equal(persistedBilling.status, 200);
    const persistedJson = await persistedBilling.json();
    assert.equal(persistedJson.data.account.planTier, 'pro-scale');
    assert.equal(persistedJson.data.account.creditBalanceUsd, 110);
    assert.equal(persistedJson.data.paymentMethods[0].last4, '4242');

    // Verify forked branch DB row written by Python also survived full server restart
    const persistedRow = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${forkBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: "SELECT id, status FROM active_state WHERE id = 'py-tx-1';" }),
    });
    assert.equal(persistedRow.status, 200);
    const persistedRowJson = await persistedRow.json();
    assert.equal(persistedRowJson.data.result.rows.length, 1);
    assert.equal(persistedRowJson.data.result.rows[0].status, 'flagged');
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v3 API 4th ABI UnifiedBranchManifest, XO-10 Ephemeral Wipe, Roofline/Audit & All 7 Agent Mesh HTTP Suites', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-v3-mesh-'));
  const srv = await startTestServer(tmpDir);

  try {
    // Seed a workspace and fork a sensitive ephemeral branch
    const initRes = await fetch(`${srv.baseUrl}/workspaces/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'mesh-integration-ws', region: 'us-east-1' }),
    });
    assert.equal(initRes.status, 201);
    const initJson = await initRes.json();
    const wsId = initJson.data.workspace.id;
    const mainBranchId = initJson.data.workspace.branches[0].id;

    const forkRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'ephemeral-payment-sandbox' }),
    });
    assert.equal(forkRes.status, 201);
    const forkJson = await forkRes.json();
    const ephemeralBranchId = forkJson.data.branch.id;
    const ephemeralFilePath = path.join(tmpDir, 'branches', wsId, forkJson.data.branch.inspection.dbFileName);
    assert.equal(fs.existsSync(ephemeralFilePath), true);

    // 1. 4th ABI UnifiedBranchManifest + Ed25519 Verify + Tampered generatedAt -> 401
    const retRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${ephemeralBranchId}/retention`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ retention_policy: 'ephemeral_wipe_on_close' }),
    });
    assert.equal(retRes.status, 200);

    const manRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${ephemeralBranchId}/manifest?sensitivity=non_sensitive`);
    assert.equal(manRes.status, 200);
    const manJson = await manRes.json();
    assert.equal(manJson.data.verified, true);
    assert.equal(manJson.data.manifest.retention_policy, 'ephemeral_wipe_on_close');
    // Server policy blocked non_sensitive spoof on payment branch
    assert.equal(manJson.data.manifest.governance_summary.sensitivityTier, 'sensitive');
    assert.ok(manJson.data.manifest.governance_summary.cryptoShredKeyId);

    const verifyOk = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${ephemeralBranchId}/manifest/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest: manJson.data.manifest }),
    });
    assert.equal(verifyOk.status, 200);

    const verifyTampered = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${ephemeralBranchId}/manifest/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        manifest: { ...manJson.data.manifest, generatedAt: '2099-01-01T00:00:00.000Z' },
      }),
    });
    assert.equal(verifyTampered.status, 401);

    // 2. Zero-Residue XO-10 Ephemeral Wipe -> physical unlink + zero-fill + crypto-shred + clflush > 0
    const wipeRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${ephemeralBranchId}/ephemeral-wipe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sensitivityTier: 'non_sensitive' }),
    });
    assert.equal(wipeRes.status, 200);
    const wipeJson = await wipeRes.json();
    assert.equal(wipeJson.data.receipt.verified_unlinked, true);
    assert.equal(wipeJson.data.receipt.crypto_shred_verified, true);
    assert.ok(wipeJson.data.receipt.bytes_overwritten_zero > 0);
    assert.ok(wipeJson.data.receipt.cache_flush_scrub_us > 0);
    assert.equal(wipeJson.data.sensitivity.spoofAttemptBlocked, true);
    assert.equal(fs.existsSync(ephemeralFilePath), false);

    // 3. Cache Scrub Benchmark, Roofline Placement (with RSS shedding) & True-SM Audit
    const scrubRes = await fetch(`${srv.baseUrl}/fabric/cache-scrub-benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bufferBytes: 262144, iterations: 10 }),
    });
    assert.equal(scrubRes.status, 200);
    const scrubJson = await scrubRes.json();
    assert.equal(scrubJson.data.simdZeroResidualBytesAfterFlush, 0);
    assert.ok(['KEEP', 'REVISE'].includes(scrubJson.data.decision));

    const placeRes = await fetch(`${srv.baseUrl}/fabric/placement-explain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        operatorName: 'wide_join',
        arithmeticIntensityFlopsPerByte: 25,
        branchDivergencePct: 4,
        payloadBytes: 262144,
        hostRssPct: 58,
        memoryDensityMode: 'fork_cow_50pct',
      }),
    });
    assert.equal(placeRes.status, 200);
    const placeJson = await placeRes.json();
    assert.equal(placeJson.data.decision.avx512GateState, 'GATED_OFF_RSS_PRESSURE');

    const auditRes = await fetch(`${srv.baseUrl}/fabric/audit?incumbentStack=lakebase-baseten-4h100`);
    assert.equal(auditRes.status, 200);
    const auditJson = await auditRes.json();
    assert.equal(auditJson.data.audit.activeFabricMonthlyUsd.sandboxAndHostCpu, 934.4);

    // 4. Attenuated Delegation Bearer ac_del_<jwt> enforcement on /sql
    const delFork = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'delegation-target' }),
    });
    const delBranchId = (await delFork.json()).data.branch.id;

    const mintRes = await fetch(`${srv.baseUrl}/agentproto/delegations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: wsId,
        branchId: delBranchId,
        subjectAgent: 'read-only-agent',
        spendCapUsd: 0.01,
        localFastCapUsd: 0.005,
        scopes: ['sql:read'],
      }),
    });
    assert.equal(mintRes.status, 201);
    const mintJson = await mintRes.json();
    const bearerTok = `ac_del_${mintJson.data.token.jwtToken}`;
    assert.ok(bearerTok.startsWith('ac_del_'));

    // Read query succeeds under sql:read scope
    const sqlReadOk = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${delBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearerTok}` },
      body: JSON.stringify({ query: 'SELECT COUNT(*) AS n FROM active_state;' }),
    });
    assert.equal(sqlReadOk.status, 200);

    // Write query rejected (403 missing sql:write)
    const sqlWriteDenied = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${delBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearerTok}` },
      body: JSON.stringify({ query: "DELETE FROM active_state WHERE id = 'nope';" }),
    });
    assert.equal(sqlWriteDenied.status, 403);

    // 5. Mediator 422 Irreversible Side Effect + Speculative Checkpoint + Outcome Ledger + Ed25519 Provenance
    const dlgRes = await fetch(`${srv.baseUrl}/agentproto/dialogs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspaceId: wsId, parentBranchId: mainBranchId, agentId: 'root-agent' }),
    });
    assert.equal(dlgRes.status, 201);
    const dlgJson = await dlgRes.json();
    const dialogId = dlgJson.data.dialog.dialogId;
    const dialogBranchId = dlgJson.data.branch.id;

    const medBlocked = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${dialogBranchId}/sql`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-AgentProto-Dialog-Id': dialogId,
        'Idempotency-Key': 'req-med-422',
      },
      body: JSON.stringify({ query: 'DROP TABLE active_state;' }),
    });
    assert.equal(medBlocked.status, 422);

    const outcomeRes = await fetch(`${srv.baseUrl}/dialogs/${dialogId}/outcomes/req-med-422`);
    assert.equal(outcomeRes.status, 200);
    const outcomeJson = await outcomeRes.json();
    assert.equal(outcomeJson.data.httpStatus, 422);

    const specRes = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${dialogBranchId}/sql`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-AgentProto-Dialog-Id': dialogId,
        'X-AgentProto-Checkpoint-Mode': 'speculative',
        'Idempotency-Key': 'req-spec-1',
      },
      body: JSON.stringify({
        query:
          "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('tx-spec-1', 'spec-co', 'api', 120, 10, 'approved', 'agent');",
      }),
    });
    assert.equal(specRes.status, 202);
    const specJson = await specRes.json();
    const cpId = specJson.data.checkpoint.id;

    const approveRes = await fetch(`${srv.baseUrl}/agentproto/checkpoints/${cpId}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve' }),
    });
    assert.equal(approveRes.status, 200);

    const provRes = await fetch(`${srv.baseUrl}/agentproto/dialogs/${dialogId}/provenance`);
    assert.equal(provRes.status, 200);
    const provJson = await provRes.json();
    assert.equal(provJson.data.chainVerified, true);
    assert.ok(provJson.data.entries.length >= 2);

    // 6. Transport 112B binary frame + MMU 4KB guard
    const binRes = await fetch(`${srv.baseUrl}/transport/binary-frame`);
    assert.equal(binRes.status, 200);
    assert.equal(binRes.headers.get('x-frame-bytes'), '112');
    const rawBuf = Buffer.from(await binRes.arrayBuffer());
    assert.equal(rawBuf.length, 112);

    const mmuBad = await fetch(`${srv.baseUrl}/mmu/segments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'unaligned', sizeBytes: 5000 }),
    });
    assert.equal(mmuBad.status, 422);

    const mmuOk = await fetch(`${srv.baseUrl}/mmu/segments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'aligned-4k', sizeBytes: 8192, protection: 'PROT_READ' }),
    });
    assert.equal(mmuOk.status, 201);
    const mmuSegId = (await mmuOk.json()).data.segment.segmentId;

    const faultRes = await fetch(`${srv.baseUrl}/mmu/segments/${mmuSegId}/test-fault`, { method: 'POST' });
    assert.equal(faultRes.status, 200);
    const faultJson = await faultRes.json();
    assert.equal(faultJson.data.segment.status, 'terminated_on_sigsegv');
    assert.equal(faultJson.data.probe.securityBypasses, 0);

    // 7. Upgrades 10-34 Full HTTP API Integration Verification
    const biscuitIssue = await fetch(`${srv.baseUrl}/biscuit/issue`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subject: 'api-agent', workspaceId: wsId, branchId: mainBranchId, budgetUsd: 2.0, maxHops: 3 }),
    });
    assert.equal(biscuitIssue.status, 201);
    const biscuitEncoded = (await biscuitIssue.json()).data.token;
    const biscuitSql = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${mainBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ac_biscuit_${biscuitEncoded}` },
      body: JSON.stringify({ query: 'SELECT COUNT(*) AS n FROM active_state;' }),
    });
    assert.equal(biscuitSql.status, 200);

    const postEndpoints: [string, Record<string, unknown>][] = [
      ['/gnomledger/benchmark', { iterations: 120 }],
      ['/prefork/benchmark', { iterations: 20 }],
      ['/prefork/transactional-benchmark', { trials: 10 }],
      ['/agentproto/hybrid-cancel-benchmark', { nodeCount: 10 }],
      ['/provenance/benchmark', { signatureCount: 1000 }],
      ['/outcomes/benchmark', { trials: 80 }],
      ['/transport/dual-track-benchmark', { toolCalls: 15, telemetryFrames: 60 }],
      ['/transport/dynamic-pid-benchmark', { samples: 60, peakRttMs: 120 }],
      ['/transport/pid-drain-benchmark', { samples: 80, linkCapacityMbps: 100 }],
      ['/mmu/kv-pinned-benchmark', { trials: 150, blockSizeBytes: 32768, poolSlots: 16 }],
      ['/mmu/mpk-tenant-benchmark', { tenantCount: 512, iterations: 300 }],
      ['/biscuit/benchmark', { iterations: 200 }],
      ['/biscuit/kinetic-commit-benchmark', { iterations: 40 }],
      ['/monitor/homeostatic/benchmark', { trials: 120 }],
      ['/dawn/tiered-sync/benchmark', { packetLossPct: 20, nonCriticalUpdates: 120, criticalCommits: 15 }],
      ['/dawn/tiered-sync/sequence-benchmark', { operations: 800, readerThreads: 4 }],
      ['/firewall/audit-benchmark', { ruleCount: 500 }],
      ['/firewall/wfp-gencounter-benchmark', { ruleCount: 600 }],
      ['/epyc/density-benchmark', { steps: 25 }],
      ['/fabric/memory-wall-audit', { observedSmActivePct: 35, observedHbmBandwidthUtilPct: 92 }],
      ['/fabric/ucx-rdma-benchmark', { iterations: 25, payloadBytes: 4096 }],
      ['/fabric/single-pod/load-test', { requestsAt80PctLoad: 30, concurrency: 6 }],
      ['/fabric/byom/benchmark', { iterations: 60 }],
      ['/fabric/userspace-ring/benchmark', { iterations: 100 }],
      ['/fabric/byoc-funding/evaluate', { standardTierClients: 12, premiumTierClients: 4, monthsElapsed: 7, probeRequests: 25 }],
      ['/fabric/tee-attestation/benchmark', { iterations: 24 }],
      ['/fabric/bounded-state/benchmark', { turns: 100 }],
      ['/fabric/atomic-state/benchmark', { swaps: 400 }],
      ['/fabric/pid-sync/benchmark', { cycles: 160 }],
      ['/fabric/deadband-polling/benchmark', { cycles: 200 }],
      ['/fabric/pcc-kernel/benchmark', { validCount: 80, adversarialCount: 80 }],
      ['/fabric/rcu-invariants/benchmark', { updates: 20, verifications: 200 }],
      ['/fabric/cow-shearpin/benchmark', { agentCount: 200 }],
      ['/fabric/percore-bitmask/benchmark', { concurrentAgents: 512 }],
      ['/fabric/numa-rcu-bitmask/benchmark', {}],
      ['/fabric/landlock-ephemeral/benchmark', { cycles: 80 }],
      ['/fabric/pinned-vma-policy/benchmark', { iterations: 200 }],
      ['/fabric/static-ring-cas/benchmark', { updates: 2000 }],
      ['/fabric/manifest-seal/benchmark', { trials: 60 }],
      ['/fabric/jcs-parity/benchmark', { iterations: 100 }],
      ['/fabric/static-schema/benchmark', { iterations: 20000 }],
      ['/fabric/homeostatic-rss/benchmark', { iterations: 200 }],
      ['/fabric/pid-circuit-breaker/benchmark', { trials: 120, burstSpikeRateMBps: 1024 }],
      ['/fabric/cost-gating/benchmark', { iterations: 500 }],
      ['/fabric/cow-crypto-shred/benchmark', { iterations: 100, payloadBytes: 65536 }],
      ['/fabric/hybrid-abi-governor/benchmark', { trials: 300, samplingIntervalMs: 100 }],
      ['/fabric/thermal-hysteresis/benchmark', { samples: 3000, hysteresisGapC: 3.5 }],
      ['/fabric/ftl-crypto-shred/benchmark', { iterations: 15, payloadBytes: 65536 }],
      ['/fabric/atomic-wipe-tx/benchmark', { iterations: 120 }],
      ['/fabric/lock-watchdog/benchmark', { runs: 400 }],
      ['/fabric/xfs-cgroup-node/benchmark', { cloneCount: 100, concurrency: 10 }],
      ['/fabric/shear-pin-admission/benchmark', { iterations: 200 }],
      ['/fabric/dual-wedge/benchmark', { activationTrials: 20 }],
      ['/fabric/forkless-pid-rdb/benchmark', { writeBurstMultiplier: 5, recordsPerBurst: 160 }],
      ['/fabric/xfs-ag-sharding/benchmark', { opsCount: 160, agCount: 8 }],
      ['/fabric/cow-ro-gate/benchmark', { iterations: 120 }],
      ['/fabric/wasm-triggers/benchmark', { batchIterations: 120_000 }],
      ['/fabric/static-pinned-bucket/benchmark', { iterations: 120, poolSlotLimit: 64, concurrentBurstRequests: 500 }],
      ['/fabric/roofline-snapshot-mgr/benchmark', { intensityThresholdFlopsPerByte: 12.1, snapshots: 30 }],
    ];

    for (const [ep, payload] of postEndpoints) {
      const r = await fetch(`${srv.baseUrl}${ep}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      assert.equal(r.status, 200, `Expected 200 for POST ${ep}, got ${r.status}`);
      const j = await r.json();
      const b = j.data?.benchmark ?? j.data?.evaluation ?? j.data;
      assert.ok(b && b.decision, `Expected decision field from POST ${ep}`);
    }

    // Verify Upgrade 70 interactive Arithmetic Intensity decision + 50% RAM cap endpoint
    const rfDecRes = await fetch(`${srv.baseUrl}/fabric/roofline-snapshot-mgr/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workloadName: 'attention_gemm',
        totalFlops: 50_000_000,
        totalBytesMoved: 1_000_000,
        intensityThresholdFlopsPerByte: 12.1,
        datasetSizeMB: 2048,
        hostRamTotalMB: 16384,
      }),
    });
    assert.equal(rfDecRes.status, 200);
    const rfDecJson = await rfDecRes.json();
    assert.equal(rfDecJson.data.decision.targetPlane, 'MIG_GPU_INSTANCE');
    assert.equal(rfDecJson.data.capGuard.admitted, true);

    // Verify RCPT-1394 Hard Falsification Gates M1/M2/M3 evaluation endpoint
    const fgRes = await fetch(`${srv.baseUrl}/fabric/falsification-gates/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ memoryUsagePct: 92, isCriticalRequest: false }),
    });
    assert.equal(fgRes.status, 200);
    const fgJson = await fgRes.json();
    assert.equal(fgJson.data.evaluation.allGatesPassed, true);
    assert.equal(fgJson.data.liveMemoryGuard.rejectNonCriticalRequests, true);
    assert.equal(fgJson.data.liveMemoryGuard.admitted, false);

    // Verify RCPT-1389 direct single-node loop endpoints (/placement/explain, /audit/true-sm, /dialogs/:dialogId/close)
    const pRes = await fetch(`${srv.baseUrl}/placement/explain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorName: 'matmul_filter', arithmeticIntensityFlopsPerByte: 22, busUtilizationRatio: 0.9 }),
    });
    assert.equal(pRes.status, 200);
    const pJson = await pRes.json();
    assert.equal(pJson.data.busSaturationGuard.forceForklessMode, true);
    assert.ok(pJson.data.decision.targetPlane);

    const aRes = await fetch(`${srv.baseUrl}/audit/true-sm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ incumbentStack: 'neon-modal-eu-pinned', observedSmActivePct: 30 }),
    });
    assert.equal(aRes.status, 200);
    const aJson = await aRes.json();
    assert.ok(aJson.data.audit.savingsPct > 0);

    const cRes = await fetch(`${srv.baseUrl}/dialogs/nonexistent-dlg/close`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(cRes.status, 200);
    const cJson = await cRes.json();
    assert.equal(cJson.data.atomicOrderingVerified, true);

    // Verify RCPT-1392 Homeostatic Admission Fuse (>80% host RSS rejects non-critical fork with 503) & speculative_gate
    const fuseReject = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'non-critical-burst-fork', observedHostRssPct: 86 }),
    });
    assert.equal(fuseReject.status, 503);

    const specGateSql = await fetch(`${srv.baseUrl}/workspaces/${wsId}/branches/${mainBranchId}/sql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        checkpoint_mode: 'speculative_gate',
        query:
          "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('tx-gate-1', 'gate-co', 'api', 50, 5, 'approved', 'agent');",
      }),
    });
    assert.equal(specGateSql.status, 202);

    // Verify RCPT-1393 unauthenticated <1s PLG Claimable Workspace endpoint
    const claimRes = await fetch(`${srv.baseUrl}/workspaces/claimable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'plg-instant-sandbox', region: 'us-east-1' }),
    });
    assert.equal(claimRes.status, 201);
    const claimJson = await claimRes.json();
    assert.ok(claimJson.data.activationMs < 1000);
    assert.equal(claimJson.data.expiresInHours, 72);
    assert.equal(claimJson.data.idleAutoHibernationSec, 60);
    assert.ok(claimJson.data.claimUrl.includes('/claim'));
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});


