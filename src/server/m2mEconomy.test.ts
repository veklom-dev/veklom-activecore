import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createApiApp } from '../../server.ts';
import { resetAuthLockoutState } from './ismHardeningMiddleware.ts';

test('M2M Side Economy & Least-Privilege Permissions E2E: auth, OpenAPI/MCP discovery, x402 settlement, Law Zero cap, read-only guardrail, and audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ac-m2m-e2e-'));
  const prevToken = process.env.ACTIVECORE_SESSION_TOKEN;
  const m2mToken = 'm2m-agent-token-9f8e7d6c5b4a3210fedcba9876543210';
  process.env.ACTIVECORE_SESSION_TOKEN = m2mToken;
  resetAuthLockoutState();

  const { app, store } = createApiApp({ dataDir: tmpDir });
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}/api/v3`;
  const authHeaders = {
    Authorization: `Bearer ${m2mToken}`,
    'Content-Type': 'application/json',
  };

  try {
    // 1. Fail-closed auth: unauthenticated M2M agent is blocked (401), authenticated agent succeeds (200)
    const unauth = await fetch(`${baseUrl}/mcp/tools`);
    assert.equal(unauth.status, 401);

    const openApiRes = await fetch(`${baseUrl}/openapi.json`, { headers: authHeaders });
    assert.equal(openApiRes.status, 200);
    const openApi = await openApiRes.json();
    assert.equal(openApi.openapi, '3.1.0');

    const mcpToolsRes = await fetch(`${baseUrl}/mcp/tools`, { headers: authHeaders });
    assert.equal(mcpToolsRes.status, 200);
    const mcpTools = await mcpToolsRes.json();
    assert.ok(Array.isArray(mcpTools.data.tools) && mcpTools.data.tools.length >= 4);

    // 2. M2M x402 HTTP 402 payment challenge -> settlement -> replay protection (409)
    const chalRes = await fetch(`${baseUrl}/x402/challenge?priceUsdc=0.25`, { headers: authHeaders });
    assert.equal(chalRes.status, 402);
    const chal = await chalRes.json();
    assert.equal(chal.x402Version, 1);

    const settleRes = await fetch(`${baseUrl}/x402/settle`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        network: 'base',
        amountUsdc: 0.25,
        payer: '0xM2MAutonomousAgent01',
        nonce: 'm2m-nonce-001',
        hardwareKeyApproved: true,
      }),
    });
    assert.equal(settleRes.status, 201);
    const settled = await settleRes.json();
    assert.ok(settled.data && Object.keys(settled.data).length > 0);

    const replayRes = await fetch(`${baseUrl}/x402/settle`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        network: 'base',
        amountUsdc: 0.25,
        payer: '0xM2MAutonomousAgent01',
        nonce: 'm2m-nonce-001',
      }),
    });
    assert.equal(replayRes.status, 409);

    // 3. Bucket B Law Zero spend cap: within-cap commits (200), over-cap evaporates with 0 persistent bytes (422)
    const passProposal = await fetch(`${baseUrl}/switchboard/bucket-b/evaluate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ amountUsdc: 15, verifierPassed: true, hardwareKeyApproved: true }),
    });
    assert.equal(passProposal.status, 200);
    const passBody = await passProposal.json();
    assert.equal(passBody.data.committed, true);

    const overCapProposal = await fetch(`${baseUrl}/switchboard/bucket-b/evaluate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ amountUsdc: 25000, verifierPassed: true, hardwareKeyApproved: true }),
    });
    assert.equal(overCapProposal.status, 422);
    const overCapBody = await overCapProposal.json();
    assert.equal(overCapBody.data.evaporated, true);
    assert.equal(overCapBody.data.persistentBytesWritten, 0);

    // 4. MCP JSON-RPC 2.0 tool discovery + Read-Only Guardrail enforcement on mutating SQL
    const rpcListRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.equal(rpcListRes.status, 200);
    const rpcList = await rpcListRes.json();
    assert.ok(Array.isArray(rpcList.result?.tools) && rpcList.result.tools.length >= 4);

    const wsList = await (await fetch(`${baseUrl}/workspaces`, { headers: authHeaders })).json();
    const workspaces = Array.isArray(wsList.data) ? wsList.data : wsList.data.workspaces;
    const wsId = workspaces[0].id;
    const brId = workspaces[0].branches[0].id;

    // Enable readOnlyMode guardrail -> SELECT succeeds, INSERT is blocked
    const roOn = await fetch(`${baseUrl}/guardrails`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ readOnlyMode: true }),
    });
    assert.equal(roOn.status, 200);

    const readSql = await fetch(`${baseUrl}/workspaces/${wsId}/branches/${brId}/sql`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ query: 'SELECT COUNT(*) AS cnt FROM active_state' }),
    });
    assert.equal(readSql.status, 200);

    const writeSql = await fetch(`${baseUrl}/workspaces/${wsId}/branches/${brId}/sql`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        query: "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('m2m-ro-test', 'agent', 'test', 10, 1, 'pending', 'm2m')",
      }),
    });
    assert.equal(writeSql.status, 403);

    // 5. Audit log SHA-256 chain & /api/v3/ready remain intact
    const readyRes = await fetch(`${baseUrl}/ready`, { headers: authHeaders });
    assert.equal(readyRes.status, 200);
    const readyBody = await readyRes.json();
    assert.equal(readyBody.status, 'ready');
    assert.equal(readyBody.checks.sqliteAuditChainIntact, true);
  } finally {
    resetAuthLockoutState();
    if (prevToken === undefined) delete process.env.ACTIVECORE_SESSION_TOKEN;
    else process.env.ACTIVECORE_SESSION_TOKEN = prevToken;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
