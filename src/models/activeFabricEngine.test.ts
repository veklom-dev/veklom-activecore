import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInitialWorkspace,
  forkWorkspaceBranch,
  rollbackBranchToCheckpoint,
  executeActiveSql,
  evaluateRuntimeGuardrails,
  calculateMonthlyTcoComparison,
  evaluatePrefillRdmaMetrics,
  compilePortableOciBundle,
  computePerSecondRunCostUsd,
  calculatePodFleetEconomics,
} from './activeFabricEngine';

test('UnifiedBranchManifest: fork creates new LSN/DeltaFS/Firecracker pointers without duplicating base GB', () => {
  const ws = createInitialWorkspace('agent-swe-test');
  const main = ws.branches[0];
  const forked = forkWorkspaceBranch(main, 'mcts-trial-99', {
    gpuProfile: 'rtx6000-1g.24gb',
    substrate: 'xfs-reflink-zfs',
  });

  assert.equal(forked.name, 'mcts-trial-99');
  assert.equal(forked.parentBranchId, main.id);
  assert.equal(forked.baseStateGB, main.baseStateGB);
  assert.ok(forked.cowDeltaMB < 1);
  assert.ok(forked.provisionMs < 250);
  assert.notEqual(forked.manifest.postgresLsn, main.manifest.postgresLsn);
  assert.notEqual(forked.manifest.deltaFsOverlayLayer, main.manifest.deltaFsOverlayLayer);
});

test('DeltaBox rollback restores branch records and CoW delta to selected checkpoint', () => {
  const ws = createInitialWorkspace();
  const branch = ws.branches[1]; // mcts-rollout-07 has 2 checkpoints
  assert.equal(branch.records.length, 6);
  const rolled = rollbackBranchToCheckpoint(branch, branch.checkpoints[0].id);
  assert.equal(rolled.records.length, 5);
  assert.equal(rolled.cowDeltaMB, 0);
  assert.equal(rolled.checkpoints.length, 1);
});

test('Active SQL + Starburst ECA executes high-risk INSERT in-situ and triggers fraud hold without GPU offload', () => {
  const ws = createInitialWorkspace();
  const branch = ws.branches[0];
  const res = executeActiveSql(
    'INSERT INTO active_state (amount=15000, risk=92);',
    branch.records,
    ws.ecaRules,
    branch.gpuProfile
  );

  assert.equal(res.rowsAffected, 1);
  assert.equal(res.returnedRows[0].status, 'flagged');
  assert.equal(res.ecaEventsFired.length, 1);
  assert.equal(res.placement.plane, 'Plane 3A: In-Situ CPU (Scalar / AVX2)');
  assert.equal(res.placement.avx512Gated, false);
  assert.ok(res.placement.executionLatencyUs < 100);
});

test('Roofline explain routes K-Means analytics to Gated AVX-512 and LLM_SCORE to Hardware MIG GPU', () => {
  const ws = createInitialWorkspace();
  const branch = ws.branches[0];

  const kmeans = executeActiveSql(
    'SELECT KMEANS(embedding, 16) FROM active_state;',
    branch.records,
    ws.ecaRules,
    branch.gpuProfile
  );
  assert.equal(kmeans.placement.plane, 'Plane 3A: In-Situ CPU (Gated AVX-512)');
  assert.equal(kmeans.placement.avx512Gated, true);

  const decode = executeActiveSql(
    'SELECT DECODE_FAST(prompt) FROM active_state;',
    branch.records,
    ws.ecaRules,
    'h100-1g.10gb'
  );
  assert.equal(decode.placement.plane, 'Plane 3B-Decode: Pinned Local HBM + MIG');
  assert.equal(decode.placement.executionLatencyUs, 23);

  const llm = executeActiveSql(
    'SELECT LLM_SCORE(prompt) FROM active_state;',
    branch.records,
    ws.ecaRules,
    'rtx6000-1g.24gb'
  );
  assert.equal(llm.placement.plane, 'Plane 3B-Prefill: Immutable RoCEv2 RDMA + MIG');
  assert.match(llm.placement.compilerStack, /RTX PRO 6000/);
});

test('Runtime guardrails enforce 76 GB/s bus gate, thp=never, <65us tail latency, 10 GB/s LMCache, and v2 RCPT-1473 contracts', () => {
  const nominal = evaluateRuntimeGuardrails({
    hostRamGB: 128,
    activeDatasetGB: 64,
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    logSequencerEnabled: true,
    memoryBusUtilGBs: 52,
    writebackBufferPct: 45,
    lmCacheRdmaEnabled: true,
    numaLocalPinned: true,
    migSlicesActive: 7,
    rawNvmlUtilPct: 98,
    trueSmActivePct: 40,
    rdmaLatencyUs: 48,
    hbmUsagePct: 72,
    versionGateMismatch: false,
  });

  assert.equal(nominal.overallHealth, 'nominal');
  assert.equal(nominal.busGateAction, 'ACCEPT_KERNELS');
  assert.equal(nominal.rdmaPrefixAction, 'IMMUTABLE_RDMA_READ');
  assert.equal(nominal.hbmEvictionActive, false);
  assert.ok(nominal.tailLatencyUs < 65);
  assert.equal(nominal.kvCacheThroughputGBs, 10.0);
  assert.equal(nominal.allocatableRamCapPct, 80);

  const rdmaFallback = evaluateRuntimeGuardrails({
    hostRamGB: 128,
    activeDatasetGB: 64,
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    logSequencerEnabled: true,
    memoryBusUtilGBs: 52,
    writebackBufferPct: 45,
    lmCacheRdmaEnabled: true,
    numaLocalPinned: true,
    migSlicesActive: 7,
    rawNvmlUtilPct: 98,
    trueSmActivePct: 40,
    rdmaLatencyUs: 240,
    hbmUsagePct: 93,
    versionGateMismatch: false,
  });
  assert.equal(rdmaFallback.rdmaPrefixAction, 'LOCAL_RECOMPUTE_FALLBACK');
  assert.equal(rdmaFallback.hbmEvictionActive, true);
  assert.equal(rdmaFallback.kvCacheThroughputGBs, 0.3);

  const degraded = evaluateRuntimeGuardrails({
    hostRamGB: 64,
    activeDatasetGB: 40,
    valkeyPolicy: 'unix-fork-cow',
    thpDisabled: false,
    logSequencerEnabled: false,
    memoryBusUtilGBs: 82,
    writebackBufferPct: 92,
    lmCacheRdmaEnabled: false,
    numaLocalPinned: false,
    migSlicesActive: 1,
    rawNvmlUtilPct: 99,
    trueSmActivePct: 14,
    versionGateMismatch: true,
  });

  assert.equal(degraded.overallHealth, 'critical');
  assert.equal(degraded.busGateAction, 'REJECT_NEW_KERNELS');
  assert.equal(degraded.rdmaPrefixAction, 'ABORT_VERSION_MISMATCH');
  assert.equal(degraded.thpAlertActive, true);
  assert.equal(degraded.wbFenceTriggered, true);
  assert.ok(degraded.tailLatencyUs > 500);
  assert.equal(degraded.kvCacheThroughputGBs, 0.3);
});

test('TCO calculator matches verified late-2026 Wedge 1 ($4,823 vs $32,284 = 85.1% saved) and Wedge 2 ($3,680 vs $20,480 = 82.0% saved)', () => {
  const wedge1Eu = calculateMonthlyTcoComparison({
    wedge: 'agent_sandboxes',
    dailyAgents: 1000,
    activeHoursPerAgentDay: 1,
    gpuBurstMinutesPerAgentDay: 5,
    cowStorageGB: 520,
    euNarrowRegionPinned: true,
    monthlyRequestsMillions: 50,
    incumbentH100Count: 4,
  });

  const afW1 = wedge1Eu.find((r) => r.isActiveFabric)!;
  const neonModalEu = wedge1Eu.find((r) => r.id === 'neon-modal')!;
  assert.equal(afW1.totalMonthlyUsd, 4823);
  assert.ok(neonModalEu.totalMonthlyUsd > 32000 && neonModalEu.totalMonthlyUsd < 32600);
  assert.ok(neonModalEu.savingsVsActiveFabricPct >= 84.5 && neonModalEu.savingsVsActiveFabricPct <= 85.5);

  const wedge2 = calculateMonthlyTcoComparison({
    wedge: 'realtime_inference',
    dailyAgents: 1000,
    activeHoursPerAgentDay: 1,
    gpuBurstMinutesPerAgentDay: 5,
    cowStorageGB: 520,
    euNarrowRegionPinned: false,
    monthlyRequestsMillions: 50,
    incumbentH100Count: 4,
  });

  const afW2 = wedge2.find((r) => r.isActiveFabric)!;
  const lakebaseBaseten = wedge2.find((r) => r.id === 'lakebase-baseten')!;
  assert.equal(afW2.totalMonthlyUsd, 3679.9);
  assert.equal(lakebaseBaseten.totalMonthlyUsd, 20480);
  assert.equal(lakebaseBaseten.savingsVsActiveFabricPct, 82.0);
});

test('Multi-engine branch couples PostgreSQL 18, MySQL/MariaDB, ClickHouse, Qdrant, DuckDB, and Valkey 9.2 atomically', () => {
  const ws = createInitialWorkspace('polyglot-agent');
  const main = ws.branches[0];
  assert.equal(main.engines.length, 6);
  assert.ok(main.engines.includes('mysql-mariadb'));
  assert.ok(main.engines.includes('clickhouse'));
  assert.ok(ws.provisionedMs < 1000);
  assert.equal(ws.autoHibernateSec, 60);

  const customFork = forkWorkspaceBranch(main, 'mysql-rag-branch', {
    engines: ['postgres-18', 'mysql-mariadb', 'qdrant', 'valkey-9.2'],
  });
  assert.deepEqual(customFork.engines, ['postgres-18', 'mysql-mariadb', 'qdrant', 'valkey-9.2']);
});

test('RCPT-1473 prefill RDMA delivers >=30% speedup for >4,096 tokens and falls back above 200 us', () => {
  const hit = evaluatePrefillRdmaMetrics(8192, 48, true, false);
  assert.equal(hit.route, 'IMMUTABLE_RDMA_PREFIX');
  assert.ok(hit.speedupPct >= 30);

  const fallback = evaluatePrefillRdmaMetrics(8192, 235, true, false);
  assert.equal(fallback.route, 'LOCAL_RECOMPUTE_FALLBACK');
  assert.equal(fallback.speedupPct, 0);

  const aborted = evaluatePrefillRdmaMetrics(8192, 48, true, true);
  assert.equal(aborted.route, 'ABORT_VERSION_MISMATCH');
  assert.equal(aborted.effectivePrefillMs, 0);

  const shortPrompt = evaluatePrefillRdmaMetrics(2048, 48, true, false);
  assert.equal(shortPrompt.route, 'LOCAL_HBM_DIRECT');
});

test('Hardware MIG avoids 18.5x noisy-neighbor time-slicing slowdown and portable OCI compiles zero-lock-in K8s YAML', () => {
  const timeSliced = evaluateRuntimeGuardrails({
    hostRamGB: 128,
    activeDatasetGB: 64,
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    logSequencerEnabled: true,
    memoryBusUtilGBs: 44,
    writebackBufferPct: 45,
    lmCacheRdmaEnabled: true,
    numaLocalPinned: true,
    migSlicesActive: 4,
    rawNvmlUtilPct: 98,
    trueSmActivePct: 72,
    gpuIsolationMode: 'time-slicing',
  });
  assert.equal(timeSliced.overallHealth, 'critical');
  assert.ok(timeSliced.tailLatencyUs >= 900);

  const oci = compilePortableOciBundle({
    fnName: 'rl_rollout_step',
    branchName: 'mcts-rollout-07',
    region: 'eu-central-1',
    gpuProfile: 'h100-1g.10gb',
  });
  assert.equal(oci.noDockerfileRequired, true);
  assert.equal(oci.zeroVendorLockIn, true);
  assert.match(oci.targetK8sManifest, /kind: Deployment/);
  assert.match(oci.targetK8sManifest, /nvidia\.com\/mig-1g\.10gb/);

  const cpuOnlyCost = computePerSecondRunCostUsd(1.0, 'h100-1g.10gb', false);
  const migBurstCost = computePerSecondRunCostUsd(1.0, 'h100-1g.10gb', true);
  assert.ok(cpuOnlyCost > 0 && migBurstCost > cpuOnlyCost);
});

test('Reference 3-Layer Pod economics hit 71.8% GM / 75.8% blended BYOC / 8.4 mo payback and survive 50% GPU utilization cliff', () => {
  const target = calculatePodFleetEconomics(70, 25);
  assert.equal(target.podMonthlyRevUsd, 107484);
  assert.equal(target.podMonthlyCostUsd, 30332);
  assert.equal(target.managedGrossMarginPct, 71.8);
  assert.equal(target.blendedGrossMarginPct, 75.8);
  assert.equal(target.cashPaybackMonths, 8.4);

  const cliff = calculatePodFleetEconomics(50, 25);
  const rtx = cliff.nodes.find((n) => n.id === 'rtx6000')!;
  const h100Full = cliff.nodes.find((n) => n.id === 'h100-full')!;
  assert.equal(rtx.negativeAtUtil, true);
  assert.equal(h100Full.negativeAtUtil, true);
  assert.ok(cliff.managedGrossMarginPct > 55);
});


