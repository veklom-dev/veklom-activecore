import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInitialWorkspace,
  evaluateRuntimeGuardrails,
  executeActiveSql,
} from './activeFabricEngine.ts';
import { CAMERA_PRESETS, computeSpatialVisualCues } from './spatialTelemetry.ts';

test('nominal hardware guardrails project calm nominal tones and fast LMCache flow', () => {
  const ws = createInitialWorkspace();
  const guardrails = evaluateRuntimeGuardrails({
    hostRamGB: 1536,
    activeDatasetGB: 960,
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    logSequencerEnabled: true,
    memoryBusUtilGBs: 42,
    writebackBufferPct: 48,
    lmCacheRdmaEnabled: true,
    numaLocalPinned: true,
    migSlicesActive: 4,
    rawNvmlUtilPct: 98,
    trueSmActivePct: 72,
  });

  const cues = computeSpatialVisualCues({
    guardrails,
    hostRamGB: 1536,
    rawNvmlUtilPct: 98,
    branches: ws.branches,
    lastSqlResult: null,
  });

  assert.equal(cues.layer1Tone, 'nominal');
  assert.equal(cues.layer2Tone, 'nominal');
  assert.equal(cues.layer3Tone, 'nominal');
  assert.equal(cues.vlinkGateBlocked, false);
  assert.ok(cues.vlinkPacketSpeed > 1.2);
});

test('exceeding 76 GB/s bus admission gate blocks Vlink flow and turns Layer 2 critical', () => {
  const ws = createInitialWorkspace();
  const guardrails = evaluateRuntimeGuardrails({
    hostRamGB: 1536,
    activeDatasetGB: 960,
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    logSequencerEnabled: true,
    memoryBusUtilGBs: 84,
    writebackBufferPct: 88,
    lmCacheRdmaEnabled: true,
    numaLocalPinned: true,
    migSlicesActive: 4,
    rawNvmlUtilPct: 98,
    trueSmActivePct: 24,
  });

  const cues = computeSpatialVisualCues({
    guardrails,
    hostRamGB: 1536,
    rawNvmlUtilPct: 98,
    branches: ws.branches,
    lastSqlResult: null,
  });

  assert.equal(cues.vlinkGateBlocked, true);
  assert.equal(cues.layer2Tone, 'critical');
  assert.equal(cues.layer3Tone, 'warning');
  assert.ok(cues.vlinkPacketSpeed < 0.2);
});

test('SQL execution placement maps cleanly to Layer 1 in-situ vs Layer 3 MIG pulse target', () => {
  const ws = createInitialWorkspace();
  const branch = ws.branches[0];

  const scalarRes = executeActiveSql(
    "INSERT INTO active_state (amount = 14000, risk = 90);",
    branch.records,
    ws.ecaRules,
    branch.gpuProfile
  );
  const migRes = executeActiveSql(
    "SELECT LLM_SCORE(tenant, risk_score) FROM active_state;",
    branch.records,
    ws.ecaRules,
    branch.gpuProfile
  );

  const guardrails = evaluateRuntimeGuardrails({
    hostRamGB: 1536,
    activeDatasetGB: 700,
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    logSequencerEnabled: true,
    memoryBusUtilGBs: 40,
    writebackBufferPct: 40,
    lmCacheRdmaEnabled: true,
    numaLocalPinned: true,
    migSlicesActive: 4,
    rawNvmlUtilPct: 98,
    trueSmActivePct: 70,
  });

  const scalarCue = computeSpatialVisualCues({
    guardrails,
    hostRamGB: 1536,
    rawNvmlUtilPct: 98,
    branches: ws.branches,
    lastSqlResult: scalarRes,
  });
  const migCue = computeSpatialVisualCues({
    guardrails,
    hostRamGB: 1536,
    rawNvmlUtilPct: 98,
    branches: ws.branches,
    lastSqlResult: migRes,
  });

  assert.equal(scalarCue.lastPulseTarget, 'layer1-scalar');
  assert.equal(migCue.lastPulseTarget, 'layer3-mig');
  assert.equal(Object.keys(CAMERA_PRESETS).length, 4);
});
