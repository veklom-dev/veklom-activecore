import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  canonicalHash,
  classifyBranchSensitivity,
  buildUnifiedBranchManifest,
  verifyUnifiedBranchManifest,
  ensureBranchCryptoShredKey,
  cryptoShredBranchKey,
  runCacheFlushScrubBenchmark,
  evaluateRooflinePlacement,
  probeHostGpuHardware,
  computeTrueSmMultiplierAudit,
  evaluateHbmMemoryWallGuard,
  evaluateQuantizationPerplexityGuard,
  evaluateSpeculativeAcceptanceGuard,
  runMemoryWallAuditBenchmark,
  evaluateRdmaFabricLatencyGuard,
  evaluateRdmaRegistrationLimitGuard,
  evaluateRdmaCpuFreqGuard,
  UcxRdmaBridgeService,
  evaluateSinglePodBandwidthGuard,
  evaluateSinglePodLoadSheddingGuard,
  evaluateSinglePodScaleOutGate,
  evaluateSinglePodLeanDecision,
  SinglePodLeanValidatorService,
  evaluateByomBandwidthQueueGuard,
  evaluateByomKernelDriftGuard,
  evaluateByomPageFaultGuard,
  evaluateByomBareMetalDecision,
  ByomBareMetalDeploymentService,
  buildAuditedKernelTuningScript,
  evaluateRingP99FailClosedGuard,
  evaluateRingFragmentationGuard,
  evaluateIpiThrottleGuard,
  evaluateUserSpacePinnedRingDecision,
  probeReadOnlyIpiTelemetry,
  UserSpacePinnedRingService,
  evaluatePodDepreciationGuard,
  evaluateByocJitterThrottleGuard,
  evaluateByocHbmWallGuard,
  evaluateByocTieredFundingDecision,
  ByocTieredPodFundingService,
  probeHostTeeHardware,
  evaluateTeeDebuggerZeroizeGuard,
  evaluateTeeAttestationTimeoutGuard,
  evaluateTeeOverheadThrottleGuard,
  evaluateTeeAttestationDecision,
  TeeRemoteAttestationService,
  evaluateBoundedStateSizeGuard,
  evaluatePruningLatencyGuard,
  evaluatePartitionFailClosedGuard,
  evaluateBoundedStateDecision,
  BoundedStateFabricService,
  evaluateAtomicSwapLatencyGuard,
  evaluateArchivalBufferCapGuard,
  evaluateAtomicPointerNullGuard,
  evaluateDoubleBufferedAtomicDecision,
  DoubleBufferedAtomicStateService,
  evaluateDependencyDepthGuard,
  evaluateIpiDeadbandGuard,
  evaluate4kbPagePinGuard,
  evaluatePidDependencySyncDecision,
  PidDependencySyncService,
  evaluateEmergencyFlushGuard,
  evaluateDynamicDeadBandGuard,
  evaluateCacheMissAffinityGuard,
  evaluateDeadBandPollingDecision,
  DeadBandAdaptivePollingService,
  evaluatePccVerificationTimeoutGuard,
  evaluatePccInvariantClauseLimitGuard,
  evaluatePccCapabilityScopeGuard,
  evaluatePccKernelDecision,
  ProofCarryingContractKernelService,
  evaluateRcuUpdateLatencyGuard,
  evaluateRcuMemoryPruningGuard,
  evaluateRcuVersionConsistencyGuard,
  evaluateRcuInvariantDecision,
  RcuVersionedInvariantService,
  jcsCanonicalizeString,
  MANIFEST_CURRENT_SCHEMA_VERSION,
} from './unifiedManifestEngine.ts';
import {
  decryptBranchPayloadAes256Gcm,
  encryptBranchPayloadAes256Gcm,
  evaluateHeapPressureEmergencyZeroizeContract,
  evaluateKeyPinningContract,
  evaluateNullKeyDecryptContract,
  physicallyWipeBranchFiles,
  provisionEphemeralBranchKey,
} from './branchEngine.ts';
import {
  AtomicWipeTransactionService,
  BatchedCowShearPinService,
  CowCryptoShredMlockService,
  DefensiveCostGatingAuditService,
  DualThresholdDerivativeGovernorService,
  evaluateAmbientOffsetGuard,
  evaluateAtomicContentionGuard,
  evaluateAtomicWipeTransactionDecision,
  evaluateBatchedCowShearPinDecision,
  evaluateBatchedUnlinkLatencyGuard,
  evaluateBinarySizeIncreaseGuard,
  evaluateBitmaskBufferBoundsGuard,
  evaluateBitmaskUpdateThrottleGuard,
  evaluateBitmaskWatchdogGuard,
  evaluateBranchAdmissionRateGuard,
  evaluateBufferScalingLatencyGuard,
  evaluateCircularBufferBoundsGuard,
  evaluateCowCryptoShredDecision,
  evaluateCrashRecoveryCiphertextGuard,
  evaluateDefensiveCostGatingDecision,
  evaluateDerivativeNoiseFilterGuard,
  evaluateDualThresholdGovernorDecision,
  evaluateFabricSamplingIntervalGuard,
  evaluateForensicPlaintextScanGuard,
  evaluateFtlCryptoShredDecision,
  evaluateHardLimitBreakerGuard,
  evaluateHomeostaticRssDecision,
  evaluateHotPathSyscallGuard,
  evaluateHybridAbiGovernorDecision,
  evaluateHybridLandlockBranchDecision,
  evaluateHybridPidBreakerDecision,
  evaluateHysteresisGapGuard,
  evaluateInstanceIdSchemaGuard,
  evaluateInterruptStormJitterContract,
  evaluateJcsCrossLanguageParityGuard,
  evaluateJcsNestingDepthGuard,
  evaluateJcsPayloadSizeGuard,
  evaluateLockHierarchyWatchdogDecision,
  evaluateLockOrderHierarchyContract,
  evaluateManifestGovernanceSealDecision,
  evaluateManifestHashChainGuard,
  evaluateManifestLatencyBudgetGuard,
  evaluateManifestSchemaVersionGuard,
  evaluateManifestSignatureGuard,
  evaluateMemlockLimitGuard,
  evaluateMemoryBusSaturationGuard,
  evaluateMidCycleProportionalCostGuard,
  evaluateMlockPinningGuard,
  evaluateNumaCachePressureGuard,
  evaluateNumaPinnedBitmaskDecision,
  evaluateNumaRemoteAccessGuard,
  evaluateNumaThreadMigrationGuard,
  evaluatePageCacheResidueGuard,
  evaluatePageFaultLatencyGuard,
  evaluatePerCoreBitmaskDecision,
  evaluatePidCpuOverheadGuard,
  evaluatePinnedVmaOomGuard,
  evaluatePinnedVmaPolicyDecision,
  evaluatePolicyUpdatePendingGuard,
  evaluateProcessExitCgroupCleanupGuard,
  evaluateReadOnlyPolicyWriteGuard,
  evaluateRfc8785JcsDecision,
  evaluateRssPreAllocationGuard,
  evaluateSnapshotBeforeWipeContract,
  evaluateStaticCircularBufferDecision,
  evaluateStaticSchemaSerializationDecision,
  evaluateStaticSchemaVersionGuard,
  evaluateStaticSerializationLatencyGuard,
  evaluateSyscallTokenSignatureGuard,
  evaluateThermalHysteresisGovernorGuard,
  evaluateThpCompactionGuard,
  evaluateThpDisabledContract,
  evaluateWatchdogOverheadContract,
  evaluateWedge2FlagMismatchGuard,
  FtlCryptoShredWipeService,
  HomeostaticRssGateService,
  HybridAbiGovernorService,
  HybridLandlockEphemeralBranchService,
  HybridPidCircuitBreakerService,
  LockHierarchyWatchdogService,
  ManifestGovernanceSealService,
  NumaPinnedRcuBitmaskService,
  PerCoreBitmaskValidatorService,
  PinnedVmaReadOnlyPolicyService,
  DualCommercialWedgeService,
  Rfc8785JcsParityService,
  ShearPinAdmissionService,
  SingleNodeXfsCgroupService,
  StaticCircularBufferCasService,
  StaticSchemaCompilerService,
  evaluateWorkspaceConcurrencyGuard,
  evaluateIdleMemoryBallooningGuard,
  evaluateMultiFactorAuditNormalizationGuard,
  evaluateDualCommercialWedgeDecision,
  evaluateAdmissionMemoryFuseGuard,
  evaluateBiscuitMaxHopsGuard,
  evaluateCowBranchCpuThrottleGuard,
  evaluateShearPinAdmissionDecision,
  evaluateCloneRateQueueGuard,
  evaluateCgroupMemoryHighGuard,
  evaluateLandlockAccessGuard,
  evaluateSingleNodeXfsCgroupDecision,
  evaluatePidDampingGuard,
  evaluateHardMemoryFloorGuard,
  evaluateForklessRdbQueueLimitGuard,
  evaluateHardFalsificationGates,
  evaluateForklessRdbPidDecision,
  ForklessRdbPidAdmissionService,
  evaluateAgRebalanceLatencyGuard,
  evaluateExtentFragmentationGuard,
  evaluateBaseImageWriteGuard,
  routeAgentToAllocationGroup,
  evaluateXfsReflinkAgShardingDecision,
  XfsReflinkAgShardingService,
  evaluateSnapshotWriteTrapGuard,
  evaluateActiveBranchCapGuard,
  evaluateNetworkCapabilityGuard,
  verifySemanticCoWDiff,
  evaluateCowVerificationGateDecision,
  CowReadOnlyVerificationGateService,
  evaluateTriggerExecutionTimeoutGuard,
  evaluateWasmHeapResetGuard,
  evaluateWasmSandboxBoundaryGuard,
  evaluateWasmTriggerDecision,
  WasmInProcessTriggerService,
  evaluateDynamicMigrationAbortGuard,
  evaluateStaticPoolAdmissionGuard,
  evaluateMemoryBus85SaturationGuard,
  evaluateStaticPinnedAdmissionDecision,
  UserSpaceTokenBucket,
  StaticPinnedTokenBucketService,
  decideArithmeticIntensityPlacement,
  evaluateLogicalDataset50PctCapGuard,
  probeAndRecommendHostSnapshotConfig,
  RooflineMigSnapshotManagerService,
} from './capabilityIsolationEngine.ts';
import { ActiveFabricMonitor } from './fabricMonitor.ts';
import { GnomLedgerCacheService } from './gnomLedgerCacheEngine.ts';
import { PreForkedCowWorkerPoolService } from './preforkCowPoolEngine.ts';
import { MerkleDagProvenanceService } from './merkleDagProvenanceEngine.ts';
import { VersionedOutcomeService } from './versionedOutcomeEngine.ts';
import { BiscuitTokenService } from './biscuitTokenEngine.ts';
import { FirewallDeploymentAuditorService } from './firewallAuditEngine.ts';
import {
  EpycNumaValkeyService,
  evaluateBandwidthSaturationGuard,
  evaluateNumaAffinityGuard,
  evaluateMemoryDensityEvictionGuard,
} from './epycNumaValkeyEngine.ts';
import {
  sanitizeDialogId,
  selectLeastLoadedCore,
  signHandoffToken,
  verifyHandoffToken,
  encodePageAlignedStateRegion,
  decodePageAlignedStateRegion,
  AgentProtoRegionManager,
} from './agentProtoEngine.ts';
import {
  signAttenuatedJwt,
  verifyAttenuatedJwtLocal,
  validateSubDelegationAttenuation,
  classifyTieredAuthPath,
} from './delegationEngine.ts';
import {
  isPrivateVpcOrLoopbackHost,
  computeBoundedGossipPlan,
  DawnGossipService,
} from './dawnGossipEngine.ts';
import {
  buildTelemetryMerkleTree,
  generateMerkleProof,
  verifyMerkleProof,
  detectRssTelemetrySpoof,
  adaptSamplingFrequencyHz,
  WimseAttestationService,
} from './wimseAttestationEngine.ts';
import {
  FIXED_FLATBUFFER_FRAME_BYTES,
  encodeFlatBufferFrame,
  decodeFlatBufferFrame,
  evaluateStreamPriorityDecision,
  runDampedSpatialFenceProbe,
  MultiplexedBinaryTransportService,
} from './webTransportCodec.ts';
import {
  detectIrreversibleSideEffect,
  validateDelegationHierarchy,
  MultiHopCoordinator,
} from './multiHopCoordinator.ts';
import {
  validate4KBPageAlignment,
  evaluateFaultRateGuard,
  evaluateMmuFaultDecision,
  MmuGuardService,
} from './mmuGuardEngine.ts';

test('4th ABI & All 5 Cryptographic/Systems Audit Fixes: canonicalHash, signed generatedAt/governance_summary, anti-spoof sensitivity, RSS roofline gate, Wedge 2 TCO, crypto-shred & x86 clflush (<5ms)', () => {
  // Fix #2: canonicalHash is strictly key-order invariant (nested objects too)
  const h1 = canonicalHash({ b: 2, a: { y: true, x: [1, { d: 4, c: 3 }] } });
  const h2 = canonicalHash({ a: { x: [1, { c: 3, d: 4 }], y: true }, b: 2 });
  assert.equal(h1, h2);
  assert.equal(h1.length, 64);

  // Fix #1: generatedAt and governance_summary are covered by manifest_sha256 + Ed25519 signature
  const attest = new WimseAttestationService();
  const monitor = new ActiveFabricMonitor();
  const snap = monitor.getSnapshot(true);

  const manifest = buildUnifiedBranchManifest({
    workspaceId: 'ws-test-abi',
    branchId: 'br-ephemeral-pay',
    branchName: 'ephemeral-payment-eval',
    dataVersion: 3,
    latestCheckpointId: 'chk-01',
    dbFileName: 'br-ephemeral-pay.sqlite',
    dbSha256: crypto.createHash('sha256').update('sqlite-bytes').digest('hex'),
    cowUsed: true,
    pageCount: 16,
    triggers: ['trg_eca_fraud_gate'],
    tableNames: ['active_state'],
    ecaRulesDigestSource: { z: 1, a: 2 },
    dialogId: 'dlg-abi-001',
    parentDialogId: null,
    vmStateId: 'mem-region:dlg-abi-001',
    capabilityTokenRaw: 'ac_del_sample_token',
    spendCapUsd: 2.5,
    maxHops: 3,
    retentionPolicy: 'ephemeral_wipe_on_close',
    requestedSensitivityTier: 'non_sensitive', // Attempted downgrade spoof on a payment branch!
    checkpointDiffDigest: 'diff-sha-abc',
    monitorSnapshot: snap,
    signFn: (payload) => attest.signPayload(payload),
  });

  // Server classifier blocked downgrade spoof -> enforced sensitive + RAM crypto-shred key
  assert.equal(manifest.governance_summary.sensitivityTier, 'sensitive');
  assert.ok(manifest.governance_summary.cryptoShredKeyId?.startsWith('csk-'));

  const okVerify = verifyUnifiedBranchManifest(manifest, (p, s) => attest.verifyPayload(p, s));
  assert.equal(okVerify.valid, true);
  assert.equal(okVerify.digestMatch, true);
  assert.equal(okVerify.signatureValid, true);

  // Tampering with generatedAt MUST fail verification (Audit Fix #1)
  const tamperedTimestamp = { ...manifest, generatedAt: '2099-01-01T00:00:00.000Z' };
  const badTs = verifyUnifiedBranchManifest(tamperedTimestamp, (p, s) => attest.verifyPayload(p, s));
  assert.equal(badTs.valid, false);
  assert.equal(badTs.digestMatch, false);

  // Tampering with governance_summary.spendCapUsd MUST fail verification (Audit Fix #1)
  const tamperedGov = {
    ...manifest,
    governance_summary: { ...manifest.governance_summary, spendCapUsd: 999999 },
  };
  const badGov = verifyUnifiedBranchManifest(tamperedGov, (p, s) => attest.verifyPayload(p, s));
  assert.equal(badGov.valid, false);
  assert.equal(badGov.digestMatch, false);

  // Sensitivity classifier anti-spoof unit checks
  const spoofCheck = classifyBranchSensitivity({
    branchName: 'vault-billing-sandbox',
    payloadText: 'SELECT card_auth FROM active_state',
    requestedTier: 'non_sensitive',
  });
  assert.equal(spoofCheck.tier, 'sensitive');
  assert.equal(spoofCheck.spoofAttemptBlocked, true);

  const safeCheck = classifyBranchSensitivity({
    branchName: 'public-docs-sandbox',
    tableNames: ['notes'],
    requestedTier: 'non_sensitive',
  });
  assert.equal(safeCheck.tier, 'non_sensitive');
  assert.equal(safeCheck.spoofAttemptBlocked, false);

  // Fix #5: RAM-only crypto-shred key zeroing
  const keyId = ensureBranchCryptoShredKey('br-ephemeral-pay');
  assert.equal(keyId, manifest.governance_summary.cryptoShredKeyId);
  const shredded = cryptoShredBranchKey('br-ephemeral-pay');
  assert.equal(shredded.keyId, keyId);
  assert.equal(shredded.verifiedZeroed, true);
  assert.equal(cryptoShredBranchKey('br-ephemeral-pay').keyId, null);

  // Fix #3: Roofline placement router enforces 12.1 FLOP/B knee, AVX-512 throttle, divergence, MIG, AND hostRssPct pressure gate
  const lowAi = evaluateRooflinePlacement({
    operatorName: 'sql_scan',
    arithmeticIntensityFlopsPerByte: 2.5,
    branchDivergencePct: 5,
    payloadBytes: 65536,
    hostRssPct: 20,
  });
  assert.equal(lowAi.avx512GateState, 'GATED_OFF_BELOW_KNEE');
  assert.equal(lowAi.targetPlane, 'PLANE_3A_CPU_SCALAR_AVX2');

  const highRss = evaluateRooflinePlacement({
    operatorName: 'vector_dot',
    arithmeticIntensityFlopsPerByte: 24,
    branchDivergencePct: 3,
    payloadBytes: 262144,
    hostRssPct: 54,
    memoryDensityMode: 'fork_cow_50pct',
  });
  assert.equal(highRss.avx512GateState, 'GATED_OFF_RSS_PRESSURE');
  assert.equal(highRss.rssPressureShed, true);
  assert.equal(highRss.targetPlane, 'PLANE_3A_CPU_SCALAR_AVX2');

  const forklessOk = evaluateRooflinePlacement({
    operatorName: 'vector_dot',
    arithmeticIntensityFlopsPerByte: 24,
    branchDivergencePct: 3,
    payloadBytes: 262144,
    hostRssPct: 54,
    memoryDensityMode: 'valkey_92_forkless_80pct',
    hostAvx512Downclocked: false,
  });
  assert.equal(forklessOk.avx512GateState, 'ENABLED_ZMM_512');
  assert.equal(forklessOk.targetPlane, 'PLANE_3A_CPU_GATED_AVX512');

  const migRoute = evaluateRooflinePlacement({
    operatorName: 'gemm_fp16',
    arithmeticIntensityFlopsPerByte: 140,
    branchDivergencePct: 1,
    payloadBytes: 1024 * 1024,
  });
  assert.equal(migRoute.targetPlane, 'PLANE_3B_MIG_SLICE');

  // Fix #4: Wedge 2 (Always-On Inference) uses $934.40 host tier instead of phantom $3,120 sandbox hours
  const wedge2 = computeTrueSmMultiplierAudit({
    incumbentStack: 'lakebase-baseten-4h100',
    observedSmActivePct: 25,
  });
  assert.equal(wedge2.activeFabricMonthlyUsd.sandboxAndHostCpu, 934.4);
  assert.ok(wedge2.monthlySavingsUsd > 10_000);

  // Honest host GPU hardware probe
  const gpuProbe = probeHostGpuHardware();
  assert.ok(gpuProbe.deploymentProfile === 'single-node-byom-cpu' || gpuProbe.deploymentProfile === 'gpu-mig-capable-node');

  // Real native C x86 clflush + mfence + volatile scrub benchmark (<5ms p99 + 100% policy enforcement)
  const scrubBench = runCacheFlushScrubBenchmark({ bufferBytes: 512 * 1024, iterations: 15 });
  assert.equal(scrubBench.zeroedBytesVerified, 512 * 1024);
  assert.equal(scrubBench.policyEnforcementPct, 100);
  assert.ok(scrubBench.p99Ms < 5.0, `Expected p99 < 5ms, got ${scrubBench.p99Ms}ms`);
  assert.equal(scrubBench.decision, 'KEEP');
});

test('RCPT-1323: AgentProto CoW state encoding, HMAC handoff-02, core affinity & native C 10MB CoW benchmark', () => {
  assert.equal(sanitizeDialogId('dlg/alpha:01'), 'dlg-alpha-01');
  assert.equal(
    selectLeastLoadedCore(4, new Map([[0, 2], [1, 0], [2, 1], [3, 1]])),
    1
  );

  const key = crypto.randomBytes(32);
  const tok = signHandoffToken(
    {
      spec: 'draft-srivastava-agentproto-handoff-context-02',
      dialogId: 'dlg-01',
      workspaceId: 'ws-1',
      branchId: 'br-1',
      checkpointId: 'cp-01',
      pinnedCoreId: 0,
      transport: 'moqt-01',
      fromAgent: 'agent-a',
      toAgent: 'agent-b',
      hopIndex: 1,
      stateDigest: 'abc123',
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    },
    key
  );
  const verified = verifyHandoffToken(tok, key);
  assert.equal(verified.valid, true);
  const badSig = verifyHandoffToken(`${tok}x`, key);
  assert.equal(badSig.valid, false);

  const encoded = encodePageAlignedStateRegion({ turn: 7, tool: 'sql' });
  assert.equal(encoded.buffer.length % 4096, 0);
  const decoded = decodePageAlignedStateRegion(encoded.buffer);
  assert.equal(decoded.turn, 7);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-rcpt1323-'));
  try {
    const mgr = new AgentProtoRegionManager(tmpDir);
    const bench = mgr.runRealCowBenchmark({ regionSizeMB: 4, iterations: 10, pinnedCoreId: 0 });
    assert.equal(bench.regionSizeMB, 4);
    assert.ok(bench.forkCowP50Us >= 0);
    assert.ok(bench.cowWriteFaultUs >= 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RCPT-1324: Attenuated HS256 JWT delegation, strict child attenuation & tiered trust gateway routing', () => {
  const key = crypto.randomBytes(32);
  const now = Math.floor(Date.now() / 1000);
  const jwt = signAttenuatedJwt(
    {
      jti: 'del-parent-1',
      sub: 'agent-parent',
      iss: 'veklom-activecore-v3',
      owner: 'owner-1',
      workspace_id: 'ws-1',
      branch_id: 'br-1',
      scopes: ['sql:read', 'sql:write'],
      spend_cap_usd: 5.0,
      local_fast_cap_usd: 0.5,
      delegation_depth: 0,
      max_delegation_depth: 2,
      risk_tier: 'normal',
      parent_jti: null,
      iat: now,
      exp: now + 300,
      spec: 'draft-curtis-agentproto-cross-owner-usecases-00;draft-nandakumar-agentproto-pace-authz-00',
    },
    key
  );
  const verified = verifyAttenuatedJwtLocal(jwt, { keyOverride: key });
  assert.equal(verified.valid, true);

  const parentMeta = {
    workspaceId: 'ws-1',
    branchId: 'br-1',
    remainingUsd: 5.0,
    expiresAtEpochSec: now + 300,
    delegationDepth: 0,
    maxDelegationDepth: 2,
    scopes: ['sql:read', 'sql:write'] as ('sql:read' | 'sql:write')[],
    revoked: false,
  };

  // Attempting to escalate spend_cap_usd above parent MUST fail
  const escalation = validateSubDelegationAttenuation(parentMeta, {
    workspaceId: 'ws-1',
    branchId: 'br-1',
    spendCapUsd: 10.0,
    expiresAtEpochSec: now + 100,
    scopes: ['sql:read'],
  });
  assert.equal(escalation.ok, false);

  // Attempting to widen scopes MUST fail
  const scopeWidening = validateSubDelegationAttenuation(parentMeta, {
    workspaceId: 'ws-1',
    branchId: 'br-1',
    spendCapUsd: 1.0,
    expiresAtEpochSec: now + 100,
    scopes: ['sql:read', 'python:run'],
  });
  assert.equal(scopeWidening.ok, false);

  // Valid child attenuation succeeds
  const validChild = validateSubDelegationAttenuation(parentMeta, {
    workspaceId: 'ws-1',
    branchId: 'br-1',
    spendCapUsd: 1.5,
    expiresAtEpochSec: now + 100,
    scopes: ['sql:read'],
  });
  assert.equal(validChild.ok, true);

  // Tiered routing: small normal request -> local_stateless; high-value or high-risk -> central_sync
  assert.equal(
    classifyTieredAuthPath({ requestCostUsd: 0.05, localFastCapUsd: 0.5, riskTier: 'normal', revoked: false }),
    'local_stateless'
  );
  assert.equal(
    classifyTieredAuthPath({ requestCostUsd: 1.0, localFastCapUsd: 0.5, riskTier: 'normal', revoked: false }),
    'central_sync'
  );
  assert.equal(
    classifyTieredAuthPath({ requestCostUsd: 0.01, localFastCapUsd: 0.5, riskTier: 'high', revoked: false }),
    'central_sync'
  );
});

test('RCPT-1325: DAWN VPC unicast mTLS gossip, SSRF private-host guard & rogue cert rejection', async () => {
  assert.equal(isPrivateVpcOrLoopbackHost('127.0.0.1'), true);
  assert.equal(isPrivateVpcOrLoopbackHost('10.20.0.5'), true);
  assert.equal(isPrivateVpcOrLoopbackHost('8.8.8.8'), false);

  const plan = computeBoundedGossipPlan({
    clusterSize: 100,
    requestedFanOut: 20,
    perRoundMs: 5,
    convergenceTargetMs: 100,
  });
  assert.ok(plan.effectiveFanOut <= 10);
  assert.ok(plan.roundsToConverge >= 3);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-dawn-'));
  const dawn = new DawnGossipService(tmpDir);
  try {
    await dawn.waitReady();
    const validPeer = await dawn.registerAndVerifyPeer({
      commonName: 'worker-node-1.vpc.internal',
      role: 'llm-endpoint',
      host: '127.0.0.1',
      capabilities: ['sql', 'python'],
    });
    assert.equal(validPeer.handshake.accepted, true);

    const roguePeer = await dawn.registerAndVerifyPeer({
      commonName: 'rogue-spoof.vpc.internal',
      role: 'llm-endpoint',
      host: '127.0.0.1',
      useRogueCert: true,
    });
    assert.equal(roguePeer.handshake.accepted, false);

    const exp = await dawn.runDiscoveryExperiment(6);
    assert.ok(exp.mtlsGossipProbe.spoofRejected >= 1);
    assert.equal(exp.mtlsGossipProbe.identityVerificationPct, 100);
  } finally {
    dawn.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RCPT-1326: WIMSE & RATS Merkle-tree Ed25519 attestation, spoof detection & adaptive Hz', () => {
  const tree = buildTelemetryMerkleTree([
    { label: 'rssBytes', valueSummary: '64MiB', canonicalPayload: JSON.stringify({ rssBytes: 64 * 1024 * 1024 }) },
    { label: 'avgCpuFreqMHz', valueSummary: '3000MHz', canonicalPayload: JSON.stringify({ avgCpuFreqMHz: 3000 }) },
    { label: 'guardrailDigest', valueSummary: 'abc123', canonicalPayload: JSON.stringify({ guardrailDigest: 'abc123' }) },
  ]);
  const proof = generateMerkleProof(tree, 0);
  assert.equal(verifyMerkleProof(proof), true);

  const spoof = detectRssTelemetrySpoof({
    reportedRssBytes: 10 * 1024 * 1024,
    referenceRssBytes: 120 * 1024 * 1024,
  });
  assert.equal(spoof.spoofDetected, true);

  const adapt = adaptSamplingFrequencyHz({ currentHz: 20, measuredSignUs: 240, budgetUs: 150 });
  assert.equal(adapt.adjusted, true);
  assert.ok(adapt.nextHz < 20);

  const svc = new WimseAttestationService();
  const monitor = new ActiveFabricMonitor();
  const snap = monitor.getSnapshot(true);
  const tok = svc.signTelemetryAttestation({ monitorSnapshot: snap, guardrailDigest: 'g-1' });
  const ver = svc.verifyAttestationToken(tok.jwt);
  assert.equal(ver.valid, true);

  const bench = svc.runAttestationBenchmark(snap, 100);
  assert.equal(bench.spoofDetectionRatePct, 100);
  assert.ok(bench.p95SignUs > 0);
});

test('RCPT-1327: 112B FlatBuffer binary codec, 128B hard drop guard, priority flow, damped fence & HTTP/2 benchmark', async () => {
  const payload = {
    schemaVersion: 1,
    streamClass: 'TOOL_CALL' as const,
    streamId: 7,
    sequence: 42,
    timestampUs: Date.now() * 1000,
    rssMB: 64.5,
    rssPct: 0.8,
    avgFreqMHz: 3100,
    minFreqMHz: 2900,
    spatialXMm: 150,
    spatialYMm: 250,
    spatialZMm: -50,
    velXMmPerTick: 1.5,
    velYMmPerTick: 0.0,
    velZMmPerTick: -1.0,
    flags: 1,
  };
  const enc = encodeFlatBufferFrame(payload, 0);
  assert.equal(enc.ok, true);
  if (enc.ok) {
    assert.equal(enc.frame.length, FIXED_FLATBUFFER_FRAME_BYTES);
    const dec = decodeFlatBufferFrame(enc.frame);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      assert.equal(dec.decoded.sequence, 42);
      assert.equal(dec.decoded.streamClass, 'TOOL_CALL');
      assert.equal(dec.decoded.crcValid, true);
    }
  }

  // >128B invariant drop guard
  const oversize = encodeFlatBufferFrame(payload, 32);
  assert.equal(oversize.ok, false);

  const prio = evaluateStreamPriorityDecision({ telemetryLoadMbps: 620, throttleLimitMbps: 500 });
  assert.equal(prio.throttleTelemetry, true);
  assert.ok(prio.toolCallWeight > prio.telemetryWeight);

  const fence = runDampedSpatialFenceProbe({ frames: 300, burstLossPct: 30, velocityBleedFactor: 0.85 });
  assert.ok(fence.fencedMaxErrorMm < 10.0, `Expected damped error < 10mm, got ${fence.fencedMaxErrorMm}`);

  const transport = new MultiplexedBinaryTransportService();
  const monitor = new ActiveFabricMonitor();
  try {
    await transport.waitReady();
    const bench = await transport.runTransportBenchmark(monitor.getSnapshot(true), {
      toolCalls: 15,
      telemetryBursts: 30,
      simulatedLoadMbps: 550,
    });
    assert.equal(bench.wireFrameBytes, 112);
    assert.equal(bench.oversizeProbeDropped, true);
    assert.equal(bench.frameLimitCompliant, true);
    assert.ok(bench.multiplexedBinary.p99ToolLatencyMs < 50);
  } finally {
    transport.close();
  }
});

test('RCPT-1328: Mediator irreversible side-effect guard, depth <= 5 & loop rejection, and live 3-hop SIGKILL cascade', async () => {
  const dropTable = detectIrreversibleSideEffect('sql', 'DROP TABLE active_state;');
  assert.equal(dropTable.blocked, true);
  assert.equal(dropTable.code, 'VALIDATION_IRREVERSIBLE_SIDE_EFFECT');

  const safeSelect = detectIrreversibleSideEffect('sql', 'SELECT * FROM active_state;');
  assert.equal(safeSelect.blocked, false);

  // Depth limit = 5 and loop detection
  const chain = new Map<string, string | null>([
    ['d0', null],
    ['d1', 'd0'],
    ['d2', 'd1'],
    ['d3', 'd2'],
    ['d4', 'd3'],
    ['d5', 'd4'],
  ]);
  const tooDeep = validateDelegationHierarchy({ dialogId: 'd6', parentDialogId: 'd5', parentChain: chain });
  assert.equal(tooDeep.ok, false);
  const selfLoop = validateDelegationHierarchy({ dialogId: 'd2', parentDialogId: 'd2', parentChain: chain });
  assert.equal(selfLoop.ok, false);

  const attest = new WimseAttestationService();
  const coord = new MultiHopCoordinator({
    sign: (p: string) => attest.signPayload(p),
    verify: (p: string, sig: string) => attest.verifyPayload(p, sig),
  });
  const bench = await coord.runThreeHopCascadeBenchmark();
  assert.equal(bench.hops, 3);
  assert.equal(bench.zombieCount, 0);
  assert.ok(bench.terminationLatencyMs >= 0);
});

test('RCPT-1329: Hardware MMU 4KB alignment, fault-rate throttling & native C mprotect/SIGSEGV/pthread zero-bypass benchmark', () => {
  assert.equal(validate4KBPageAlignment(4096).valid, true);
  assert.equal(validate4KBPageAlignment(5000).valid, false);
  assert.equal(evaluateFaultRateGuard(15000, 10000).throttled, true);
  assert.equal(evaluateMmuFaultDecision({ sigsegvFaultP50Us: 2, sigsegvFaultP95Us: 5, securityBypasses: 1 }).decision, 'KILL');

  const mmu = new MmuGuardService();
  const badAlloc = mmu.allocateSegment({ label: 'bad-size', sizeBytes: 5000, protection: 'PROT_READ' });
  assert.equal(badAlloc.ok, false);

  const goodAlloc = mmu.allocateSegment({ label: 'ok-page', sizeBytes: 8192, protection: 'PROT_READ' });
  assert.equal(goodAlloc.ok, true);
  if (goodAlloc.ok) {
    const faultTest = mmu.testUnauthorizedAccess(goodAlloc.segment.segmentId);
    assert.ok(faultTest);
    assert.equal(faultTest.segment.status, 'terminated_on_sigsegv');
    assert.equal(faultTest.probe.securityBypasses, 0);
    assert.ok(faultTest.probe.faultsCaptured >= 30);
  }

  const bench = mmu.runHardwareFaultBenchmark({ pages: 4, iterations: 60 });
  assert.equal(bench.securityBypasses, 0);
  assert.ok(bench.faultsCaptured >= 60);
  assert.equal(bench.concurrentThreadFaultCaught, true);
  assert.equal(bench.revokedReadFaultCaught, true);
  assert.equal(bench.decision, 'KEEP');
});

test('Upgrades 10-23: GnomLedger, PreFork CoW, Hybrid Cancel, Merkle-DAG, WAL Outcomes, QUIC/PID, MPK, Biscuit & Kinetic Commit', async () => {
  // RCPT-1337 GnomLedger Pre-Flight Cache
  const gl = new GnomLedgerCacheService();
  const glBench = gl.runPreFlightBenchmark({ warmRequests: 200, coldRequests: 40 });
  assert.equal(glBench.decision, 'KEEP');
  assert.ok(glBench.warmCacheHitRatePct >= 80);

  // RCPT-1338 + 1346 Pre-Forked CoW Pool & Transactional CoW Promotion
  const pf = new PreForkedCowWorkerPoolService();
  const pfBench = pf.runNativePreForkBenchmark({ iterations: 25 });
  assert.equal(pfBench.decision, 'KEEP');
  const txBench = pf.runSpeculativeTransactionalBenchmark({ totalTasks: 12 });
  assert.equal(txBench.within5MsTarget, true);
  assert.equal(txBench.decision, 'KEEP');

  // RCPT-1339 Hybrid 10-Node Cancel
  const attest = new WimseAttestationService();
  const mh = new MultiHopCoordinator({
    sign: (p: string) => attest.signPayload(p),
    verify: (p: string, sig: string) => attest.verifyPayload(p, sig),
  });
  const hyb = mh.runHybridTreeCancellationBenchmark(10);
  assert.equal(hyb.nodeCount, 10);
  assert.equal(hyb.zombiesRemaining, 0);
  assert.equal(hyb.reliabilityPct, 100);

  // RCPT-1340 Ed25519 Merkle-DAG Provenance Ring
  const prov = new MerkleDagProvenanceService();
  const provBench = prov.runEd25519ProvenanceBenchmark(2000);
  assert.equal(provBench.decision, 'KEEP');
  assert.equal(provBench.ringCapacity, 32);

  // RCPT-1341 Versioned Intent-Log WAL Outcomes
  const wal = new VersionedOutcomeService();
  const walBench = wal.runAmbiguousDisconnectBenchmark(100);
  assert.equal(walBench.versionedDuplicateSideEffects, 0);
  assert.equal(walBench.decision, 'KEEP');

  // RCPT-1342/1343/1344 QUIC Dual-Track, Dynamic RTT PID & 512KiB Circular PID vs MLP
  const fm = new ActiveFabricMonitor();
  const tr = new MultiplexedBinaryTransportService();
  try {
    await tr.waitReady();
    const dt = await tr.runDualTrackQuicBenchmark(fm.getSnapshot(true), { packetLossPct: 15, linkCapacityMbps: 100 });
    assert.equal(dt.decision, 'KEEP');
    const dp = tr.runDynamicPidJitterBenchmark({ frames: 80 });
    assert.equal(dp.decision, 'KEEP');
    const pd = tr.runPidDrainRateBenchmark({ ticks: 100, linkCapacityMbps: 100 });
    assert.equal(pd.decision, 'KEEP');
  } finally {
    tr.close();
    fm.stop();
  }

  // RCPT-1347 + 1350 Offline Biscuit Datalog & Kinetic mprotect Commit
  const biscuit = new BiscuitTokenService();
  const issued = biscuit.issueRootToken({
    issuer: 'root',
    subject: 'agent-1',
    workspaceId: 'ws-1',
    branchId: 'br-1',
    budgetUsd: 5.0,
    maxHops: 3,
    ttlSec: 300,
    scopes: ['sql:read', 'sql:write'],
  });
  const ver = biscuit.verifyTokenOffline(issued.token, {
    workspaceId: 'ws-1',
    branchId: 'br-1',
    requestedCostUsd: 0.25,
    currentHops: 0,
    requiredScope: 'sql:read',
    xoMaskSatisfied: 0x01ff,
    consumeNonce: false,
  });
  assert.equal(ver.allowed, true);
  const bBench = biscuit.runBenchmark({ iterations: 300 });
  assert.equal(bBench.oversized4KbGuardRejected, true);
  assert.equal(bBench.decision, 'KEEP');
  const kBench = biscuit.runKineticCowCommitBenchmark({ mprotectCalls: 60 });
  assert.equal(kBench.securityBypasses, 0);
  assert.equal(kBench.decision, 'KEEP');
});

test('Upgrades 24-38: DAWN Tiered Sync & Seqlock, Firewall & WFP, KV-Pinned & MPK+LFENCE, EPYC NUMA, Memory-Wall, UCX RDMA, Single-Pod, BYOM, Pinned Ring, BYOC Gate, TEE & Bounded-State', async () => {
  // RCPT-1351 + 1352 DAWN Tiered Cluster Sync & 64B Seqlock
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'activecore-sync-'));
  const dawn = new DawnGossipService(tmpDir);
  try {
    await dawn.waitReady();
    const ts = await dawn.runTieredClusterSyncBenchmark({ packetLossPct: 20, nonCriticalUpdates: 200, criticalCommits: 20 });
    assert.equal(ts.decision, 'KEEP');
    const sb = dawn.runSequenceBufferContentionBenchmark({ operations: 1500, readerThreads: 4 });
    assert.equal(sb.consistencyViolations, 0);
    assert.equal(sb.decision, 'KEEP');
  } finally {
    dawn.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // RCPT-1353 + 1354 Bulk InstanceID Firewall Auditor & WFP Generation-Counter
  const fw = new FirewallDeploymentAuditorService();
  const fwBench = fw.runBulkAuditBenchmark({ ruleCount: 550, churnPct: 10 });
  assert.equal(fwBench.decision, 'KEEP');
  const wfpBench = fw.runGenerationCounterConcurrentBenchmark({ ruleCount: 800, updatesPerSec: 100 });
  assert.equal(wfpBench.decision, 'KEEP');

  // RCPT-1345 + 1355 + 1356 MPK/PKRU, 4KB Pinned KV-Cache & Multi-Tenant MPK+LFENCE
  const mmu = new MmuGuardService();
  const mpk = mmu.runMpkIsolationBenchmark({ pages: 8, iterations: 500 });
  assert.equal(mpk.securityBypasses, 0);
  const kv = mmu.runPinnedKvZeroizationBenchmark({ trials: 200, blockSizeBytes: 32768, poolSlots: 16 });
  assert.equal(kv.residualNonZeroBytes, 0);
  assert.equal(kv.decision, 'KEEP');
  const mt = mmu.runMultiTenantMpkLfenceBenchmark({ tenantCount: 1024, iterations: 400 });
  assert.equal(mt.unauthorizedCrossTenantBlocked, true);
  assert.equal(mt.speculativeLeakBytes, 0);
  assert.equal(mt.decision, 'KEEP');

  // RCPT-1358 EPYC NUMA + Forkless Valkey 9.2
  assert.equal(evaluateBandwidthSaturationGuard(90).throttled, true);
  assert.equal(evaluateNumaAffinityGuard({ memoryAccessNode: 1, pinnedNode: 0 }).panicAndRebind, true);
  assert.equal(evaluateMemoryDensityEvictionGuard(85).evictLowestPriority, true);
  const epyc = new EpycNumaValkeyService();
  const epycBench = epyc.runDensityBenchmark({ steps: 30 });
  assert.equal(epycBench.decision, 'KEEP');

  // RCPT-1359 HBM3 Memory-Wall & INT8 Quantization Audit
  assert.equal(evaluateHbmMemoryWallGuard(92).memoryWallAlert, true);
  assert.equal(evaluateQuantizationPerplexityGuard(2.1).rejected, true);
  assert.equal(evaluateSpeculativeAcceptanceGuard(20).disableSpecDecoding, true);
  const mw = runMemoryWallAuditBenchmark({ observedSmActivePct: 35, observedHbmBandwidthUtilPct: 93 });
  assert.equal(mw.diagnosis, 'MEMORY_WALL_BOUND');
  assert.equal(mw.memoryWallAlertTriggered, true);
  assert.equal(mw.decision, 'KEEP');

  // RCPT-1360 Dual-Boundary Firecracker -> UCX/RoCEv2 Pre-Registered RDMA Bridge
  assert.equal(evaluateRdmaFabricLatencyGuard(6.0).throttled, true);
  assert.equal(evaluateRdmaRegistrationLimitGuard(512 * 1024 * 1024).rejected, true);
  assert.equal(evaluateRdmaCpuFreqGuard({ cpuFreqMHz: 2100, maxFreqMHz: 3700 }).panicAndRebind, true);
  const ucx = new UcxRdmaBridgeService();
  const ucxBench = await ucx.runPingPongBenchmark({ iterations: 30, payloadBytes: 4096 });
  assert.equal(ucxBench.decision, 'KEEP');

  // RCPT-1361 Single-Pod Lean Validation, Load-Shedding & CapEx Preservation
  assert.equal(evaluateSinglePodBandwidthGuard(88).throttleNewRequests, true);
  assert.equal(evaluateSinglePodLoadSheddingGuard(110).triggerLoadShedding, true);
  assert.equal(evaluateSinglePodScaleOutGate(86).scaleOutRecommended, true);
  assert.equal(evaluateSinglePodLeanDecision({ p95LatencyAt80PctLoadMs: 45, modelAccuracyMet: false }).decision, 'KILL');
  const sp = new SinglePodLeanValidatorService();
  const spBench = await sp.runSinglePodLoadTest({ requestsAt80PctLoad: 40, concurrency: 6 });
  assert.ok(spBench.capExPreservedUsd > 600_000);
  assert.equal(spBench.decision, 'KEEP');

  // RCPT-1362 BYOM Bare-Metal Lean Binary + Read-Only Host Audit (Zero Sysctl Mutations)
  const auditScript = buildAuditedKernelTuningScript();
  assert.equal(auditScript.script.includes('sysctl -w'), false);
  assert.equal(evaluateByomBandwidthQueueGuard(92).queueRequest, true);
  assert.equal(evaluateByomKernelDriftGuard(false).alertAdmin, true);
  assert.equal(evaluateByomPageFaultGuard(6.5).restartProcess, true);
  assert.equal(evaluateByomBareMetalDecision({ latencyImprovementPct: 60, deployTimeMinutes: 15, securityAuditPassed: false }).decision, 'KILL');
  const byom = new ByomBareMetalDeploymentService();
  const byomBench = byom.runBareMetalAuditBenchmark({ iterations: 80 });
  assert.equal(byomBench.securityAuditPassed, true);
  assert.equal(byomBench.decision, 'KEEP');

  // RCPT-1364 Pinned User-Space Ring Buffer & Read-Only IPI Telemetry (Zero Sysctl Patches)
  assert.equal(evaluateRingP99FailClosedGuard(62).alertTriggered, true);
  assert.equal(evaluateRingP99FailClosedGuard(62).stopTuning, true);
  assert.equal(evaluateRingFragmentationGuard(0.85).triggerCompaction, true);
  assert.equal(evaluateIpiThrottleGuard(56).throttleNewRequests, true);
  assert.equal(
    evaluateUserSpacePinnedRingDecision({ pinnedRingP99Us: 65, unpinnedChurnP99Us: 120, activeKernelTuningScripts: 0 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateUserSpacePinnedRingDecision({ pinnedRingP99Us: 12, unpinnedChurnP99Us: 90, activeKernelTuningScripts: 1 }).decision,
    'KILL'
  );
  const roTelemetry = probeReadOnlyIpiTelemetry();
  assert.equal(roTelemetry.mode, 'read-only-off-path');
  assert.equal(roTelemetry.criticalPathOverheadUs, 0);
  assert.equal(roTelemetry.activeKernelTuningScripts, 0);
  const ringSvc = new UserSpacePinnedRingService();
  const ringBench = ringSvc.runPinnedRingBenchmark({ iterations: 120 });
  assert.equal(ringBench.activeKernelTuningScripts, 0);
  assert.equal(ringBench.sysctlPatchesRemoved, true);
  assert.ok(ringBench.pinnedRingP99Us < 60);
  assert.equal(ringBench.p99FailClosedGuardVerified, true);
  assert.equal(ringBench.fragmentationCompactionGuardVerified, true);
  assert.equal(ringBench.ipiThrottleGuardVerified, true);
  assert.equal(ringBench.decision, 'KEEP');

  // RCPT-1365 Tiered BYOC Customer-Segmentation & Self-Funding Bare-Metal Pod Gate
  assert.equal(evaluatePodDepreciationGuard({ capitalAccumulatedUsd: 500_000, monthsElapsed: 13 }).reevaluateHardwareSpecs, true);
  assert.equal(evaluateByocJitterThrottleGuard(180).throttleRequestRate, true);
  assert.equal(evaluateByocHbmWallGuard(92).triggerMemoryWallAlert, true);
  assert.equal(
    evaluateByocTieredFundingDecision({
      premiumConversionRatePct: 30,
      operationalOverheadPctOfRevenue: 18,
      slaCompliancePct: 99,
    }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateByocTieredFundingDecision({
      premiumConversionRatePct: 30,
      operationalOverheadPctOfRevenue: 10,
      slaCompliancePct: 99,
      prematureHardwarePurchase: true,
    }).decision,
    'KILL'
  );
  const byocGate = new ByocTieredPodFundingService();
  const byocEval = await byocGate.runTieredFundingEvaluation({
    standardTierClients: 12,
    premiumTierClients: 4,
    monthsElapsed: 7,
    probeRequests: 30,
  });
  assert.equal(byocEval.dayOneHardwareCapExUsd, 0);
  assert.ok(byocEval.premiumConversionRatePct > 20);
  assert.ok(byocEval.standardSlaCompliancePct >= 95);
  assert.equal(byocEval.depreciationGuardVerified, true);
  assert.equal(byocEval.jitterThrottleGuardVerified, true);
  assert.equal(byocEval.hbmWallAlertGuardVerified, true);
  assert.equal(byocEval.decision, 'KEEP');

  // RCPT-1366 Hardware-Attested TEE Enclave & Remote Attestation Engine
  assert.equal(evaluateTeeDebuggerZeroizeGuard(true).zeroizeKvCache, true);
  assert.equal(evaluateTeeAttestationTimeoutGuard(165).rejectRequest, true);
  assert.equal(evaluateTeeOverheadThrottleGuard(17.5).throttleRequests, true);
  assert.equal(
    evaluateTeeAttestationDecision({
      encryptionOverheadPct: 18,
      securityAuditPassed: true,
      sideChannelLeakageDetected: false,
      attestationHandshakeMs: 12,
    }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateTeeAttestationDecision({
      encryptionOverheadPct: 6,
      securityAuditPassed: true,
      sideChannelLeakageDetected: true,
      attestationHandshakeMs: 12,
    }).decision,
    'KILL'
  );
  const teeCaps = probeHostTeeHardware();
  assert.equal(typeof teeCaps.detectedTeeHardware, 'string');
  const teeSvc = new TeeRemoteAttestationService();
  const teeBench = teeSvc.runEnclaveAttestationBenchmark({ iterations: 24 });
  assert.equal(teeBench.attestationSignatureValid, true);
  assert.equal(teeBench.bitwiseOutputIdentical, true);
  assert.equal(teeBench.leakedBytesAfterDebuggerTrip, 0);
  assert.ok(teeBench.attestationHandshakeMs < 150);
  assert.ok(teeBench.encryptionOverheadPct < 15);
  assert.equal(teeBench.debuggerZeroizeGuardVerified, true);
  assert.equal(teeBench.attestationTimeoutGuardVerified, true);
  assert.equal(teeBench.overheadThrottleGuardVerified, true);
  assert.equal(teeBench.decision, 'KEEP');

  // RCPT-1367 Bounded-State Fabric (Shared Memory + Deterministic Decay Pruning + Merkle Consistency)
  assert.equal(evaluateBoundedStateSizeGuard(140).triggerPruning, true);
  assert.equal(evaluatePruningLatencyGuard(120).alertAdmin, true);
  assert.equal(evaluatePartitionFailClosedGuard(true).switchToLocalCache, true);
  assert.equal(
    evaluateBoundedStateDecision({ stateSyncP99Us: 250, stateCorruptions: 0, memoryOverheadMB: 12 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateBoundedStateDecision({ stateSyncP99Us: 40, stateCorruptions: 0, memoryOverheadMB: 600 }).decision,
    'KILL'
  );
  const bsf = new BoundedStateFabricService();
  const bsfBench = bsf.run100TurnStateFabricBenchmark({ turns: 100 });
  assert.equal(bsfBench.turnsExecuted, 100);
  assert.equal(bsfBench.stateCorruptions, 0);
  assert.equal(bsfBench.merkleReplayIdentical, true);
  assert.ok(bsfBench.boundedStateSyncP99Us < 200);
  assert.ok(bsfBench.serializationTrafficReductionPct > 90);
  assert.equal(bsfBench.stateCapGuardVerified, true);
  assert.equal(bsfBench.pruningLatencyGuardVerified, true);
  assert.equal(bsfBench.partitionLocalCacheGuardVerified, true);
  assert.equal(bsfBench.decision, 'KEEP');

  // RCPT-1368 Double-Buffered Atomic State Management + Async Archival Compression
  assert.equal(evaluateAtomicSwapLatencyGuard(6.2).triggerAlert, true);
  assert.equal(evaluateArchivalBufferCapGuard(130).panicTriggered, true);
  assert.equal(evaluateAtomicPointerNullGuard(null).abortTriggered, true);
  assert.equal(
    evaluateDoubleBufferedAtomicDecision({ syncLatencyP99Us: 75, coherencePct: 100, archivalBufferMB: 4 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateDoubleBufferedAtomicDecision({ syncLatencyP99Us: 10, coherencePct: 92, archivalBufferMB: 4 }).decision,
    'KILL'
  );
  const atomicSvc = new DoubleBufferedAtomicStateService();
  const atomicBench = await atomicSvc.runAtomicContentionBenchmark({ swaps: 1000 });
  assert.equal(atomicBench.contentionSwaps, 1000);
  assert.equal(atomicBench.tornReadsDetected, 0);
  assert.equal(atomicBench.coherencePct, 100);
  assert.equal(atomicBench.computePassBlockTimeUs, 0);
  assert.ok(atomicBench.syncLatencyP99Us < 60);
  assert.ok(atomicBench.archivalCompressedBytes < atomicBench.archivalBufferBytes);
  assert.equal(atomicBench.swapLatencyGuardVerified, true);
  assert.equal(atomicBench.archivalCapPanicGuardVerified, true);
  assert.equal(atomicBench.nullPointerAbortGuardVerified, true);
  assert.equal(atomicBench.decision, 'KEEP');

  // RCPT-1369 PID-Controlled Adaptive Sync Frequency with 60us IPI-Aware Deadband
  assert.equal(evaluateDependencyDepthGuard(4).panicTriggered, true);
  assert.equal(evaluateDependencyDepthGuard(3).panicTriggered, false);
  assert.equal(evaluateIpiDeadbandGuard(45).ignoreDelta, true);
  assert.equal(evaluateIpiDeadbandGuard(72).ignoreDelta, false);
  assert.equal(evaluate4kbPagePinGuard(2 * 1024 * 1024).pinPagesRequired, true);
  assert.equal(
    evaluatePidDependencySyncDecision({ p99LatencyVarianceUs: 24, syncOverheadPct: 2, depthCascadeGuardVerified: true }).decision,
    'REVISE'
  );
  assert.equal(
    evaluatePidDependencySyncDecision({ p99LatencyVarianceUs: 55, syncOverheadPct: 2, depthCascadeGuardVerified: true }).decision,
    'KILL'
  );
  const pidSvc = new PidDependencySyncService();
  const pidBench = pidSvc.runPidDeadbandSyncBenchmark({ cycles: 200 });
  assert.ok(pidBench.pidDeadbandP99VarianceUs < 15);
  assert.ok(pidBench.syncOverheadPctOfComputeBudget <= 5);
  assert.equal(pidBench.depth4CascadeProbeBlocked, true);
  assert.equal(pidBench.depthCascadeGuardVerified, true);
  assert.equal(pidBench.ipiDeadbandGuardVerified, true);
  assert.equal(pidBench.pagePin4kbGuardVerified, true);
  assert.equal(pidBench.decision, 'KEEP');

  // RCPT-1370 Dead-Band Adaptive Polling (Replacing Oscillatory PID)
  assert.equal(evaluateEmergencyFlushGuard(130).triggerEmergencyFlush, true);
  assert.equal(evaluateDynamicDeadBandGuard({ oscillationDetected: true, currentDeadBandUs: 15 }).nextDeadBandUs, 20);
  assert.equal(evaluateCacheMissAffinityGuard(25).pinThreadsToCores, true);
  assert.equal(
    evaluateDeadBandPollingDecision({
      deadBandPollingP99Us: 70,
      stallRatePct: 0.09,
      deadBandOscillationCount: 1,
      pidOscillationCount: 20,
    }).decision,
    'REVISE'
  );
  const dbPollSvc = new DeadBandAdaptivePollingService();
  const dbPollBench = dbPollSvc.run90PctLoadPollingBenchmark({ cycles: 250 });
  assert.ok(dbPollBench.deadBandPollingP99Us < 80);
  assert.ok(dbPollBench.stallRatePct <= 0.05);
  assert.ok(dbPollBench.deadBandOscillationCount <= dbPollBench.pidOscillationCount);
  assert.ok(dbPollBench.emergencyFlushTriggersCount >= 1);
  assert.equal(dbPollBench.emergencyFlushGuardVerified, true);
  assert.equal(dbPollBench.dynamicDeadBandGuardVerified, true);
  assert.equal(dbPollBench.cacheMissAffinityPinGuardVerified, true);
  assert.equal(dbPollBench.decision, 'KEEP');

  // RCPT-1371 Proof-Carrying Contracts & Row-Scoped Capability Verification Kernel
  assert.equal(evaluatePccVerificationTimeoutGuard(520).rejectRequest, true);
  assert.equal(evaluatePccInvariantClauseLimitGuard(105).abortCompilation, true);
  assert.equal(evaluatePccCapabilityScopeGuard('row:A', 'row:B').denyAccess, true);
  assert.equal(
    evaluatePccKernelDecision({ verificationP99Us: 40, proofErrorRatePct: 0, unauthorizedMutationsCount: 1 }).decision,
    'KILL'
  );
  const pccSvc = new ProofCarryingContractKernelService();
  const pccBench = pccSvc.runAdversarialKernelBenchmark({ validCount: 100, adversarialCount: 100 });
  assert.equal(pccBench.validContractsAccepted, 100);
  assert.equal(pccBench.adversarialContractsRejected, 100);
  assert.equal(pccBench.unauthorizedMutationsCount, 0);
  assert.equal(pccBench.proofGenerationErrorRatePct, 0);
  assert.ok(pccBench.verificationP99Us < 500);
  assert.equal(pccBench.latencyTimeoutGuardVerified, true);
  assert.equal(pccBench.invariantClauseLimitGuardVerified, true);
  assert.equal(pccBench.capabilityScopeGuardVerified, true);
  assert.equal(pccBench.decision, 'KEEP');

  // RCPT-1372 RCU-Based Versioned Content-Addressable Proof-Trace Cache
  assert.equal(evaluateRcuUpdateLatencyGuard(540).panicTriggered, true);
  assert.equal(evaluateRcuMemoryPruningGuard(134).triggerPruning, true);
  assert.equal(evaluateRcuVersionConsistencyGuard('v1-hash', 'v2-hash').abortTriggered, true);
  assert.equal(
    evaluateRcuInvariantDecision({
      verificationLatencyP99Us: 40,
      staleOrInconsistentReads: 0,
      proofTraceVarianceCount: 0,
      cacheMemoryUsageMB: 140,
    }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateRcuInvariantDecision({
      verificationLatencyP99Us: 40,
      staleOrInconsistentReads: 1,
      proofTraceVarianceCount: 0,
      cacheMemoryUsageMB: 2,
    }).decision,
    'KILL'
  );
  const rcuSvc = new RcuVersionedInvariantService();
  const rcuBench = rcuSvc.runZeroDowntimeUpdateBenchmark({ updates: 20, verifications: 200 });
  assert.equal(rcuBench.invariantUpdatesExecuted, 20);
  assert.equal(rcuBench.staleOrInconsistentReads, 0);
  assert.equal(rcuBench.proofTraceVarianceCount, 0);
  assert.ok(rcuBench.inFlightLegacyReadsCompleted > 0);
  assert.ok(rcuBench.prunedLegacyVersionsCount >= 18);
  assert.ok(rcuBench.verificationLatencyP99Us < 500);
  assert.ok(rcuBench.cacheMemoryUsageMB <= 128);
  assert.equal(rcuBench.updateLatencyPanicGuardVerified, true);
  assert.equal(rcuBench.memoryPruningGuardVerified, true);
  assert.equal(rcuBench.versionMismatchAbortGuardVerified, true);
  assert.equal(rcuBench.decision, 'KEEP');
});

test('Upgrades 44-52 (RCPT-1373..1381): Capability Isolation, CoW Shear Pins, L1/NUMA Bitmasks, Landlock, Pinned VMA, Static Ring CAS, Manifest Seal, RFC 8785 JCS & Static 1KB Schema Codec', async () => {
  // 44: Batched CoW Shear Pin
  assert.equal(evaluateBatchedUnlinkLatencyGuard(6.5).alertTriggered, true);
  assert.equal(evaluatePageCacheResidueGuard(4096).abortCommit, true);
  assert.equal(evaluateThpCompactionGuard(true).panicTriggered, true);
  assert.equal(
    evaluateBatchedCowShearPinDecision({
      batchedUnlinkP99Ms: 12,
      memoryResidueBytes: 0,
    }).decision,
    'REVISE'
  );
  const cowSvc = new BatchedCowShearPinService();
  const cowBench = cowSvc.runBatchedCowShearPinBenchmark({ agentCount: 200 });
  assert.equal(cowBench.memoryResidueBytes, 0);
  assert.equal(cowBench.filesystemResidueFiles, 0);
  assert.equal(cowBench.unlinkLatencyAlertGuardVerified, true);
  assert.equal(cowBench.pageCacheResidueAbortGuardVerified, true);
  assert.equal(cowBench.thpPanicGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(cowBench.decision));

  // 45: Per-Core L1 Bitmask
  assert.equal(evaluateBitmaskWatchdogGuard(620).fallbackToKernel, true);
  assert.equal(evaluateBitmaskWatchdogGuard(120).fallbackToKernel, false);
  assert.equal(evaluateBitmaskUpdateThrottleGuard(1500).throttleUpdates, true);
  assert.equal(evaluateBitmaskBufferBoundsGuard(2048, 0, 1024).abortProcess, true);
  assert.equal(
    evaluatePerCoreBitmaskDecision({
      validationLatencyNs: 20,
      consistencyPct: 100,
      isolationBreaches: 1,
    }).decision,
    'KILL'
  );
  const bitmaskSvc = new PerCoreBitmaskValidatorService();
  const bitmaskBench = bitmaskSvc.run1024AgentBitmaskBenchmark({ concurrentAgents: 1024 });
  assert.equal(bitmaskBench.isolationBreaches, 0);
  assert.equal(bitmaskBench.consistencyPct, 100);
  assert.equal(bitmaskBench.watchdogFallbackGuardVerified, true);
  assert.equal(bitmaskBench.updateThrottleGuardVerified, true);
  assert.equal(bitmaskBench.bufferBoundsAbortGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(bitmaskBench.decision));

  // 46: NUMA-Pinned RCU Bitmask
  assert.equal(evaluateNumaThreadMigrationGuard(0, 1).rebindMemory, true);
  assert.equal(evaluateNumaCachePressureGuard(0.2).alertCachePressure, true);
  assert.equal(evaluateNumaRemoteAccessGuard('REMOTE').blockAccess, true);
  assert.equal(
    evaluateNumaPinnedBitmaskDecision({
      pinnedLatencyNs: 80,
      migrationFrequencyPct: 0,
      catAvailable: true,
    }).decision,
    'KEEP'
  );
  const numaSvc = new NumaPinnedRcuBitmaskService();
  const numaBench = numaSvc.runNumaPinnedRcuBenchmark();
  assert.equal(numaBench.threadMigrationRebindGuardVerified, true);
  assert.equal(numaBench.cachePressureAlertGuardVerified, true);
  assert.equal(numaBench.remoteAccessBlockGuardVerified, true);
  assert.ok(numaBench.remoteAccessAttemptsBlocked > 0);
  assert.ok(['KEEP', 'REVISE', 'KILL'].includes(numaBench.decision));

  // 47: Hybrid Landlock Ephemeral Branch Ring
  assert.equal(evaluateBranchAdmissionRateGuard(6000).queueRequest, true);
  assert.equal(evaluateProcessExitCgroupCleanupGuard(true, 4096).residualBytesAfterCleanup, 0);
  assert.equal(evaluateSyscallTokenSignatureGuard(false).terminateProcess, true);
  assert.equal(
    evaluateHybridLandlockBranchDecision({
      p95LatencyMs: 12,
      securityBypasses: 1,
    }).decision,
    'KILL'
  );
  const landlockSvc = new HybridLandlockEphemeralBranchService();
  const landlockBench = landlockSvc.run200CycleHybridBranchBenchmark({ cycles: 80 });
  assert.equal(landlockBench.securityBypasses, 0);
  assert.equal(landlockBench.residualMemoryBytesAfterExit, 0);
  assert.equal(landlockBench.forgedTokensTerminated, landlockBench.forgedTokensInjected);
  assert.ok(landlockBench.ephemeralRingP95Ms < 50);
  assert.equal(landlockBench.decision, 'KEEP');

  // 48: Pinned VMA Read-Only Policy
  assert.equal(evaluatePinnedVmaOomGuard(85, 100).rejectNewAgent, true);
  assert.equal(evaluatePolicyUpdatePendingGuard(true).blockSyscalls, true);
  assert.equal(evaluateReadOnlyPolicyWriteGuard(true).terminateAgent, true);
  assert.equal(
    evaluatePinnedVmaPolicyDecision({
      latencyReductionPct: 60,
      memoryOverheadPct: 2,
      writeViolationsAllowed: 1,
    }).decision,
    'KILL'
  );
  const vmaSvc = new PinnedVmaReadOnlyPolicyService();
  const vmaBench = vmaSvc.runPinnedVmaPolicyBenchmark({ iterations: 200 });
  assert.equal(vmaBench.writeViolationsAllowed, 0);
  assert.equal(vmaBench.oomReservationGuardVerified, true);
  assert.equal(vmaBench.policyUpdateBlockGuardVerified, true);
  assert.equal(vmaBench.readOnlyWriteTerminateGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(vmaBench.decision));

  // 49: Static Circular Buffer Atomic CAS
  assert.equal(evaluateHotPathSyscallGuard(1).panicTriggered, true);
  assert.equal(evaluateCircularBufferBoundsGuard(100, 100).errorReturned, true);
  assert.equal(evaluateAtomicContentionGuard(6.5).triggerLoadBalancing, true);
  assert.equal(evaluateAtomicContentionGuard(2.5).triggerLoadBalancing, false);
  assert.equal(
    evaluateStaticCircularBufferDecision({
      atomicUpdateP50Us: 0.4,
      memoryUtilizationPct: 12,
      hotPathSyscallCount: 0,
      overflowCorruptions: 0,
      dynamicRemappingRequired: true,
    }).decision,
    'KILL'
  );
  const ringSvc = new StaticCircularBufferCasService();
  const ringBench = ringSvc.runStaticCircularBufferBenchmark({ updates: 2000 });
  assert.equal(ringBench.hotPathSyscallCount, 0);
  assert.equal(ringBench.overflowCorruptions, 0);
  assert.equal(ringBench.dynamicRemappingRequired, false);
  assert.ok(['KEEP', 'REVISE'].includes(ringBench.decision));

  // 50: Manifest Governance Seal + schemaVersion rejection
  assert.equal(evaluateManifestSignatureGuard('abc', 'abc', false).rejected, true);
  assert.equal(evaluateManifestLatencyBudgetGuard(6.1).withinBudget, false);
  assert.equal(evaluateManifestSchemaVersionGuard(99, MANIFEST_CURRENT_SCHEMA_VERSION).rejected, true);
  assert.equal(
    evaluateManifestGovernanceSealDecision({
      bypassRatePct: 0,
      verifyP50Us: 25,
    }).decision,
    'KEEP'
  );
  const sealSvc = new ManifestGovernanceSealService();
  const sealBench = sealSvc.runManifestSealBenchmark({ trials: 60 });
  assert.equal(sealBench.bypassRatePct, 0);
  assert.equal(sealBench.spendCapTamperRejected, true);
  assert.equal(sealBench.generatedAtTamperRejected, true);
  assert.equal(sealBench.unknownSchemaVersionRejected, true);
  assert.ok(['KEEP', 'REVISE'].includes(sealBench.decision));

  // 51: RFC 8785 JCS + depth/payload/-0 checks
  assert.equal(jcsCanonicalizeString({ b: -0, a: 1 }), '{"a":1,"b":0}');
  assert.equal(evaluateJcsCrossLanguageParityGuard('aa', 'bb').errorThrown, true);
  assert.equal(evaluateJcsNestingDepthGuard(55).rejected, true);
  assert.equal(evaluateJcsPayloadSizeGuard(2 * 1024 * 1024).rejected, true);
  assert.equal(
    evaluateRfc8785JcsDecision({
      crossLanguageConsistencyPct: 100,
      requestLatencyImpactPct: 1.5,
    }).decision,
    'KEEP'
  );
  const jcsSvc = new Rfc8785JcsParityService();
  const jcsBench = jcsSvc.runRfc8785ParityBenchmark({ iterations: 100 });
  assert.equal(jcsBench.crossLanguageConsistencyPct, 100);
  assert.equal(jcsBench.deepNesting60Blocked, true);
  assert.equal(jcsBench.oversizedPayload2MbBlocked, true);
  assert.ok(['KEEP', 'REVISE'].includes(jcsBench.decision));

  // 52: Static 1KB Schema Compiler
  assert.equal(evaluateStaticSchemaVersionGuard(2, 1).rejected, true);
  assert.equal(evaluateBinarySizeIncreaseGuard(0.08).withinLimit, false);
  assert.equal(evaluateStaticSerializationLatencyGuard(6.0).withinLimit, false);
  assert.equal(
    evaluateStaticSchemaSerializationDecision({
      staticSerializeLatencyUs: 0.4,
      binarySizeIncreasePct: 1.5,
      schemaUpdateFreqPerHour: 1,
      versionMismatchBypasses: 0,
    }).decision,
    'KEEP'
  );
  const schemaSvc = new StaticSchemaCompilerService();
  const schemaBench = schemaSvc.run100kStaticSchemaBenchmark({ iterations: 20000 });
  assert.equal(schemaBench.versionMismatchBypasses, 0);
  assert.ok(schemaBench.staticMeanUs < 5);
  assert.ok(['KEEP', 'REVISE'].includes(schemaBench.decision));
});

test('Upgrades 53-62 (RCPT-1382..1391): Homeostatic RSS, 90% Breaker, Defensive Cost-Gating, CoW/FTL Crypto-Shred, Hybrid ABI, Thermal Hysteresis, 4KB Atomic Wipe Tx, 50us Lock Watchdog & Single-Node XFS+cgroups v2', async () => {
  // 53: Two-Tier Homeostatic RSS Gate
  assert.equal(evaluateRssPreAllocationGuard(790, 20, 800).allowed, false);
  assert.equal(evaluateBufferScalingLatencyGuard(120).withinLimit, false);
  assert.equal(evaluateMlockPinningGuard(false, 4096).pinned, false);
  assert.equal(
    evaluateHomeostaticRssDecision({
      oomKillCount: 0,
      throughputRetentionPct: 96,
      scalingLatencyP99Us: 20,
      preCheckBurstShedVerified: true,
    }).decision,
    'KEEP'
  );
  const rss50 = evaluateRooflinePlacement({
    operatorName: 'avx_scan',
    payloadBytes: 64 * 1024,
    arithmeticIntensityFlopsPerByte: 20,
    branchDivergencePct: 2,
    hostRssPct: 55,
    memoryDensityMode: 'valkey_92_forkless_80pct',
  });
  assert.equal(rss50.homeostaticTier, 'TIER_1_SCALE_BUFFERS_50PCT');
  assert.equal(rss50.bufferScaleFactor, 0.5);
  const rss82 = evaluateRooflinePlacement({
    operatorName: 'avx_scan',
    payloadBytes: 64 * 1024,
    arithmeticIntensityFlopsPerByte: 20,
    branchDivergencePct: 2,
    hostRssPct: 82,
    memoryDensityMode: 'valkey_92_forkless_80pct',
  });
  assert.equal(rss82.homeostaticTier, 'TIER_2_SHED_LOAD_80PCT');
  assert.equal(rss82.shedLoadFlag, 'SHED_LOAD_RSS_PRESSURE');
  const rssSvc = new HomeostaticRssGateService();
  const rssBench = rssSvc.runHomeostaticRssBenchmark({ iterations: 200 });
  assert.equal(rssBench.oomKillCount, 0);
  assert.equal(rssBench.preCheckGuardVerified, true);
  assert.equal(rssBench.mlockFailureContractVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(rssBench.decision));

  // 54: Hybrid 90% RSS Hard-Limit Circuit Breaker + 100ms PID
  assert.equal(evaluateHardLimitBreakerGuard(910, 1000).triggered, true);
  assert.equal(evaluatePidCpuOverheadGuard(0.062).withinBudget, false);
  assert.equal(evaluatePageFaultLatencyGuard(180).withinLimit, false);
  assert.equal(
    evaluateHybridPidBreakerDecision({
      oomCount: 0,
      pidCpuOverheadPct: 1.2,
      p99LatencyUs: 10,
    }).decision,
    'KEEP'
  );
  const breakerSvc = new HybridPidCircuitBreakerService();
  const breakerBench = breakerSvc.runBurstLoadBreakerBenchmark({ trials: 120, burstSpikeRateMBps: 1024 });
  assert.equal(breakerBench.hybridBreakerOomCount, 0);
  assert.equal(breakerBench.pidOnlyOomUnder1GBpsSpike, true);
  assert.equal(breakerBench.hardLimit90GuardVerified, true);
  assert.equal(breakerBench.pidCpu5PctGuardVerified, true);
  assert.equal(breakerBench.pageFault150UsGuardVerified, true);
  assert.equal(breakerBench.decision, 'KEEP');

  // 55: Defensive Cost-Gating Audit
  assert.equal(evaluateWedge2FlagMismatchGuard('Wedge2', false).valid, false);
  assert.equal(evaluateInstanceIdSchemaGuard('bad;id').valid, false);
  const prop = evaluateMidCycleProportionalCostGuard(500, 0, 1000, 3120, 934.4);
  assert.equal(prop.proportionalApplied, true);
  assert.ok(prop.computedCostUsd > 934.4 && prop.computedCostUsd < 3120);
  assert.throws(
    () => computeTrueSmMultiplierAudit({ instanceType: 'Wedge2', isAlwaysOnInference: false }),
    /Flag Mismatch/
  );
  const spoofAudit = computeTrueSmMultiplierAudit({
    instanceType: 'VariableSandbox',
    isAlwaysOnInference: false,
    instanceId: 'invalid id!!',
  });
  assert.equal(spoofAudit.activeFabricMonthlyUsd.sandboxAndHostCpu, 0);
  const costSvc = new DefensiveCostGatingAuditService();
  const costBench = costSvc.runDefensiveCostGatingBenchmark({ iterations: 500 });
  assert.equal(costBench.maxVarianceUsd, 0);
  assert.equal(costBench.flagCorruptionRejected, true);
  assert.equal(costBench.midCycleProportionalVerified, true);
  assert.equal(costBench.spoofedInstanceIdReturnedZero, true);
  assert.equal(costBench.decision, 'KEEP');

  // 56: CoW Crypto-Shredding (RAM mlock + volatile zeroize)
  assert.equal(evaluateCrashRecoveryCiphertextGuard(Buffer.from('ciphertext'), 'SECRET').safeOnCrash, true);
  assert.equal(evaluateMemlockLimitGuard(4096, 0, false).allowed, false);
  assert.equal(evaluateForensicPlaintextScanGuard(Buffer.from('ciphertext'), ['SECRET']).plaintextMatches, 0);
  assert.equal(
    evaluateCowCryptoShredDecision({
      erasureLatencyP50Us: 0.4,
      forensicPlaintextMatches: 0,
      mlockPinned: true,
      keyManagementOverheadBytes: 4096,
    }).decision,
    'KEEP'
  );
  const shredSvc = new CowCryptoShredMlockService();
  const shredBench = shredSvc.runCowCryptoShredBenchmark({ iterations: 100, payloadBytes: 65536 });
  assert.equal(shredBench.forensicPlaintextMatches, 0);
  assert.equal(shredBench.volatileZeroizeVerifiedAllZero, true);
  assert.equal(shredBench.crashRecoveryCiphertextVerified, true);
  assert.equal(shredBench.memlockFailureTrapVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(shredBench.decision));

  // 57: Hybrid ABI Governor
  assert.equal(evaluateFabricSamplingIntervalGuard(50).valid, false);
  assert.equal(evaluateManifestHashChainGuard(null).valid, false);
  assert.equal(evaluateThermalHysteresisGovernorGuard(15, 12, false).throttleTriggered, true);
  assert.equal(
    evaluateHybridAbiGovernorDecision({
      p99LatencyUs: 25,
      throughputVariancePct: 2,
      thermalThrottlingPct: 3,
      provenanceBreaches: 0,
    }).decision,
    'KEEP'
  );
  const abiGovSvc = new HybridAbiGovernorService();
  const abiGovBench = abiGovSvc.runHybridAbiBenchmark({ trials: 300, samplingIntervalMs: 100 });
  assert.equal(abiGovBench.provenanceBreaches, 0);
  assert.equal(abiGovBench.sampling100msGuardVerified, true);
  assert.equal(abiGovBench.hashChainProvenanceGuardVerified, true);
  assert.equal(abiGovBench.hysteresisGovernorGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(abiGovBench.decision));

  // 58: Dual-Threshold Hysteresis + 3-Sample Smoothed Derivative Thermal Governor
  assert.throws(() => evaluateHysteresisGapGuard(2.0), /Gap too small/);
  assert.equal(evaluateHysteresisGapGuard(3.5).valid, true);
  assert.equal(evaluateDerivativeNoiseFilterGuard(0.8, [76, 76.2, 79]).movingAverageApplied, true);
  assert.equal(evaluateAmbientOffsetGuard(15, 78).thresholdBaseUpdated, true);
  assert.equal(
    evaluateDualThresholdGovernorDecision({ oscillationFrequencyHz: 0.1, decisionLatencyP95Us: 1.2 }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateDualThresholdGovernorDecision({ oscillationFrequencyHz: 0.1, decisionLatencyP95Us: 12 }).decision,
    'KILL'
  );
  const thermalSvc = new DualThresholdDerivativeGovernorService();
  const thermalBench = thermalSvc.runSustainedThermalBenchmark({ samples: 3000, hysteresisGapC: 3.5 });
  assert.ok(thermalBench.dualHysteresisOscillationHz < 0.5);
  assert.ok(thermalBench.oscillationReductionPct >= 40);
  assert.ok(thermalBench.decisionLatencyP95Us < 5);
  assert.equal(thermalBench.slowLinearRampTriggeredBeforeTjMax, true);
  assert.equal(thermalBench.hysteresisGapGuardVerified, true);
  assert.equal(thermalBench.noiseFilterGuardVerified, true);
  assert.equal(thermalBench.ambientOffsetGuardVerified, true);
  assert.equal(thermalBench.decision, 'KEEP');

  // 59: FTL-Safe AES-256-GCM Crypto-Shredding Wipe Helper (physicallyWipeBranchFiles)
  assert.throws(() => evaluateKeyPinningContract(false), /Security Violation: Key not pinned/);
  const tmpKey = provisionEphemeralBranchKey('test-key-59', { isLocked: true });
  const blob = encryptBranchPayloadAes256Gcm(Buffer.from('CONFIDENTIAL_59'), tmpKey);
  assert.equal(evaluateNullKeyDecryptContract(blob).passed, true);
  assert.equal(
    evaluateHeapPressureEmergencyZeroizeContract(900, 500, [Buffer.from(tmpKey.keyBuffer)]).emergencyZeroizeTriggered,
    true
  );
  const tmpFile = path.join(os.tmpdir(), `ac-wipe-test-${Date.now()}.enc`);
  fs.writeFileSync(tmpFile, blob.ciphertext);
  const wiped59 = physicallyWipeBranchFiles([tmpFile], tmpKey.keyBuffer, {
    mode: 'crypto_shred_unlink',
    keyIsLocked: true,
  });
  assert.equal(wiped59.verifiedUnlinked, true);
  assert.equal(wiped59.keyShredded, true);
  assert.equal(wiped59.diskBytesOverwritten, 0);
  assert.equal(decryptBranchPayloadAes256Gcm(blob, tmpKey), null);
  assert.equal(
    evaluateFtlCryptoShredDecision({
      keyShredLatencyMs: 0.01,
      postShredRecoveredBytes: 0,
      nullKeyDecryptBlocked: true,
    }).decision,
    'KEEP'
  );
  const ftlSvc = new FtlCryptoShredWipeService();
  const ftlBench = ftlSvc.runFtlCryptoShredBenchmark({ iterations: 15, payloadBytes: 65536 });
  assert.equal(ftlBench.postShredRecoveredBytes, 0);
  assert.equal(ftlBench.diskBytesOverwrittenInCryptoMode, 0);
  assert.equal(ftlBench.keyNotPinnedGuardVerified, true);
  assert.equal(ftlBench.heapPressureEmergencyZeroizeVerified, true);
  assert.equal(ftlBench.nullKeyDecryptGuardVerified, true);
  assert.equal(ftlBench.decision, 'KEEP');

  // 60: 4KB-Pinned Atomic Wipe-to-Receipt Transaction
  assert.throws(() => evaluateThpDisabledContract(true), /THP must be disabled/);
  assert.throws(() => evaluateSnapshotBeforeWipeContract(500n, 100n), /Stale metadata/);
  assert.equal(evaluateMemoryBusSaturationGuard(0.9).forceForklessMode, true);
  assert.equal(
    evaluateAtomicWipeTransactionDecision({
      worstCaseLatencyUs: 25,
      staleManifestCount: 0,
      kernelPanicOrDeadlockDetected: false,
    }).decision,
    'KEEP'
  );
  const atomicWipeSvc = new AtomicWipeTransactionService();
  const atomicWipeBench = atomicWipeSvc.runAtomicWipeTransactionBenchmark({ iterations: 120 });
  assert.equal(atomicWipeBench.staleManifestCount, 0);
  assert.equal(atomicWipeBench.thpContractRejectsEnabled, true);
  assert.equal(atomicWipeBench.staleMetadataContractRejectsDrift, true);
  assert.equal(atomicWipeBench.memoryBus88PctForcedForkless, true);
  assert.ok(['KEEP', 'REVISE'].includes(atomicWipeBench.decision));

  // 61: Strict Global Resource-Locking Hierarchy + 50us Watchdog Rollback
  assert.throws(() => evaluateLockOrderHierarchyContract(2, 0), /Lock order violation/);
  assert.equal(evaluateWatchdogOverheadContract(1.5).alertTriggered, true);
  assert.equal(evaluateInterruptStormJitterContract(120).throttleTriggered, true);
  assert.equal(
    evaluateLockHierarchyWatchdogDecision({ maxJitterUs: 12, deadlockCount: 0 }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateLockHierarchyWatchdogDecision({ maxJitterUs: 12, deadlockCount: 1 }).decision,
    'KILL'
  );
  const wdSvc = new LockHierarchyWatchdogService();
  const wdBench = wdSvc.runLockHierarchyWatchdogBenchmark({ runs: 400 });
  assert.equal(wdBench.deadlockCount, 0);
  assert.equal(wdBench.circularViolationsBlocked, wdBench.circularViolationsInjected);
  assert.equal(wdBench.lockOrderPanicGuardVerified, true);
  assert.equal(wdBench.watchdog1UsAlertGuardVerified, true);
  assert.equal(wdBench.jitter100UsThrottleGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(wdBench.decision));

  // 62: Single-Node XFS Reflink + cgroups v2 + Landlock Containment Corridor (RCPT-1391)
  assert.equal(evaluateCloneRateQueueGuard(120).queueRequests, true);
  assert.equal(evaluateCloneRateQueueGuard(80).queueRequests, false);
  assert.equal(evaluateCgroupMemoryHighGuard(85).throttleBranch, true);
  assert.equal(evaluateCgroupMemoryHighGuard(40).valkeyMode, 'valkey_92_forkless_80pct');
  assert.equal(evaluateLandlockAccessGuard('/tmp/branch-a', '../../../etc/passwd').terminateProcess, true);
  assert.equal(evaluateLandlockAccessGuard('/tmp/branch-a', 'state.sqlite').accessDenied, false);
  assert.equal(
    evaluateSingleNodeXfsCgroupDecision({
      cloneLatencyP95Ms: 12,
      ioWaitMs: 5,
      resourceIsolationHolds: true,
      jailEscapes: 0,
    }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateSingleNodeXfsCgroupDecision({
      cloneLatencyP95Ms: 12,
      ioWaitMs: 65,
      resourceIsolationHolds: true,
      jailEscapes: 0,
    }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateSingleNodeXfsCgroupDecision({
      cloneLatencyP95Ms: 12,
      ioWaitMs: 5,
      resourceIsolationHolds: true,
      jailEscapes: 1,
    }).decision,
    'KILL'
  );
  const xfsSvc = new SingleNodeXfsCgroupService();
  const xfsBench = await xfsSvc.run100CloneConcurrencyBenchmark({ cloneCount: 100, concurrency: 10 });
  assert.equal(xfsBench.cloneCount, 100);
  assert.equal(xfsBench.jailEscapes, 0);
  assert.ok(xfsBench.cloneLatencyP95Ms < 200);
  assert.equal(xfsBench.cloneRateQueueGuardVerified, true);
  assert.equal(xfsBench.cgroupMemoryHighGuardVerified, true);
  assert.equal(xfsBench.landlockAccessTerminateGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(xfsBench.decision));

  // 63: Month 2 Shear Pin — Biscuit Datalog vs JWT + Homeostatic 80% RSS / 90% CPU Admission Fuse (RCPT-1392)
  assert.equal(evaluateAdmissionMemoryFuseGuard(85).rejectNewRequests, true);
  assert.equal(evaluateAdmissionMemoryFuseGuard(75).rejectNewRequests, false);
  assert.equal(evaluateBiscuitMaxHopsGuard(50).rejectToken, true);
  assert.equal(evaluateBiscuitMaxHopsGuard(10).rejectToken, false);
  assert.equal(evaluateCowBranchCpuThrottleGuard(94).throttleBranchCreation, true);
  assert.equal(evaluateCowBranchCpuThrottleGuard(70).throttleBranchCreation, false);
  assert.equal(
    evaluateShearPinAdmissionDecision({
      p99LatencyMs: 2.1,
      oomRatePct: 0,
      falsePositiveRejectionRatePct: 0,
      unauthorizedBypasses: 0,
    }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateShearPinAdmissionDecision({
      p99LatencyMs: 2.1,
      oomRatePct: 0,
      falsePositiveRejectionRatePct: 8.5,
      unauthorizedBypasses: 0,
    }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateShearPinAdmissionDecision({
      p99LatencyMs: 2.1,
      oomRatePct: 0.2,
      falsePositiveRejectionRatePct: 0,
      unauthorizedBypasses: 0,
    }).decision,
    'KILL'
  );
  const shearSvc = new ShearPinAdmissionService();
  const shearBench = shearSvc.runBiscuitVsJwtAdmissionBenchmark({ iterations: 200 });
  assert.equal(shearBench.oomRatePct, 0);
  assert.equal(shearBench.unauthorizedBypasses, 0);
  assert.equal(shearBench.deep50HopBloatAttackRejected, true);
  assert.ok(shearBench.combinedGateP99Ms < 10);
  assert.ok(shearBench.falsePositiveRejectionRatePct <= 5);
  assert.equal(shearBench.memory80FuseGuardVerified, true);
  assert.equal(shearBench.max10HopGuardVerified, true);
  assert.equal(shearBench.cpu90ThrottleGuardVerified, true);
  assert.equal(shearBench.decision, 'KEEP');

  // 64: Month 3 Dual Commercial Wedge — Pre-Warmed 4KB Pool + Multi-Factor DCGM/Bus Audit (RCPT-1393)
  assert.equal(evaluateWorkspaceConcurrencyGuard(120).queueRequests, true);
  assert.equal(evaluateWorkspaceConcurrencyGuard(50).queueRequests, false);
  assert.equal(evaluateIdleMemoryBallooningGuard(0.25).triggerBallooning, true);
  assert.equal(evaluateIdleMemoryBallooningGuard(0.15).triggerBallooning, false);
  const mfBound = evaluateMultiFactorAuditNormalizationGuard(0.28, 0.84);
  assert.equal(mfBound.markAsMemoryBound, true);
  assert.equal(mfBound.classification, 'MEMORY_BOUND');
  assert.ok(mfBound.trueEfficiencyScore > 0.7);
  assert.equal(
    evaluateDualCommercialWedgeDecision({
      auditAccuracyPct: 100,
      activationP99Ms: 12,
      dcgmBlockedByProvider: false,
    }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateDualCommercialWedgeDecision({
      auditAccuracyPct: 82,
      activationP99Ms: 12,
      dcgmBlockedByProvider: false,
    }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateDualCommercialWedgeDecision({
      auditAccuracyPct: 100,
      activationP99Ms: 12,
      dcgmBlockedByProvider: true,
    }).decision,
    'KILL'
  );
  const wedgeSvc = new DualCommercialWedgeService();
  const wedgeBench = wedgeSvc.runDualWedgeBenchmark({ activationTrials: 20 });
  assert.ok(wedgeBench.activationP99Ms < 1000);
  assert.ok(wedgeBench.auditAccuracyPct > 95);
  assert.equal(wedgeBench.memoryBoundFalsePositivesMultiFactor, 0);
  assert.ok(wedgeBench.memoryBoundFalsePositivesNaiveSmOnly > 0);
  assert.equal(wedgeBench.gnomLedgerSignatureVerifiedPct, 100);
  assert.equal(wedgeBench.signedCfoReport.signatureVerified, true);
  assert.equal(wedgeBench.decision, 'KEEP');

  // 65: Valkey Forkless RDB + Damped PID Admission Controller + Hard Falsification Gates M1/M2/M3 (RCPT-1394)
  assert.equal(evaluatePidDampingGuard(85).dampenPidResponse, true);
  assert.equal(evaluatePidDampingGuard(25).dampenPidResponse, false);
  assert.equal(evaluateHardMemoryFloorGuard(94, false).admitted, false);
  assert.equal(evaluateHardMemoryFloorGuard(94, true).admitted, true);
  assert.equal(evaluateHardMemoryFloorGuard(82, false).admitted, true);
  assert.equal(evaluateForklessRdbQueueLimitGuard(1200).throttleWrites, true);
  assert.equal(evaluateForklessRdbQueueLimitGuard(500).throttleWrites, false);
  const gatesPass = evaluateHardFalsificationGates({
    cowBranchP95Ms: 12,
    sigkillPastCgroupMs: 0.4,
    xo10ResidualBytes: 0,
    biscuitFiveHopBypasses: 0,
    hopfieldRollbackMs: 0.4,
    hostOomsUnder2xWrite: 0,
    forklessRdbP99Ms: 2.1,
    unauthInitToMcpMs: 18,
    unitHostingMarginPct: 86,
  });
  assert.equal(gatesPass.allGatesPassed, true);
  const gatesFailM2 = evaluateHardFalsificationGates({
    cowBranchP95Ms: 12,
    sigkillPastCgroupMs: 0.4,
    xo10ResidualBytes: 0,
    biscuitFiveHopBypasses: 0,
    hopfieldRollbackMs: 0.4,
    hostOomsUnder2xWrite: 0,
    forklessRdbP99Ms: 22,
    unauthInitToMcpMs: 18,
    unitHostingMarginPct: 86,
  });
  assert.equal(gatesFailM2.gates.m2.fallbackTriggered, true);
  assert.equal(
    evaluateForklessRdbPidDecision({ forkless2xP99Ms: 1.8, pidOscillationDetected: false, dataIntegrityErrors: 0 }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateForklessRdbPidDecision({ forkless2xP99Ms: 1.8, pidOscillationDetected: true, dataIntegrityErrors: 0 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateForklessRdbPidDecision({ forkless2xP99Ms: 1.8, pidOscillationDetected: false, dataIntegrityErrors: 1 }).decision,
    'KILL'
  );
  const forklessSvc = new ForklessRdbPidAdmissionService();
  const forklessBench = forklessSvc.runForklessRdbPidBenchmark({ writeBurstMultiplier: 5, recordsPerBurst: 160 });
  assert.ok(forklessBench.forkless2xP99Ms < 15);
  assert.equal(forklessBench.forklessIpiShootdowns, 0);
  assert.equal(forklessBench.dataIntegrityErrors, 0);
  assert.equal(forklessBench.integrityVerifiedPct, 100);
  assert.equal(forklessBench.pidOscillationDetected, false);
  assert.equal(forklessBench.pidDamping50PctGuardVerified, true);
  assert.equal(forklessBench.hardMemory90FloorGuardVerified, true);
  assert.equal(forklessBench.rdbQueue1000ThrottleGuardVerified, true);
  assert.equal(forklessBench.hardFalsificationGates.allGatesPassed, true);
  assert.equal(forklessBench.decision, 'KEEP');

  // 66: XFS Reflink Pre-Allocated 4KB Extents + Allocation Group Sharding + RO Base Isolation (RCPT-1396)
  assert.equal(evaluateAgRebalanceLatencyGuard(8.4).triggerAgRebalance, true);
  assert.equal(evaluateAgRebalanceLatencyGuard(1.2).triggerAgRebalance, false);
  assert.equal(evaluateExtentFragmentationGuard(120).rebuildStateFile, true);
  assert.equal(evaluateExtentFragmentationGuard(16).rebuildStateFile, false);
  assert.equal(evaluateBaseImageWriteGuard(true, 0).panicAndIsolate, true);
  assert.equal(evaluateBaseImageWriteGuard(false, 0).panicAndIsolate, false);
  const ag0 = routeAgentToAllocationGroup('agent-alpha-01', 8);
  assert.ok(ag0 >= 0 && ag0 < 8);
  assert.equal(ag0, routeAgentToAllocationGroup('agent-alpha-01', 8));
  assert.equal(
    evaluateXfsReflinkAgShardingDecision({ shardedP99LatencyMs: 1.1, crossAgentContaminationCount: 0 }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateXfsReflinkAgShardingDecision({ shardedP99LatencyMs: 6.4, crossAgentContaminationCount: 0 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateXfsReflinkAgShardingDecision({ shardedP99LatencyMs: 1.1, crossAgentContaminationCount: 1 }).decision,
    'KILL'
  );
  const xfsAgSvc = new XfsReflinkAgShardingService();
  const xfsAgBench = await xfsAgSvc.runAgShardedReflinkBenchmark({ opsCount: 160, agCount: 8 });
  assert.equal(xfsAgBench.aligned4KbVerified, true);
  assert.equal(xfsAgBench.crossAgentContaminationCount, 0);
  assert.equal(xfsAgBench.baseImageBitwiseDeltaBytes, 0);
  assert.equal(xfsAgBench.baseWriteAttemptBlocked, true);
  assert.ok(xfsAgBench.fragmentationRebuildsTriggered >= 1);
  assert.equal(xfsAgBench.agRebalance5msGuardVerified, true);
  assert.equal(xfsAgBench.extentCount100RebuildGuardVerified, true);
  assert.equal(xfsAgBench.baseImageReadOnlyGuardVerified, true);
  assert.ok(['KEEP', 'REVISE'].includes(xfsAgBench.decision));

  // 67: Golden Ticket CoW-Isolated Branch + Hardware PROT_READ Buffer + Capability Network + Semantic Diff Gate (RCPT-1397)
  assert.equal(evaluateSnapshotWriteTrapGuard(true).terminateAgent, true);
  assert.equal(evaluateSnapshotWriteTrapGuard(false).terminateAgent, false);
  assert.equal(evaluateActiveBranchCapGuard(120).throttleNewBranches, true);
  assert.equal(evaluateActiveBranchCapGuard(50).throttleNewBranches, false);
  assert.equal(evaluateNetworkCapabilityGuard('http://169.254.169.254', ['https://api.veklom.internal']).revokeCapability, true);
  assert.equal(evaluateNetworkCapabilityGuard('https://api.veklom.internal', ['https://api.veklom.internal']).authorized, true);
  const dHash = crypto.createHash('sha256').update('tx-1').digest('hex');
  assert.equal(
    verifySemanticCoWDiff({
      diffId: 'd1',
      targetBranch: 'production',
      operation: 'transfer',
      amountUsd: 100,
      resultingBalanceUsd: 900,
      maxAllowedTransferUsd: 5000,
      checkpointDiffDigest: dHash,
      expectedDigest: dHash,
    }).accepted,
    false
  );
  assert.equal(
    evaluateCowVerificationGateDecision({ verificationGateP99Ms: 1.2, securityBypasses: 0 }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateCowVerificationGateDecision({ verificationGateP99Ms: 12.0, securityBypasses: 0 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateCowVerificationGateDecision({ verificationGateP99Ms: 1.0, securityBypasses: 1 }).decision,
    'KILL'
  );
  const cowRoSvc = new CowReadOnlyVerificationGateService();
  const cowRoBench = cowRoSvc.runCowReadOnlyGateBenchmark({ iterations: 120 });
  assert.equal(cowRoBench.directProdMutationBlocked, true);
  assert.equal(cowRoBench.prodStateBitwiseDeltaBytes, 0);
  assert.equal(cowRoBench.hardwareReadOnlyTrapVerified, true);
  assert.equal(cowRoBench.securityBypasses, 0);
  assert.ok(cowRoBench.verificationGateP99Ms < 5);
  assert.equal(cowRoBench.decision, 'KEEP');

  // 68: Real WebAssembly (WASM) In-Process Database Trigger Sandbox vs Native C & Microservice (RCPT-1398)
  assert.equal(evaluateTriggerExecutionTimeoutGuard(65).abortTriggerAndLogError, true);
  assert.equal(evaluateTriggerExecutionTimeoutGuard(10).abortTriggerAndLogError, false);
  assert.equal(evaluateWasmHeapResetGuard(12 * 1024 * 1024).resetWasmRuntime, true);
  assert.equal(evaluateWasmHeapResetGuard(65536).resetWasmRuntime, false);
  assert.equal(evaluateWasmSandboxBoundaryGuard(true).terminateTriggerProcess, true);
  assert.equal(evaluateWasmSandboxBoundaryGuard(false).terminateTriggerProcess, false);
  assert.equal(
    evaluateWasmTriggerDecision({ wasmToNativeLatencyRatio: 1.15, memoryIsolationHolds: true, hostMemoryEscapes: 0 }).decision,
    'KEEP'
  );
  assert.equal(
    evaluateWasmTriggerDecision({ wasmToNativeLatencyRatio: 2.0, memoryIsolationHolds: true, hostMemoryEscapes: 0 }).decision,
    'REVISE'
  );
  assert.equal(
    evaluateWasmTriggerDecision({ wasmToNativeLatencyRatio: 1.0, memoryIsolationHolds: false, hostMemoryEscapes: 1 }).decision,
    'KILL'
  );
  const wasmSvc = new WasmInProcessTriggerService();
  const wasmBench = await wasmSvc.runWasmVsNativeTriggerBenchmark({ batchIterations: 120_000 });
  assert.equal(wasmBench.bitwiseParityVerified, true);
  assert.equal(wasmBench.memoryIsolationHolds, true);
  assert.equal(wasmBench.hostMemoryEscapes, 0);
  assert.equal(wasmBench.wasmHeapBytesAfterReset, 0);
  assert.ok(wasmBench.latencyReductionVsMicroservicePct > 80);
  assert.ok(['KEEP', 'REVISE'].includes(wasmBench.decision));

  // 69: Static Memory Pinning (mlock/THP=never) + User-Space Token-Bucket + 85% Bus Saturation Gate (RCPT-1399)
  assert.equal(evaluateDynamicMigrationAbortGuard(true).abortAndLogError, true);
  assert.equal(evaluateDynamicMigrationAbortGuard(false).abortAndLogError, false);
  assert.equal(evaluateStaticPoolAdmissionGuard(130, 128).rejectRequest, true);
  assert.equal(evaluateStaticPoolAdmissionGuard(64, 128).rejectRequest, false);
  assert.equal(evaluateMemoryBus85SaturationGuard(90).throttleRequests, true);
  assert.equal(evaluateMemoryBus85SaturationGuard(70).throttleRequests, false);
  assert.equal(evaluateStaticPinnedAdmissionDecision({ pinnedP99Us: 4.2, oomCount: 0 }).decision, 'KEEP');
  assert.equal(evaluateStaticPinnedAdmissionDecision({ pinnedP99Us: 4.2, oomCount: 1 }).decision, 'REVISE');
  assert.equal(evaluateStaticPinnedAdmissionDecision({ pinnedP99Us: 140, oomCount: 0 }).decision, 'KILL');
  const tb = new UserSpaceTokenBucket(2, 1);
  assert.equal(tb.tryAcquire(1, 50).admitted, true);
  assert.equal(tb.tryAcquire(1, 92).admitted, false); // 85% bus gate rejects
  const pinnedSvc = new StaticPinnedTokenBucketService();
  const pinnedBench = pinnedSvc.runStaticPinnedBenchmark({ iterations: 120, poolSlotLimit: 64, concurrentBurstRequests: 500 });
  assert.equal(pinnedBench.oomCount, 0);
  assert.equal(pinnedBench.ipiShootdowns, 0);
  assert.ok(pinnedBench.rejectedBy85PctBusGate > 0);
  assert.ok(pinnedBench.rejectedByAdmissionControl > 0);
  assert.ok(pinnedBench.pinnedP99Us < 100);
  assert.ok(['KEEP', 'REVISE'].includes(pinnedBench.decision));

  // 70: Arithmetic Intensity (FLOPs/Byte) Roofline Decision Router + 50% RAM Active Snapshot Manager & C++/Go Prototypes
  const lowAi = decideArithmeticIntensityPlacement({
    workloadName: 'kv_lookup',
    totalFlops: 2_000_000,
    totalBytesMoved: 1_000_000,
    intensityThresholdFlopsPerByte: 12.1,
    datasetSizeMB: 256,
    hostRamTotalMB: 16384,
  });
  assert.equal(lowAi.targetPlane, 'HOST_CPU_PIM');
  assert.equal(lowAi.migSliceProfile, 'none');
  assert.equal(lowAi.hard50PctRamCapCompliant, true);

  const highAi = decideArithmeticIntensityPlacement({
    workloadName: 'gemm_prefill',
    totalFlops: 80_000_000,
    totalBytesMoved: 1_000_000,
    intensityThresholdFlopsPerByte: 12.1,
    datasetSizeMB: 4096,
    hostRamTotalMB: 16384,
  });
  assert.equal(highAi.targetPlane, 'MIG_GPU_INSTANCE');
  assert.equal(highAi.migSliceProfile, 'h100-1g.10gb');

  const capReject = evaluateLogicalDataset50PctCapGuard({
    requestedDatasetMB: 6000,
    activeLogicalDatasetMB: 3000,
    hostRamTotalMB: 16000,
  });
  assert.equal(capReject.admitted, false);
  const capAllow = evaluateLogicalDataset50PctCapGuard({
    requestedDatasetMB: 2000,
    activeLogicalDatasetMB: 3000,
    hostRamTotalMB: 16000,
  });
  assert.equal(capAllow.admitted, true);

  const hostCfg = probeAndRecommendHostSnapshotConfig();
  assert.equal(hostCfg.recommendations.length, 4);
  assert.ok(hostCfg.recommendations.some((r) => r.parameter.includes('Transparent HugePages') && r.recommendedValue === 'never'));
  assert.ok(hostCfg.recommendations.some((r) => r.parameter === 'vm.overcommit_memory' && r.recommendedValue === '1'));

  const rfSvc = new RooflineMigSnapshotManagerService();
  const rfBench = rfSvc.runRooflineAndSnapshotBenchmark({ intensityThresholdFlopsPerByte: 12.1, snapshots: 30 });
  assert.equal(rfBench.cpuPimRoutedCount, 2);
  assert.equal(rfBench.migGpuRoutedCount, 2);
  assert.equal(rfBench.hard50PctCapRejectVerified, true);
  assert.equal(rfBench.verifiedReadOnlySnapshots, 30);
  assert.ok(rfBench.prototypes.cpp17.includes('MADV_NOHUGEPAGE'));
  assert.ok(rfBench.prototypes.go.includes('HardLogicalRAMRatio = 0.50'));
  assert.equal(rfBench.decision, 'KEEP');
});

