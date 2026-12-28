/**
 * Active Fabric — Core Consumer Platform Engine
 * Pure deterministic models for:
 *  1. UnifiedBranchManifest (Layer 1 Postgres/Valkey/DeltaFS/Firecracker CoW branching & rollback)
 *  2. In-Situ Active SQL & Starburst ECA Rule Engine with Roofline Placement Explain
 *  3. Layer 1/2/3 Runtime Guardrails (Valkey 9.2 forkless, 4KB/thp=never, 76 GB/s bus gate, 85% WB watermark)
 *  4. Late-2026 Multi-Wedge TCO & Competitor Savings Calculator
 */

export type DbEngine =
  | 'postgres-18'
  | 'mysql-mariadb'
  | 'clickhouse'
  | 'qdrant'
  | 'duckdb'
  | 'valkey-9.2';

export const DB_ENGINE_CATALOG: Record<DbEngine, { label: string; shortLabel: string; version: string }> = {
  'postgres-18': { label: 'PostgreSQL 16–19', shortLabel: 'PG 18/19', version: '18.2' },
  'mysql-mariadb': { label: 'MySQL / MariaDB', shortLabel: 'MySQL', version: '8.4 / 11.4' },
  clickhouse: { label: 'ClickHouse', shortLabel: 'ClickHouse', version: '25.8' },
  qdrant: { label: 'Qdrant Vector', shortLabel: 'Qdrant', version: '1.14' },
  duckdb: { label: 'DuckDB In-Situ', shortLabel: 'DuckDB', version: '1.3' },
  'valkey-9.2': { label: 'Valkey 9.2', shortLabel: 'Valkey 9.2', version: '9.2' },
};

export type IsolationRuntime = 'firecracker' | 'kata-vfio';
export type GpuSliceProfile =
  | 'auto-cpu-only'
  | 'h100-1g.10gb'
  | 'rtx6000-1g.24gb'
  | 'h200-1g.18gb'
  | 'b200-1g.23gb'
  | 'h100-full-sxm';

export type StorageSubstrate = 'xfs-reflink-zfs' | 'neon-pageserver-s3';
export type ValkeySnapshotPolicy = 'valkey-9.2-forkless' | 'unix-fork-cow';
export type GpuIsolationMode = 'hardware-mig' | 'time-slicing';

export interface UnifiedBranchManifest {
  postgresLsn: string;
  zfsSnapshotId: string;
  valkeyCheckpointId: string;
  deltaFsOverlayLayer: string;
  firecrackerVmStateId: string;
  activeEcaRuleHash: string;
  ociImageDigest: string;
}

export interface BranchCheckpoint {
  id: string;
  label: string;
  createdAt: string;
  rollbackMs: number;
  deltaMB: number;
  manifest: UnifiedBranchManifest;
  rowSnapshot: ActiveRecord[];
}

export interface ActiveRecord {
  id: string;
  tenant: string;
  category: 'order' | 'agent_step' | 'risk_signal';
  amountUsd: number;
  riskScore: number;
  status: 'pending' | 'approved' | 'flagged' | 'completed';
  updatedBy: string;
}

export interface EcaRule {
  id: string;
  name: string;
  tableEvent: 'ON INSERT' | 'ON UPDATE' | 'ON DELETE';
  transitionRef: string;
  conditionSql: string;
  actionSummary: string;
  enabled: boolean;
  triggerCount: number;
  maxRiskThreshold?: number;
  maxAmountThreshold?: number;
}

export interface WorkspaceBranch {
  id: string;
  name: string;
  parentBranchId: string | null;
  status: 'active' | 'hibernated';
  createdAt: string;
  provisionMs: number;
  baseStateGB: number;
  cowDeltaMB: number;
  ramAllocatedGiB: number;
  vcpuCount: number;
  isolation: IsolationRuntime;
  gpuProfile: GpuSliceProfile;
  engines: DbEngine[];
  manifest: UnifiedBranchManifest;
  checkpoints: BranchCheckpoint[];
  records: ActiveRecord[];
}

export interface ActiveWorkspace {
  id: string;
  name: string;
  region:
    | 'ca-central-1'
    | 'us-east-1'
    | 'eu-central-1'
    | 'ap-south-1'
    | 'ap-southeast-1'
    | 'ap-southeast-2'
    | 'ru-central1';
  claimed: boolean;
  claimedEmail: string | null;
  ttlHoursRemaining: number;
  provisionedMs: number;
  autoHibernateSec: number;
  strictRegionResidency: boolean;
  cmkKeyRef: string;
  planTier: 'free-claimable' | 'pro-scale' | 'enterprise-byoc';
  storageSubstrate: StorageSubstrate;
  valkeyPolicy: ValkeySnapshotPolicy;
  thpDisabled: boolean;
  overcommitEnabled: boolean;
  logSequencerEnabled: boolean;
  lmCacheRdmaEnabled: boolean;
  branches: WorkspaceBranch[];
  ecaRules: EcaRule[];
}

export interface SqlExecutionResult {
  query: string;
  rowsAffected: number;
  returnedRows: ActiveRecord[];
  ecaEventsFired: {
    ruleName: string;
    transitionTable: string;
    actionTaken: string;
    latencyUs: number;
  }[];
  placement: {
    plane:
      | 'Plane 3A: In-Situ CPU (Scalar / AVX2)'
      | 'Plane 3A: In-Situ CPU (Gated AVX-512)'
      | 'Plane 3B-Decode: Pinned Local HBM + MIG'
      | 'Plane 3B-Prefill: Immutable RoCEv2 RDMA + MIG';
    compilerStack: string;
    arithmeticIntensity: number;
    branchDivergencePct: number;
    avx512Gated: boolean;
    executionLatencyUs: number;
    avoidedGpuTransferUs: number;
    reason: string;
  };
  updatedRecords: ActiveRecord[];
  updatedRules: EcaRule[];
}

export interface RuntimeGuardrailInput {
  hostRamGB: number;
  activeDatasetGB: number;
  valkeyPolicy: ValkeySnapshotPolicy;
  thpDisabled: boolean;
  logSequencerEnabled: boolean;
  memoryBusUtilGBs: number; // 0 to 100 (DDR5 admission threshold 76 GB/s)
  writebackBufferPct: number; // 0 to 100 (85% watermark -> ~10us fence floor)
  lmCacheRdmaEnabled: boolean;
  numaLocalPinned: boolean;
  migSlicesActive: number; // 1 to 7 on H100
  rawNvmlUtilPct: number; // e.g., 98%
  trueSmActivePct: number; // e.g., 40%
  // v2 RCPT-1473 Immutable Version-Gated RoCEv2 KV Prefix guards
  rdmaLatencyUs?: number; // >200us -> use_local_compute()
  hbmUsagePct?: number; // >90% -> evict_lru_prefix()
  versionGateMismatch?: boolean; // true -> abort_render() (0% stale error)
  gpuIsolationMode?: GpuIsolationMode; // hardware-mig vs noisy-neighbor time-slicing (up to 20x slowdown)
}

export interface RuntimeGuardrailStatus {
  allocatableRamCapPct: number;
  effectiveRssGB: number;
  rssRatio: number;
  tailLatencyUs: number;
  kvCacheThroughputGBs: number;
  busGateAction: 'ACCEPT_KERNELS' | 'REJECT_NEW_KERNELS';
  rdmaPrefixAction: 'IMMUTABLE_RDMA_READ' | 'LOCAL_RECOMPUTE_FALLBACK' | 'ABORT_VERSION_MISMATCH';
  hbmEvictionActive: boolean;
  wbFenceTriggered: boolean;
  numaRebalanceNeeded: boolean;
  thpAlertActive: boolean;
  normalizedSmActivePct: number;
  overallHealth: 'nominal' | 'warning' | 'critical';
  contracts: {
    id: string;
    auditRef: string;
    rule: string;
    passed: boolean;
    measured: string;
  }[];
}

export interface TcoComparisonInput {
  wedge: 'agent_sandboxes' | 'realtime_inference';
  // Wedge 1 parameters
  dailyAgents: number;
  activeHoursPerAgentDay: number;
  gpuBurstMinutesPerAgentDay: number;
  cowStorageGB: number;
  euNarrowRegionPinned: boolean;
  // Wedge 2 parameters
  monthlyRequestsMillions: number;
  incumbentH100Count: number;
}

export interface CompetitorCostRow {
  id: string;
  name: string;
  isActiveFabric: boolean;
  dbAndStorageUsd: number;
  cpuSandboxUsd: number;
  gpuComputeUsd: number;
  totalMonthlyUsd: number;
  savingsVsActiveFabricPct: number;
  notes: string;
}

export const GPU_SLICE_CATALOG: Record<
  GpuSliceProfile,
  {
    label: string;
    vramGB: number;
    hourlyRateUsd: number;
    isolationNote: string;
    bestFor: string;
  }
> = {
  'auto-cpu-only': {
    label: 'Auto-Route (In-Situ EPYC CPU)',
    vramGB: 0,
    hourlyRateUsd: 0,
    isolationNote: 'DuckDB / Velox / MLIR-CPU in local DDR5',
    bestFor: 'SQL filters, ECA triggers, low-AI agent tools',
  },
  'h100-1g.10gb': {
    label: 'H100 MIG 1g.10gb',
    vramGB: 10,
    hourlyRateUsd: 0.65,
    isolationNote: 'Hardware-enforced VRAM & SM fault domain (up to 7×/card)',
    bestFor: 'Rerankers, 7B FP8 bursts, agent verification',
  },
  'rtx6000-1g.24gb': {
    label: 'RTX PRO 6000 Blackwell 1g.24gb',
    vramGB: 24,
    hourlyRateUsd: 0.68,
    isolationNote: 'Universal MIG GDDR7 slice (4×/card)',
    bestFor: '7B–14B FP8 LLMs, multimodal vision agents',
  },
  'h200-1g.18gb': {
    label: 'H200 MIG 1g.18gb',
    vramGB: 18,
    hourlyRateUsd: 0.85,
    isolationNote: 'HBM3e hardware MIG slice (7×/card)',
    bestFor: 'Long-context KV-heavy agent inference',
  },
  'b200-1g.23gb': {
    label: 'B200 MIG 1g.23gb',
    vramGB: 23,
    hourlyRateUsd: 1.15,
    isolationNote: 'Blackwell HBM3e native FP4 slice (7×/card)',
    bestFor: 'High-throughput FP4 burst inference',
  },
  'h100-full-sxm': {
    label: 'Full H100 SXM5 (80 GB)',
    vramGB: 80,
    hourlyRateUsd: 3.35,
    isolationNote: 'Whole card · NVLink P2P + Tally/ElastiCo packing',
    bestFor: 'Distributed NCCL training & frontier prefill-decode',
  },
};

function shortHex(seed: number): string {
  const n = Math.abs(Math.floor(seed * 2654435761)) >>> 0;
  return n.toString(16).padStart(8, '0').slice(0, 8);
}

export function createInitialSeedRecords(): ActiveRecord[] {
  return [
    {
      id: 'tx-9041',
      tenant: 'acme-pay',
      category: 'order',
      amountUsd: 420.0,
      riskScore: 18,
      status: 'approved',
      updatedBy: 'in-situ-eca',
    },
    {
      id: 'tx-9042',
      tenant: 'acme-pay',
      category: 'risk_signal',
      amountUsd: 14850.0,
      riskScore: 91,
      status: 'flagged',
      updatedBy: 'eca-fraud-gate',
    },
    {
      id: 'tx-9043',
      tenant: 'swe-agent-07',
      category: 'agent_step',
      amountUsd: 0.0,
      riskScore: 12,
      status: 'completed',
      updatedBy: 'firecracker-vm',
    },
    {
      id: 'tx-9044',
      tenant: 'quant-desk',
      category: 'order',
      amountUsd: 6250.0,
      riskScore: 42,
      status: 'approved',
      updatedBy: 'in-situ-eca',
    },
    {
      id: 'tx-9045',
      tenant: 'swe-agent-12',
      category: 'agent_step',
      amountUsd: 0.0,
      riskScore: 68,
      status: 'pending',
      updatedBy: 'mcts-rollout',
    },
  ];
}

export function createDefaultEcaRules(): EcaRule[] {
  return [
    {
      id: 'eca-fraud-gate',
      name: 'High-Risk Transaction Hold',
      tableEvent: 'ON INSERT',
      transitionRef: 'REFERENCING NEW TABLE AS inserted',
      conditionSql: 'risk_score >= 80 OR amount_usd >= 10000',
      actionSummary: 'Set status = flagged inside transaction boundary (0 external RPCs)',
      enabled: true,
      triggerCount: 142,
      maxRiskThreshold: 80,
      maxAmountThreshold: 10000,
    },
    {
      id: 'eca-auto-approve',
      name: 'Low-Risk Instant Settlement',
      tableEvent: 'ON INSERT',
      transitionRef: 'REFERENCING NEW TABLE AS inserted',
      conditionSql: 'risk_score < 35 AND amount_usd < 5000',
      actionSummary: 'Promote status = approved via DuckDB/Velox local predicate',
      enabled: true,
      triggerCount: 1840,
      maxRiskThreshold: 35,
      maxAmountThreshold: 5000,
    },
    {
      id: 'eca-kv-invalidate',
      name: 'Hyperdata Vector Dirty Flag',
      tableEvent: 'ON UPDATE',
      transitionRef: 'REFERENCING NEW TABLE AS new_u OLD TABLE AS old_u',
      conditionSql: 'new_u.status <> old_u.status',
      actionSummary: 'Emit non-blocking notification on Vlink SHM ring for Qdrant index sync',
      enabled: true,
      triggerCount: 519,
    },
  ];
}

export function createInitialWorkspace(
  name = 'agent-swe-prod',
  region: ActiveWorkspace['region'] = 'us-east-1',
  claimed = false
): ActiveWorkspace {
  const seedRecords = createInitialSeedRecords();
  const baseManifest: UnifiedBranchManifest = {
    postgresLsn: '0/18A4F200',
    zfsSnapshotId: 'zfs@main-0042',
    valkeyCheckpointId: 'vk92-rdb81-9f2a',
    deltaFsOverlayLayer: 'deltafs://ovl-0a84c1',
    firecrackerVmStateId: 'fc-mmap-4096-e1b2',
    activeEcaRuleHash: 'sha256:9c41e0b8',
    ociImageDigest: 'oci://af-runtime@sha256:4d19f7c2',
  };

  const mainBranch: WorkspaceBranch = {
    id: 'br-main',
    name: 'main',
    parentBranchId: null,
    status: 'active',
    createdAt: '2026-11-29 08:00 UTC',
    provisionMs: 118,
    baseStateGB: 20,
    cowDeltaMB: 0,
    ramAllocatedGiB: 4,
    vcpuCount: 2,
    isolation: 'firecracker',
    gpuProfile: 'h100-1g.10gb',
    engines: ['postgres-18', 'mysql-mariadb', 'clickhouse', 'qdrant', 'duckdb', 'valkey-9.2'],
    manifest: baseManifest,
    checkpoints: [
      {
        id: 'chk-init',
        label: 'Initial Seed Baseline',
        createdAt: '08:00:12 UTC',
        rollbackMs: 1.86,
        deltaMB: 0,
        manifest: baseManifest,
        rowSnapshot: seedRecords,
      },
    ],
    records: seedRecords,
  };

  const mctsManifest: UnifiedBranchManifest = {
    postgresLsn: '0/18A4F680',
    zfsSnapshotId: 'zfs@mcts-rollout-07',
    valkeyCheckpointId: 'vk92-rdb81-a71d',
    deltaFsOverlayLayer: 'deltafs://ovl-7e22f9',
    firecrackerVmStateId: 'fc-mmap-4096-c940',
    activeEcaRuleHash: 'sha256:9c41e0b8',
    ociImageDigest: 'oci://af-runtime@sha256:4d19f7c2',
  };

  const mctsBranch: WorkspaceBranch = {
    id: 'br-mcts-07',
    name: 'mcts-rollout-07',
    parentBranchId: 'br-main',
    status: 'active',
    createdAt: '2026-11-29 08:14 UTC',
    provisionMs: 142,
    baseStateGB: 20,
    cowDeltaMB: 38.4,
    ramAllocatedGiB: 4,
    vcpuCount: 2,
    isolation: 'firecracker',
    gpuProfile: 'rtx6000-1g.24gb',
    engines: ['postgres-18', 'valkey-9.2', 'duckdb', 'qdrant'],
    manifest: mctsManifest,
    checkpoints: [
      {
        id: 'chk-mcts-0',
        label: 'Forked from main @ 0/18A4F200',
        createdAt: '08:14:03 UTC',
        rollbackMs: 1.72,
        deltaMB: 0,
        manifest: baseManifest,
        rowSnapshot: seedRecords,
      },
      {
        id: 'chk-mcts-1',
        label: 'Post-migration schema test',
        createdAt: '08:16:41 UTC',
        rollbackMs: 1.94,
        deltaMB: 38.4,
        manifest: mctsManifest,
        rowSnapshot: [
          ...seedRecords,
          {
            id: 'tx-9046',
            tenant: 'swe-agent-07',
            category: 'agent_step',
            amountUsd: 120.0,
            riskScore: 14,
            status: 'approved',
            updatedBy: 'mcts-rollout-07',
          },
        ],
      },
    ],
    records: [
      ...seedRecords,
      {
        id: 'tx-9046',
        tenant: 'swe-agent-07',
        category: 'agent_step',
        amountUsd: 120.0,
        riskScore: 14,
        status: 'approved',
        updatedBy: 'mcts-rollout-07',
      },
    ],
  };

  return {
    id: `ws-${shortHex(name.length * 13 + 7)}`,
    name,
    region,
    claimed,
    claimedEmail: claimed ? 'ops@activefabric.dev' : null,
    ttlHoursRemaining: 72,
    provisionedMs: 380 + (name.length * 29) % 240,
    autoHibernateSec: 60,
    strictRegionResidency: true,
    cmkKeyRef:
      region === 'ca-central-1'
        ? 'arn:aws:kms:ca-central-1:cust:key/activecore-ca-cmk'
        : region === 'eu-central-1'
        ? 'arn:aws:kms:eu-central-1:cust:key/activecore-eu-cmk'
        : region === 'ap-southeast-2'
        ? 'arn:aws:kms:ap-southeast-2:cust:key/activecore-au-cmk'
        : region === 'ap-southeast-1' || region === 'ap-south-1'
        ? `arn:aws:kms:${region}:cust:key/activecore-apac-cmk`
        : region === 'ru-central1'
        ? 'gost:kms:ru-central1:cust:key/activecore-ru-cmk'
        : 'arn:aws:kms:us-east-1:cust:key/activecore-us-cmk',
    planTier: claimed ? 'pro-scale' : 'free-claimable',
    storageSubstrate: 'xfs-reflink-zfs',
    valkeyPolicy: 'valkey-9.2-forkless',
    thpDisabled: true,
    overcommitEnabled: true,
    logSequencerEnabled: true,
    lmCacheRdmaEnabled: true,
    branches: [mainBranch, mctsBranch],
    ecaRules: createDefaultEcaRules(),
  };
}

/**
 * Atomically forks a branch across Layer 1 (Postgres + MySQL/MariaDB + ClickHouse + Qdrant + DuckDB + Valkey + DeltaFS + Firecracker VM)
 * without duplicating base storage blocks.
 */
export function forkWorkspaceBranch(
  parent: WorkspaceBranch,
  newBranchName: string,
  options?: {
    isolation?: IsolationRuntime;
    gpuProfile?: GpuSliceProfile;
    substrate?: StorageSubstrate;
    engines?: DbEngine[];
  }
): WorkspaceBranch {
  const cleanName = newBranchName.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-') || 'branch-new';
  const seed = cleanName.length * 31 + parent.checkpoints.length * 17 + parent.records.length * 7;
  const substrate = options?.substrate ?? 'xfs-reflink-zfs';
  const provisionMs = substrate === 'xfs-reflink-zfs' ? 112 + (seed % 78) : 940 + (seed % 140);

  const newManifest: UnifiedBranchManifest = {
    postgresLsn: `0/18A5${shortHex(seed).slice(0, 4).toUpperCase()}`,
    zfsSnapshotId: `zfs@${cleanName}-0001`,
    valkeyCheckpointId: `vk92-rdb81-${shortHex(seed + 1).slice(0, 4)}`,
    deltaFsOverlayLayer: `deltafs://ovl-${shortHex(seed + 2).slice(0, 6)}`,
    firecrackerVmStateId: `fc-mmap-4096-${shortHex(seed + 3).slice(0, 4)}`,
    activeEcaRuleHash: parent.manifest.activeEcaRuleHash,
    ociImageDigest: parent.manifest.ociImageDigest,
  };

  const clonedRecords = parent.records.map((r) => ({ ...r }));
  const selectedEngines: DbEngine[] =
    options?.engines && options.engines.length > 0 ? [...options.engines] : [...parent.engines];

  return {
    id: `br-${shortHex(seed + 9).slice(0, 6)}`,
    name: cleanName,
    parentBranchId: parent.id,
    status: 'active',
    createdAt: 'Just now',
    provisionMs,
    baseStateGB: parent.baseStateGB,
    cowDeltaMB: 0.4,
    ramAllocatedGiB: parent.ramAllocatedGiB,
    vcpuCount: parent.vcpuCount,
    isolation: options?.isolation ?? parent.isolation,
    gpuProfile: options?.gpuProfile ?? parent.gpuProfile,
    engines: selectedEngines,
    manifest: newManifest,
    checkpoints: [
      {
        id: `chk-${shortHex(seed + 4).slice(0, 6)}`,
        label: `Forked from ${parent.name} @ ${parent.manifest.postgresLsn}`,
        createdAt: 'Just now',
        rollbackMs: 1.84,
        deltaMB: 0.4,
        manifest: newManifest,
        rowSnapshot: clonedRecords,
      },
    ],
    records: clonedRecords,
  };
}

/**
 * Rolls back a branch's coupled state (records + manifest) to a prior DeltaFS/CoW checkpoint in O(1).
 */
export function rollbackBranchToCheckpoint(
  branch: WorkspaceBranch,
  checkpointId: string
): WorkspaceBranch {
  const idx = branch.checkpoints.findIndex((c) => c.id === checkpointId);
  if (idx === -1) return branch;
  const target = branch.checkpoints[idx];

  return {
    ...branch,
    cowDeltaMB: target.deltaMB,
    manifest: { ...target.manifest },
    records: target.rowSnapshot.map((r) => ({ ...r })),
    checkpoints: branch.checkpoints.slice(0, idx + 1),
  };
}

/**
 * Executes an Active SQL statement or workload preset in-situ against the active branch,
 * firing Starburst ECA transition-table triggers and returning workspace.explain_placement().
 */
export function executeActiveSql(
  query: string,
  records: ActiveRecord[],
  rules: EcaRule[],
  gpuProfile: GpuSliceProfile
): SqlExecutionResult {
  const normalized = query.trim();
  const upper = normalized.toUpperCase();
  const nextRecords = records.map((r) => ({ ...r }));
  const nextRules = rules.map((r) => ({ ...r }));
  const ecaEventsFired: SqlExecutionResult['ecaEventsFired'] = [];

  // Detect workload class for v2 Three-Lane Roofline Placement Explain
  if (upper.includes('KMEANS') || upper.includes('CLUSTER') || upper.includes('AGGREGATE_ANALYTICS')) {
    return {
      query: normalized,
      rowsAffected: nextRecords.length,
      returnedRows: nextRecords,
      ecaEventsFired: [],
      placement: {
        plane: 'Plane 3A: In-Situ CPU (Gated AVX-512)',
        compilerStack: 'LLVM/MLIR + Meta Velox AVX-512 (SIMDJSON / Columnar Shuffle)',
        arithmeticIntensity: 48.5,
        branchDivergencePct: 8,
        avx512Gated: true,
        executionLatencyUs: 380,
        avoidedGpuTransferUs: 2450,
        reason:
          'Arithmetic intensity (48.5 FLOP/B) clears the 12.1 FLOP/B DDR5 roofline knee with low branch divergence (8%); ZMM vector dispatch enabled.',
      },
      updatedRecords: nextRecords,
      updatedRules: nextRules,
    };
  }

  if (upper.includes('PREFILL_LONG') || upper.includes('4096') || upper.includes('LLM_SCORE')) {
    const sliceInfo = GPU_SLICE_CATALOG[gpuProfile === 'auto-cpu-only' ? 'h100-1g.10gb' : gpuProfile];
    return {
      query: normalized,
      rowsAffected: nextRecords.length,
      returnedRows: nextRecords,
      ecaEventsFired: [],
      placement: {
        plane: 'Plane 3B-Prefill: Immutable RoCEv2 RDMA + MIG',
        compilerStack: `HAMi + ${sliceInfo.label} + LMCache 256-tok Immutable Version-Gated RDMA (RCPT-1473)`,
        arithmeticIntensity: 164.0,
        branchDivergencePct: 4,
        avx512Gated: false,
        executionLatencyUs: 11800,
        avoidedGpuTransferUs: 0,
        reason:
          'Long-context prompt (>4,096 tokens) exceeds 100 FLOP/B CPU ceiling. Direct immutable RoCEv2 RDMA read cuts prefill ≥30% with 200 µs local fallback & version-gate integrity.',
      },
      updatedRecords: nextRecords,
      updatedRules: nextRules,
    };
  }

  if (upper.includes('DECODE_FAST') || upper.includes('EMBED(') || upper.includes('VECTOR_INFER')) {
    const sliceInfo = GPU_SLICE_CATALOG[gpuProfile === 'auto-cpu-only' ? 'h100-1g.10gb' : gpuProfile];
    return {
      query: normalized,
      rowsAffected: nextRecords.length,
      returnedRows: nextRecords,
      ecaEventsFired: [],
      placement: {
        plane: 'Plane 3B-Decode: Pinned Local HBM + MIG',
        compilerStack: `HAMi + ${sliceInfo.label} · mlockall + thp=never (Zero RDMA Hot Path · RCPT-1465)`,
        arithmeticIntensity: 132.0,
        branchDivergencePct: 3,
        avx512Gated: false,
        executionLatencyUs: 23,
        avoidedGpuTransferUs: 0,
        reason:
          'Latency-critical small-batch decode executes strictly in pinned local HBM + static MIG (23 µs p50, zero RDMA on decode hot path per RCPT-1465).',
      },
      updatedRecords: nextRecords,
      updatedRules: nextRules,
    };
  }

  if (upper.startsWith('INSERT')) {
    // Parse simple numeric amount & risk from query or default realistic high-risk test transaction
    const amountMatch = normalized.match(/amount\s*=\s*([0-9.]+)/i) || normalized.match(/(\d{3,6})/);
    const riskMatch = normalized.match(/risk\s*=\s*(\d{1,3})/i);
    const amountUsd = amountMatch ? parseFloat(amountMatch[1]) : 12400;
    const riskScore = riskMatch ? Math.min(100, parseInt(riskMatch[1], 10)) : 88;

    const newRecord: ActiveRecord = {
      id: `tx-${9047 + nextRecords.length}`,
      tenant: 'active-client',
      category: riskScore >= 70 ? 'risk_signal' : 'order',
      amountUsd,
      riskScore,
      status: 'pending',
      updatedBy: 'active-sql',
    };

    // Evaluate enabled Starburst ECA triggers over inserted transition table
    for (const rule of nextRules) {
      if (!rule.enabled || rule.tableEvent !== 'ON INSERT') continue;
      if (
        rule.id === 'eca-fraud-gate' &&
        (newRecord.riskScore >= (rule.maxRiskThreshold ?? 80) ||
          newRecord.amountUsd >= (rule.maxAmountThreshold ?? 10000))
      ) {
        newRecord.status = 'flagged';
        newRecord.updatedBy = 'eca-fraud-gate';
        rule.triggerCount += 1;
        ecaEventsFired.push({
          ruleName: rule.name,
          transitionTable: 'NEW TABLE AS inserted (1 row)',
          actionTaken: `Flagged ${newRecord.id} ($${amountUsd.toLocaleString()}, risk ${riskScore}) in-transaction`,
          latencyUs: 46,
        });
      } else if (
        rule.id === 'eca-auto-approve' &&
        newRecord.status === 'pending' &&
        newRecord.riskScore < (rule.maxRiskThreshold ?? 35) &&
        newRecord.amountUsd < (rule.maxAmountThreshold ?? 5000)
      ) {
        newRecord.status = 'approved';
        newRecord.updatedBy = 'eca-auto-approve';
        rule.triggerCount += 1;
        ecaEventsFired.push({
          ruleName: rule.name,
          transitionTable: 'NEW TABLE AS inserted (1 row)',
          actionTaken: `Auto-approved ${newRecord.id} in-situ without external microservice hop`,
          latencyUs: 38,
        });
      }
    }

    nextRecords.unshift(newRecord);

    return {
      query: normalized,
      rowsAffected: 1,
      returnedRows: [newRecord],
      ecaEventsFired,
      placement: {
        plane: 'Plane 3A: In-Situ CPU (Scalar / AVX2)',
        compilerStack: 'Postgres 18 Statement Transition Trigger + DuckDB/Velox Vectorized Filter',
        arithmeticIntensity: 1.8,
        branchDivergencePct: 24,
        avx512Gated: false,
        executionLatencyUs: 54,
        avoidedGpuTransferUs: 1850,
        reason:
          'Low-AI transactional mutation (<12.1 FLOP/B knee). Executed in local 4 KB pinned DDR5 with AVX-512 gated OFF to avoid clock throttling.',
      },
      updatedRecords: nextRecords,
      updatedRules: nextRules,
    };
  }

  if (upper.startsWith('UPDATE')) {
    let changed = 0;
    for (const row of nextRecords) {
      if (row.status === 'pending') {
        row.status = 'approved';
        row.updatedBy = 'active-sql-update';
        changed += 1;
      }
    }

    const kvRule = nextRules.find((r) => r.id === 'eca-kv-invalidate' && r.enabled);
    if (kvRule && changed > 0) {
      kvRule.triggerCount += changed;
      ecaEventsFired.push({
        ruleName: kvRule.name,
        transitionTable: `NEW/OLD TABLE (${changed} transitioned row${changed === 1 ? '' : 's'})`,
        actionTaken: 'Published Hyperdata index dirty flag over Vlink lock-free SHM ring',
        latencyUs: 34,
      });
    }

    return {
      query: normalized,
      rowsAffected: changed,
      returnedRows: nextRecords.slice(0, 6),
      ecaEventsFired,
      placement: {
        plane: 'Plane 3A: In-Situ CPU (Scalar / AVX2)',
        compilerStack: 'Postgres 18 Transition Table + Vlink SHM Ring Notification',
        arithmeticIntensity: 2.1,
        branchDivergencePct: 18,
        avx512Gated: false,
        executionLatencyUs: 58,
        avoidedGpuTransferUs: 1620,
        reason:
          'State update and ECA transition check completed inside transaction boundary; AVX-512 gated OFF below roofline knee.',
      },
      updatedRecords: nextRecords,
      updatedRules: nextRules,
    };
  }

  // Default SELECT filter
  const filterFlagged = upper.includes('FLAGGED') || upper.includes('RISK');
  const returned = filterFlagged
    ? nextRecords.filter((r) => r.status === 'flagged' || r.riskScore >= 50)
    : nextRecords;

  return {
    query: normalized,
    rowsAffected: returned.length,
    returnedRows: returned,
    ecaEventsFired: [],
    placement: {
      plane: 'Plane 3A: In-Situ CPU (Scalar / AVX2)',
      compilerStack: 'DuckDB Columnar Row Groups / Meta Velox (opt-in CuPBoP SQL bridge)',
      arithmeticIntensity: 3.4,
      branchDivergencePct: 30,
      avx512Gated: false,
      executionLatencyUs: 52,
      avoidedGpuTransferUs: 1920,
      reason:
        'Relational predicate sits below 12.1 FLOP/B knee; executing locally in host DRAM saves ~1.9 ms PCIe/network transfer overhead versus GPU offload.',
    },
    updatedRecords: nextRecords,
    updatedRules: nextRules,
  };
}

/**
 * Evaluates live Layer 1 + Layer 2 + Layer 3 runtime guardrails and executable contracts.
 */
export function evaluateRuntimeGuardrails(input: RuntimeGuardrailInput): RuntimeGuardrailStatus {
  const allocatableRamCapPct = input.valkeyPolicy === 'valkey-9.2-forkless' ? 80 : 50;

  // Log-sequencer keeps branch overhead <1.05x; forkless keeps CoW spike near 1.04x; fork() approaches 2.0x under pressure
  const rssRatio = input.logSequencerEnabled
    ? 1.04
    : input.valkeyPolicy === 'valkey-9.2-forkless'
    ? 1.06
    : input.thpDisabled
    ? 1.65
    : 1.98;

  const effectiveRssGB = Number((input.activeDatasetGB * rssRatio).toFixed(1));
  const ramUtilizationPct = (effectiveRssGB / Math.max(1, input.hostRamGB)) * 100;

  // Executable contracts from the verified architecture:
  // 1. IF bus_utilization > 76 GB/s THEN reject_new_kernels
  const busGateAction: RuntimeGuardrailStatus['busGateAction'] =
    input.memoryBusUtilGBs > 76 ? 'REJECT_NEW_KERNELS' : 'ACCEPT_KERNELS';

  // 2. IF thp_enabled == true THEN trigger_alert (600+ us stalls)
  const thpAlertActive = !input.thpDisabled;

  // 3. IF memory_node != compute_node THEN trigger_rebalance (>150 us)
  const numaRebalanceNeeded = !input.numaLocalPinned;

  // 4. Write-back buffer saturation >= 85% -> ~10 us fence floor
  const wbFenceTriggered = input.writebackBufferPct >= 85;

  // Tail latency model: <65 us when log-sequencer + 4KB pinned + NUMA local + thp=never
  let tailLatencyUs = 55;
  if (!input.logSequencerEnabled && input.valkeyPolicy === 'unix-fork-cow') {
    tailLatencyUs += 460;
  }
  if (thpAlertActive) {
    tailLatencyUs += 580;
  }
  if (numaRebalanceNeeded) {
    tailLatencyUs += 105;
  }
  if (wbFenceTriggered) {
    tailLatencyUs += 10;
  }

  // Hardware MIG isolation vs Noisy-Neighbor Time-Slicing (up to 20x tail slowdown)
  const gpuIsolationMode: GpuIsolationMode = input.gpuIsolationMode ?? 'hardware-mig';
  const timeSlicingActive = gpuIsolationMode === 'time-slicing';
  if (timeSlicingActive) {
    tailLatencyUs = Math.round(tailLatencyUs * 18.5);
  }

  // v2 RCPT-1473 Immutable Version-Gated RoCEv2 KV Prefix contracts
  const rdmaLatencyUs = input.rdmaLatencyUs ?? 48;
  const hbmUsagePct = input.hbmUsagePct ?? 72;
  const versionGateMismatch = input.versionGateMismatch ?? false;

  const rdmaPrefixAction: RuntimeGuardrailStatus['rdmaPrefixAction'] = versionGateMismatch
    ? 'ABORT_VERSION_MISMATCH'
    : rdmaLatencyUs > 200
    ? 'LOCAL_RECOMPUTE_FALLBACK'
    : 'IMMUTABLE_RDMA_READ';
  const hbmEvictionActive = hbmUsagePct > 90;

  // LMCache 256-token chunking scales Valkey RDMA KV-cache from 0.3 GB/s to 10.0 GB/s
  const kvCacheThroughputGBs =
    !input.lmCacheRdmaEnabled || rdmaPrefixAction !== 'IMMUTABLE_RDMA_READ' ? 0.3 : 10.0;

  // Normalized DCGM_FI_PROF_SM_ACTIVE capped strictly to [0, 100] per MIG Compute Instance UUID
  const normalizedSmActivePct = Math.max(0, Math.min(100, Number(input.trueSmActivePct.toFixed(1))));

  const contracts: RuntimeGuardrailStatus['contracts'] = [
    {
      id: 'C-BUS-76',
      auditRef: 'RCPT-1449',
      rule: 'IF bus_utilization > 76 GB/s THEN reject_new_kernels',
      passed: busGateAction === 'ACCEPT_KERNELS',
      measured: `${input.memoryBusUtilGBs} GB/s (${busGateAction})`,
    },
    {
      id: 'C-THP-NEVER',
      auditRef: 'RCPT-1454',
      rule: 'IF thp_enabled == true THEN trigger_alert (4 KB pinning)',
      passed: !thpAlertActive,
      measured: thpAlertActive ? 'THP ON (512× risk / >600 µs)' : 'thp=never · 4 KB pinned',
    },
    {
      id: 'C-NUMA-LOCAL',
      auditRef: 'RCPT-1458',
      rule: 'IF memory_node != compute_node THEN trigger_rebalance',
      passed: !numaRebalanceNeeded,
      measured: numaRebalanceNeeded ? 'Cross-socket (>150 µs)' : 'NUMA-local (<65 µs)',
    },
    {
      id: 'C-WB-85',
      auditRef: 'RCPT-1467',
      rule: 'IF writeback_buffer >= 85% THEN pin dirty deltas to DDR5',
      passed: !wbFenceTriggered,
      measured: `${input.writebackBufferPct}% (${wbFenceTriggered ? '~10 µs fence' : 'nominal'})`,
    },
    {
      id: 'C-RAM-CAP',
      auditRef: 'RCPT-1446',
      rule: `Working set must stay within ${allocatableRamCapPct}% host DRAM ceiling`,
      passed: ramUtilizationPct <= 90 && input.activeDatasetGB <= (input.hostRamGB * allocatableRamCapPct) / 100,
      measured: `${effectiveRssGB} / ${input.hostRamGB} GB (${ramUtilizationPct.toFixed(0)}%)`,
    },
    {
      id: 'C-MIG-ISO',
      auditRef: 'RCPT-1465',
      rule: 'Hardware MIG isolation required (avoid noisy-neighbor 20× time-slicing penalty)',
      passed: !timeSlicingActive,
      measured: timeSlicingActive
        ? `TIME-SLICING (18.5× tail: ${tailLatencyUs} µs)`
        : `Hardware MIG · ${input.migSlicesActive} slices isolated`,
    },
    {
      id: 'C-RDMA-200',
      auditRef: 'RCPT-1473',
      rule: 'IF rdma_latency > 200 µs THEN use_local_compute(); IF mismatch THEN abort_render()',
      passed: rdmaPrefixAction === 'IMMUTABLE_RDMA_READ',
      measured:
        rdmaPrefixAction === 'ABORT_VERSION_MISMATCH'
          ? 'VERSION MISMATCH (ABORTED)'
          : rdmaPrefixAction === 'LOCAL_RECOMPUTE_FALLBACK'
          ? `${rdmaLatencyUs} µs (LOCAL FALLBACK)`
          : `${rdmaLatencyUs} µs · Immutable v-gate OK`,
    },
    {
      id: 'C-HBM-90',
      auditRef: 'RCPT-1473',
      rule: 'IF hbm_usage > 90% THEN evict_lru_prefix() (prevent 95% OOM)',
      passed: !hbmEvictionActive,
      measured: `${hbmUsagePct}% HBM (${hbmEvictionActive ? 'LRU EVICTING' : 'pinned headroom'})`,
    },
  ];

  const failedCount = contracts.filter((c) => !c.passed).length;
  const overallHealth: RuntimeGuardrailStatus['overallHealth'] =
    failedCount >= 2 || thpAlertActive || versionGateMismatch || timeSlicingActive || ramUtilizationPct > 95
      ? 'critical'
      : failedCount === 1
      ? 'warning'
      : 'nominal';

  return {
    allocatableRamCapPct,
    effectiveRssGB,
    rssRatio,
    tailLatencyUs,
    kvCacheThroughputGBs,
    busGateAction,
    rdmaPrefixAction,
    hbmEvictionActive,
    wbFenceTriggered,
    numaRebalanceNeeded,
    thpAlertActive,
    normalizedSmActivePct,
    overallHealth,
    contracts,
  };
}

/**
 * Computes late-2026 published rate-card monthly TCO comparison across both commercial wedges.
 */
export function calculateMonthlyTcoComparison(input: TcoComparisonInput): CompetitorCostRow[] {
  if (input.wedge === 'agent_sandboxes') {
    const days = 30;
    const sandboxHours = input.dailyAgents * input.activeHoursPerAgentDay * days; // 30,000 hrs at default 1,000 agents * 1h * 30d
    const dbCuHours = sandboxHours * 0.5; // 15,000 CU-hr at 0.5 CU avg
    const gpuHours = (input.dailyAgents * input.gpuBurstMinutesPerAgentDay * days) / 60; // 2,500 GPU-hrs at 5m/day
    const storageGB = input.cowStorageGB; // 520 GB default
    const regionMult = input.euNarrowRegionPinned ? 1.75 : 1.0;

    // Active Fabric Unified 3-Layer Stack: $0.104/hr (2vCPU/4GiB incl local DB), $0.15/GB CoW, $0.65/hr H100 1g.10gb MIG, 0% region tax
    const afDb = storageGB * 0.15;
    const afCpu = sandboxHours * 0.104;
    const afGpu = gpuHours * 0.65;
    const afTotal = afDb + afCpu + afGpu;

    // 1. Neon Launch ($0.106/CU-hr + $0.35/GB) + Modal Sandbox ($0.238/hr * regionMult + $250 Team) + Modal H100 ($3.95/hr + 2vCPU/4GiB sidecar -> ~$4.061/hr * regionMult)
    const neonLaunchDb = dbCuHours * 0.106 + storageGB * 0.35;
    const modalSandboxCpu = sandboxHours * 0.238 * regionMult + 250;
    const modalGpu = gpuHours * 4.061 * regionMult;
    const neonModalTotal = neonLaunchDb + modalSandboxCpu + modalGpu;

    // 2. Neon Scale ($0.222/CU-hr + $0.35/GB) + E2B Pro ($0.1656/hr + $150 Pro + $500 >100 conc) + Modal H100
    const neonScaleDb = dbCuHours * 0.222 + storageGB * 0.35;
    const e2bCpu = sandboxHours * 0.1656 + 650;
    const neonE2bModalTotal = neonScaleDb + e2bCpu + modalGpu;

    // 3. Neon Scale + E2B Pro + Runpod Serverless H100 ($4.67/hr avg incl cold-start loading)
    const runpodGpu = gpuHours * 4.67;
    const neonE2bRunpodTotal = neonScaleDb + e2bCpu + runpodGpu;

    const toRow = (
      id: string,
      name: string,
      isActiveFabric: boolean,
      db: number,
      cpu: number,
      gpu: number,
      notes: string
    ): CompetitorCostRow => {
      const total = db + cpu + gpu;
      const savingsPct = isActiveFabric ? 0 : ((total - afTotal) / Math.max(1, total)) * 100;
      return {
        id,
        name,
        isActiveFabric,
        dbAndStorageUsd: Number(db.toFixed(2)),
        cpuSandboxUsd: Number(cpu.toFixed(2)),
        gpuComputeUsd: Number(gpu.toFixed(2)),
        totalMonthlyUsd: Number(total.toFixed(2)),
        savingsVsActiveFabricPct: Number(savingsPct.toFixed(1)),
        notes,
      };
    };

    return [
      toRow(
        'active-fabric',
        'Active Fabric Unified 3-Layer Stack',
        true,
        afDb,
        afCpu,
        afGpu,
        '0% region surcharge · 0% sandbox multiplier · local DB included · $0.65/hr 1g.10gb MIG'
      ),
      toRow(
        'neon-modal',
        `Neon Launch + Modal Sandbox + Modal H100${input.euNarrowRegionPinned ? ' (EU 1.75×)' : ''}`,
        false,
        neonLaunchDb,
        modalSandboxCpu,
        modalGpu,
        '3× non-preemptible sandbox rate + separate Neon CU meter + whole-card H100 billing'
      ),
      toRow(
        'neon-e2b-modal',
        `Neon Scale + E2B Pro + Modal H100${input.euNarrowRegionPinned ? ' (EU 1.75×)' : ''}`,
        false,
        neonScaleDb,
        e2bCpu,
        modalGpu,
        'Private UFFDIO_COPY restore + $650 E2B concurrency fees + whole-card H100 bursts'
      ),
      toRow(
        'neon-e2b-runpod',
        'Neon Scale + E2B Pro + Runpod Serverless H100',
        false,
        neonScaleDb,
        e2bCpu,
        runpodGpu,
        'Billed cold-start model loads + $10/worker parked balance + separate DB plane'
      ),
    ];
  }

  // Wedge 2: Real-Time Inference + Active Transactional State (730 hrs/mo)
  const hrsPerMonth = 730;
  const reqScale = Math.max(0.2, input.monthlyRequestsMillions / 50);
  const incumbentGpus = Math.max(1, Math.round(input.incumbentH100Count));
  const packedGpus = Math.max(1, Math.ceil(incumbentGpus / 4));

  // Active Fabric: 75% absorbed in-situ on EPYC (20 vCPU / 64 GiB @ $0.032/$0.010 per hr) + packed H100 @ $3.35/hr + CoW deltas
  const afDb = 300 * reqScale;
  const afCpu = (20 * 0.032 + 64 * 0.01) * hrsPerMonth * reqScale; // $934.40 at 50M req
  const afGpu = packedGpus * hrsPerMonth * 3.35; // $2,445.50 for 1× packed H100
  const afTotal = afDb + afCpu + afGpu;

  // Databricks Lakebase + Baseten (always-on H100 @ $6.50/hr)
  const lakebaseDb = 1500 * reqScale;
  const basetenGpu = incumbentGpus * hrsPerMonth * 6.5;
  const lakebaseBasetenTotal = lakebaseDb + basetenGpu;

  // Neon Scale + Runpod Secure SXM ($3.99/hr)
  const neonDb = 1500 * reqScale;
  const runpodGpu = incumbentGpus * hrsPerMonth * 3.99;
  const neonRunpodTotal = neonDb + runpodGpu;

  const toRow = (
    id: string,
    name: string,
    isActiveFabric: boolean,
    db: number,
    cpu: number,
    gpu: number,
    notes: string
  ): CompetitorCostRow => {
    const total = db + cpu + gpu;
    const savingsPct = isActiveFabric ? 0 : ((total - afTotal) / Math.max(1, total)) * 100;
    return {
      id,
      name,
      isActiveFabric,
      dbAndStorageUsd: Number(db.toFixed(2)),
      cpuSandboxUsd: Number(cpu.toFixed(2)),
      gpuComputeUsd: Number(gpu.toFixed(2)),
      totalMonthlyUsd: Number(total.toFixed(2)),
      savingsVsActiveFabricPct: Number(savingsPct.toFixed(1)),
      notes,
    };
  };

  return [
    toRow(
      'active-fabric-w2',
      `Active Fabric Unified Stack (In-Situ EPYC + ${packedGpus}× Packed H100)`,
      true,
      afDb,
      afCpu,
      afGpu,
      'In-situ ECA & DuckDB/Velox SQL absorb 75% of routine traffic locally before MIG/Tally GPU burst'
    ),
    toRow(
      'lakebase-baseten',
      `Databricks Lakebase + Baseten (${incumbentGpus}× H100 Always-On)`,
      false,
      lakebaseDb,
      0,
      basetenGpu,
      'Separate lakehouse sync + $6.50/hr dedicated H100 fleet running at ~15%–40% true SM occupancy'
    ),
    toRow(
      'neon-runpod',
      `Neon Scale + Runpod Secure SXM (${incumbentGpus}× H100 Always-On)`,
      false,
      neonDb,
      0,
      runpodGpu,
      'External Postgres round-trips + $3.99/hr SXM fleet without in-situ relational filtering'
    ),
  ];
}

export interface PrefillRdmaMetrics {
  promptTokens: number;
  qualifiesForRdma: boolean;
  localRecomputeMs: number;
  effectivePrefillMs: number;
  speedupPct: number;
  route: 'IMMUTABLE_RDMA_PREFIX' | 'LOCAL_HBM_DIRECT' | 'LOCAL_RECOMPUTE_FALLBACK' | 'ABORT_VERSION_MISMATCH';
  note: string;
}

/**
 * Evaluates RCPT-1473 immutable version-gated RoCEv2 KV-prefix offloading for prompts >4,096 tokens.
 */
export function evaluatePrefillRdmaMetrics(
  promptTokens: number,
  rdmaLatencyUs: number,
  lmCacheRdmaEnabled: boolean,
  versionGateMismatch: boolean
): PrefillRdmaMetrics {
  const tokens = Math.max(256, Math.round(promptTokens));
  const localRecomputeMs = Number((tokens * 0.0048).toFixed(1));
  const qualifiesForRdma = tokens > 4096;

  if (versionGateMismatch) {
    return {
      promptTokens: tokens,
      qualifiesForRdma,
      localRecomputeMs,
      effectivePrefillMs: 0,
      speedupPct: 0,
      route: 'ABORT_VERSION_MISMATCH',
      note: 'Version-gate mismatch detected: render aborted fail-closed (0% stale token error rate).',
    };
  }

  if (!qualifiesForRdma || !lmCacheRdmaEnabled) {
    return {
      promptTokens: tokens,
      qualifiesForRdma,
      localRecomputeMs,
      effectivePrefillMs: localRecomputeMs,
      speedupPct: 0,
      route: 'LOCAL_HBM_DIRECT',
      note: qualifiesForRdma
        ? 'LMCache RoCEv2 disabled: running local HBM prefill.'
        : 'Prompt <=4,096 tokens: stays on pinned local HBM + MIG (zero RDMA hot-path overhead).',
    };
  }

  if (rdmaLatencyUs > 200) {
    return {
      promptTokens: tokens,
      qualifiesForRdma: true,
      localRecomputeMs,
      effectivePrefillMs: localRecomputeMs,
      speedupPct: 0,
      route: 'LOCAL_RECOMPUTE_FALLBACK',
      note: `RDMA latency (${rdmaLatencyUs} µs) exceeded 200 µs RCPT-1473 ceiling: auto-switched to local compute.`,
    };
  }

  // Immutable 256-token RoCEv2 prefix read cuts prefill by 36%–44% (>=30% guarantee)
  const reductionFactor = tokens >= 16384 ? 0.58 : 0.64;
  const effectivePrefillMs = Number((localRecomputeMs * reductionFactor + rdmaLatencyUs / 1000).toFixed(1));
  const speedupPct = Number((((localRecomputeMs - effectivePrefillMs) / localRecomputeMs) * 100).toFixed(1));

  return {
    promptTokens: tokens,
    qualifiesForRdma: true,
    localRecomputeMs,
    effectivePrefillMs,
    speedupPct,
    route: 'IMMUTABLE_RDMA_PREFIX',
    note: `LMCache 256-tok immutable RoCEv2 prefix hit (${rdmaLatencyUs} µs): ${speedupPct}% prefill speedup.`,
  };
}

export interface PortableOciArtifact {
  fnName: string;
  imageRef: string;
  digest: string;
  targetK8sManifest: string;
  noDockerfileRequired: true;
  zeroVendorLockIn: true;
}

/**
 * Compiles a Python @active.fn(state="branch", accelerator="auto") decorator directly into
 * a portable OCI container image + standard Kubernetes manifest with zero proprietary lock-in.
 */
export function compilePortableOciBundle(params: {
  fnName: string;
  branchName: string;
  region: ActiveWorkspace['region'];
  gpuProfile: GpuSliceProfile;
}): PortableOciArtifact {
  const cleanFn = params.fnName.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-') || 'agent-rollout';
  const seed = cleanFn.length * 41 + params.branchName.length * 19 + params.region.length * 7;
  const digest = `sha256:${shortHex(seed)}${shortHex(seed + 11)}${shortHex(seed + 23)}`;
  const imageRef = `ghcr.io/veklom-portable/${cleanFn}:${params.branchName}`;
  const migResource =
    params.gpuProfile === 'auto-cpu-only'
      ? 'cpu: "2"\n            memory: "4Gi"'
      : `nvidia.com/mig-${params.gpuProfile.split('-')[1] ?? '1g.10gb'}: "1"`;

  const targetK8sManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${cleanFn}
  labels:
    veklom.io/branch: ${params.branchName}
    veklom.io/region: ${params.region}
    veklom.io/lock-in: "none"
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: ${cleanFn}
          image: ${imageRef}@${digest.slice(0, 19)}
          env:
            - name: ACTIVE_STATE_BRANCH
              value: "${params.branchName}"
            - name: THP_POLICY
              value: "never"
          resources:
            limits:
              ${migResource}`;

  return {
    fnName: cleanFn,
    imageRef,
    digest,
    targetK8sManifest,
    noDockerfileRequired: true,
    zeroVendorLockIn: true,
  };
}

export interface PythonFnPreset {
  id: 'rl-rollout' | 'untrusted-sandbox' | 'long-context-rag';
  fnName: string;
  label: string;
  code: string;
  backingSql: string;
  promptTokens: number;
  billedSeconds: number;
}

export const PYTHON_ACTIVE_FN_PRESETS: PythonFnPreset[] = [
  {
    id: 'rl-rollout',
    fnName: 'rl_rollout_step',
    label: 'RL Rollout (L1 CoW + ECA)',
    code: `@active.fn(state="branch", accelerator="auto")
def rl_rollout_step(tenant: str = "acme-pay", amount: float = 16500, risk: int = 92):
    # Executes inside Firecracker + Postgres 18 / Valkey 9.2 CoW branch (no Dockerfile)
    return active.exec_active_sql(
        f"INSERT INTO active_state (tenant, amount = {amount}, risk = {risk}) VALUES ('{tenant}', {amount}, {risk});"
    )`,
    backingSql: "INSERT INTO active_state (tenant, amount = 16500, risk = 92) VALUES ('acme-pay', 16500, 92);",
    promptTokens: 512,
    billedSeconds: 0.4,
  },
  {
    id: 'untrusted-sandbox',
    fnName: 'eval_untrusted_code',
    label: 'Untrusted Sandbox (L1 AVX-512)',
    code: `@active.fn(state="branch", accelerator="auto", egress_allowlist=["pypi.org"])
def eval_untrusted_code():
    # Runs inside KVM Firecracker + host egress proxy (0 secrets in guest RAM)
    return active.exec_active_sql(
        "SELECT tenant, KMEANS(amount_usd, risk_score, 4) FROM active_state GROUP BY tenant;"
    )`,
    backingSql: 'SELECT tenant, KMEANS(amount_usd, risk_score, 4) FROM active_state GROUP BY tenant;',
    promptTokens: 1024,
    billedSeconds: 0.6,
  },
  {
    id: 'long-context-rag',
    fnName: 'prefill_long_rag',
    label: '8,192-Tok Prefill (L2→L3 MIG)',
    code: `@active.fn(state="branch", accelerator="mig:h100-1g.10gb")
def prefill_long_rag(prompt_tokens: int = 8192):
    # Hits LMCache immutable version-gated RoCEv2 prefix (>4,096 tok -> >=30% faster)
    return active.exec_active_sql(
        f"SELECT id, PREFILL_LONG(tenant, {prompt_tokens}, 'qwen-14b-fp8') FROM active_state WHERE risk_score >= 50;"
    )`,
    backingSql: "SELECT id, PREFILL_LONG(tenant, 8192, 'qwen-14b-fp8') FROM active_state WHERE risk_score >= 50;",
    promptTokens: 8192,
    billedSeconds: 1.2,
  },
];

export function computePerSecondRunCostUsd(
  billedSeconds: number,
  gpuProfile: GpuSliceProfile,
  usedGpuPlane: boolean
): number {
  const cpuHourly = 0.104; // 2 vCPU / 4 GiB unified sandbox + local DB
  const gpuHourly = usedGpuPlane ? GPU_SLICE_CATALOG[gpuProfile].hourlyRateUsd : 0;
  const totalUsd = ((cpuHourly + gpuHourly) / 3600) * Math.max(0.1, billedSeconds);
  return Number(totalUsd.toFixed(6));
}

export interface HardwareNodeMarginRow {
  id: string;
  tier: string;
  capexUsd: number;
  monthlyCostUsd: number;
  monthlyRevUsd: number;
  grossMarginPct: number;
  negativeAtUtil: boolean;
}

export interface PodFleetEconomicsSummary {
  fleetUtilizationPct: number;
  byocMixPct: number;
  podCapexUsd: number;
  podMonthlyCostUsd: number;
  podMonthlyRevUsd: number;
  managedGrossMarginPct: number;
  blendedGrossMarginPct: number;
  cashPaybackMonths: number;
  nodes: HardwareNodeMarginRow[];
}

/**
 * Computes late-2026 Hardware BOM & Fleet Utilization Gross Margins (Section 7 MVP Spec),
 * proving why GPU-only clouds go negative below ~55% utilization while an EPYC-anchored 3-Layer Pod stays profitable.
 */
export function calculatePodFleetEconomics(
  fleetUtilizationPct: number,
  byocMixPct = 25
): PodFleetEconomicsSummary {
  const util = Math.max(0.3, Math.min(0.95, fleetUtilizationPct / 100));
  const byoc = Math.max(0, Math.min(0.6, byocMixPct / 100));

  // Calibrated to exact Section 7 late-2026 baselines:
  // EPYC 9965: $2,885/mo cost; 100% util rev = $22,986/mo -> at 65% = $14,941/node (80.7% GM), 4 nodes = $59,764/mo
  const epycRev100 = 22986;
  const epycCost = 2885;
  const epycRev = epycRev100 * util;

  // 8x RTX PRO 6000 (32x 1g.24gb @ $0.68/hr * 730h = $15,885/mo @ 100%; at 50% = $7,942 vs $8,867 -> -11.6% GM)
  const rtxRev100 = 15885;
  const rtxCost = 8867;
  const rtxRev = rtxRev100 * util;

  // 8x H100 SXM5 MIG (56x 1g.10gb @ $0.65/hr * 730h = $26,572/mo @ 100%; at 70% = $18,600/mo)
  const h100MigRev100 = 26572;
  const h100Cost = 9925;
  const h100MigRev = h100MigRev100 * util;

  // 8x H100 Full Burst ($3.35/hr * 8 * 730h = $19,564/mo @ 100%; at 50% = $9,782 vs $9,925 -> -1.5% GM)
  const h100FullRev100 = 19564;
  const h100FullRev = h100FullRev100 * util;

  // 8x B200 SXM6 MIG (56x 1g.23gb @ $1.15/hr * 730h = $47,012/mo @ 100%)
  const b200Rev100 = 47012;
  const b200Cost = 16020;
  const b200Rev = b200Rev100 * util;

  const mkRow = (id: string, tier: string, capexUsd: number, cost: number, rev: number): HardwareNodeMarginRow => {
    const gm = ((rev - cost) / Math.max(1, rev)) * 100;
    return {
      id,
      tier,
      capexUsd,
      monthlyCostUsd: cost,
      monthlyRevUsd: Math.round(rev),
      grossMarginPct: Number(gm.toFixed(1)),
      negativeAtUtil: gm < 0,
    };
  };

  const nodes: HardwareNodeMarginRow[] = [
    mkRow('epyc', '2S AMD EPYC 9965 (384C · 1.5 TB DDR5)', 79740, epycCost, epycRev),
    mkRow('rtx6000', '8× RTX PRO 6000 MIG (32× 1g.24gb)', 222000, rtxCost, rtxRev),
    mkRow('h100-mig', '8× H100 SXM5 MIG (56× 1g.10gb)', 285000, h100Cost, h100MigRev),
    mkRow('h100-full', '8× H100 SXM5 Full Burst ($3.35/hr)', 285000, h100Cost, h100FullRev),
    mkRow('b200-mig', '8× B200 SXM6 MIG (56× 1g.23gb)', 500000, b200Cost, b200Rev),
  ];

  // Reference 3-Layer Pod: 4x EPYC 9965 + 8x RTX 6000 + 8x H100 MIG + $18,000 CoW storage rev (scaled with util/0.7)
  const podCapexUsd = 825960;
  const podMonthlyCostUsd = 30332;
  const cpuUtilRef = Math.min(0.95, util * (65 / 70));
  const cowStorageRev = 18000 * (util / 0.7);
  const podMonthlyRevUsd = Math.round(4 * epycRev100 * cpuUtilRef + rtxRev + h100MigRev + cowStorageRev);
  const managedGrossMarginPct = Number((((podMonthlyRevUsd - podMonthlyCostUsd) / Math.max(1, podMonthlyRevUsd)) * 100).toFixed(1));
  const blendedGrossMarginPct = Number((managedGrossMarginPct * (1 - byoc) + 88.0 * byoc).toFixed(1));

  // Cash contribution before $20,965/mo hardware amortization
  const cashContribution = Math.max(1000, podMonthlyRevUsd - podMonthlyCostUsd + 20965);
  const cashPaybackMonths = Number((podCapexUsd / cashContribution).toFixed(1));

  return {
    fleetUtilizationPct: Math.round(util * 100),
    byocMixPct: Math.round(byoc * 100),
    podCapexUsd,
    podMonthlyCostUsd,
    podMonthlyRevUsd,
    managedGrossMarginPct,
    blendedGrossMarginPct,
    cashPaybackMonths,
    nodes,
  };
}


