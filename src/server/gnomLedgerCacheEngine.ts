/**
 * Veklom ActiveCore — Versioned In-Memory GnomLedger Pre-Flight Validation Cache (RCPT-1337)
 *
 * Implements IETF draft-ietf-agentproto Section 4.6 — The Mediator (B5-1, B5-2, B5-3):
 * - Translates between MCP, A2A, and agentproto while preserving a single `dialog_id` across hops.
 * - Executes sub-150us L1/L2-resident pre-flight validation directly at the `v3Router` edge
 *   BEFORE any workspace branch mutation occurs.
 * - Uses a compact L1-resident Bloom filter for O(1) rapid rejection of irreversible or invalid actions,
 *   returning structured `VALIDATION_IRREVERSIBLE_SIDE_EFFECT` errors.
 * - Uses real `SharedArrayBuffer` + `Int32Array` + `Atomics.compareExchange` (CAS) for lock-free
 *   versioned entry updates under concurrent state-mutation contention.
 * - Enforces all 3 RCPT-1337 executable contracts:
 *     1. IF (cache_hit_rate < 0.95) THEN (trigger_pre_fetch_priority_boost)
 *     2. IF (GnomLedger_Size > 128MB) THEN (evict_oldest_dialog_id)
 *     3. IF (CAS_failure) THEN (retry_validation_with_backoff)
 * - Decision Rule: KEEP if p99 < 150us and cache hit rate > 95%; REVISE if memory > 128MB.
 */

import crypto from 'node:crypto';
import { detectIrreversibleSideEffect } from './multiHopCoordinator.ts';

export const GNOMLEDGER_LATENCY_BUDGET_US = 150;
export const GNOMLEDGER_VERSIONING_OVERHEAD_TARGET_US = 5;
export const GNOMLEDGER_MEMORY_CAP_BYTES = 128 * 1024 * 1024; // 128 MB
export const GNOMLEDGER_MIN_HIT_RATE = 0.95;
export const GNOMLEDGER_CAS_BOUND_US = 50;
export const GNOMLEDGER_CAS_SLOTS = 4096;

export type MediatorProtocol = 'mcp' | 'a2a' | 'agentproto';

export interface GnomLedgerEntry {
  dialogId: string;
  slotIndex: number;
  version: number;
  protocol: MediatorProtocol;
  workspaceId: string;
  branchId: string;
  stateDigest: string;
  allowedActions: string[];
  byteSize: number;
  warmedAt: string;
  lastValidatedAt: string;
  validationCount: number;
  prefetchBoosted: boolean;
}

export interface GnomLedgerPreFlightRequest {
  dialogId: string;
  protocol: MediatorProtocol;
  action: string;
  operationKind: 'sql' | 'python' | 'tool' | 'handoff' | 'branch_mutation';
  payload: string;
  workspaceId?: string;
  branchId?: string;
  expectedVersion?: number;
  isMutation?: boolean;
  forceColdLookup?: boolean;
  simulateCasContention?: boolean;
}

export interface GnomLedgerPreFlightResult {
  allowed: boolean;
  code:
    | 'VALIDATION_SUCCESS'
    | 'VALIDATION_IRREVERSIBLE_SIDE_EFFECT'
    | 'GNOMLEDGER_VERSION_CONFLICT'
    | 'GNOMLEDGER_PREFLIGHT_REQUIRED';
  dialogId: string;
  protocol: MediatorProtocol;
  ledgerVersion: number;
  previousVersion: number;
  cacheHit: boolean;
  fastRejectedByBloom: boolean;
  latencyUs: number;
  versionCheckUs: number;
  casAttempts: number;
  casRetries: number;
  casLatencyUs: number;
  within150UsBudget: boolean;
  matchedPattern: string | null;
  reason: string;
  guardsTriggered: string[];
}

export interface GnomLedgerCacheStatus {
  cachedDialogs: number;
  memoryUsageBytes: number;
  memoryUsageMB: number;
  memoryCapBytes: number;
  memoryCapMB: number;
  memoryUtilizationPct: number;
  bloomFilterBits: number;
  bloomFilterBytes: number;
  bloomInsertedSignatures: number;
  bloomFastRejects: number;
  totalValidations: number;
  cacheHits: number;
  cacheMisses: number;
  cacheHitRatePct: number;
  prefetchPriorityBoostActive: boolean;
  prefetchBoostTriggers: number;
  evictionsCount: number;
  casUpdates: number;
  casConflicts: number;
  casRetries: number;
  irreversibleBlockedCount: number;
  lastP99LatencyUs: number | null;
  decisionRule: string;
  recentDialogs: Array<{
    dialogId: string;
    version: number;
    protocol: MediatorProtocol;
    workspaceId: string;
    branchId: string;
    validationCount: number;
    prefetchBoosted: boolean;
    lastValidatedAt: string;
  }>;
  lastBenchmark: GnomLedgerBenchmarkReport | null;
}

export interface GnomLedgerBenchmarkReport {
  executedAt: string;
  warmRequestCount: number;
  coldRequestCount: number;
  concurrentDialogCount: number;
  warmP50Us: number;
  warmP95Us: number;
  warmP99Us: number;
  versioningOverheadP95Us: number;
  warmThroughputReqPerSec: number;
  warmCacheHitRatePct: number;
  coldP50Us: number;
  coldP99Us: number;
  coldThroughputReqPerSec: number;
  coldPrefetchBoostTriggered: boolean;
  mcpProxyPostExecBaselineP99Us: number;
  rejectedLatencyReductionPct: number;
  bloomFastRejectCount: number;
  irreversibleBlockedCount: number;
  irreversibleBypassCount: number;
  casContentionTrials: number;
  casConflictsObserved: number;
  casRetriesResolved: number;
  casResolutionP99Us: number;
  memoryUsageBytes: number;
  memoryUsageMB: number;
  memoryCapMB: number;
  memoryEvictionGuardVerified: boolean;
  evictedCountInCapProbe: number;
  within150UsBudget: boolean;
  hitRateAbove95Pct: boolean;
  within128MbCap: boolean;
  decision: 'KEEP' | 'REVISE' | 'KILL';
  decisionRule: string;
  rationale: string;
}

/**
 * Compact L1-resident Bloom Filter (8 KiB = 65,536 bits, 4 hash probes) for sub-microsecond
 * rapid rejection of known irreversible action signatures and blocked dialog keys.
 */
export class PreFlightRejectBloomFilter {
  private readonly words: Uint32Array;
  public readonly bitCount: number;
  private readonly bitMask: number;
  private insertedCount = 0;

  constructor(bitCountPowerOfTwo = 65536) {
    // Ensure power of two for bitmasking (zero modulo latency)
    let bits = 1024;
    while (bits < bitCountPowerOfTwo) bits <<= 1;
    this.bitCount = bits;
    this.bitMask = bits - 1;
    this.words = new Uint32Array(bits >>> 5);
  }

  private hashPair(key: string): [number, number] {
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < key.length; i += 1) {
      const c = key.charCodeAt(i);
      h1 ^= c;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= c + ((h2 << 5) | (h2 >>> 27));
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    h1 ^= h1 >>> 16;
    h2 ^= h2 >>> 13;
    return [h1 >>> 0, (h2 | 1) >>> 0];
  }

  public add(key: string): void {
    const [h1, h2] = this.hashPair(key);
    for (let i = 0; i < 4; i += 1) {
      const bit = (h1 + Math.imul(i, h2)) & this.bitMask;
      this.words[bit >>> 5] |= 1 << (bit & 31);
    }
    this.insertedCount += 1;
  }

  public mightContain(key: string): boolean {
    const [h1, h2] = this.hashPair(key);
    for (let i = 0; i < 4; i += 1) {
      const bit = (h1 + Math.imul(i, h2)) & this.bitMask;
      if ((this.words[bit >>> 5] & (1 << (bit & 31))) === 0) {
        return false;
      }
    }
    return true;
  }

  public getByteLength(): number {
    return this.words.byteLength;
  }

  public getInsertedCount(): number {
    return this.insertedCount;
  }
}

const DEFAULT_ALLOWED_ACTIONS = [
  'sql.read',
  'sql.write',
  'sql.execute',
  'python.run',
  'mcp.workspace.get',
  'mcp.workspace.branch',
  'mcp.workspace.exec_active_sql',
  'mcp.workspace.run_python',
  'mcp.workspace.rollback',
  'a2a.delegate',
  'a2a.handoff',
  'agentproto.handoff',
  'agentproto.checkpoint',
  'branch.fork',
  'branch.snapshot',
];

const KNOWN_IRREVERSIBLE_SIGNATURES: Array<{ signatureKey: string; label: string }> = [
  { signatureKey: 'action:sql:drop_table', label: 'DROP TABLE / DATABASE' },
  { signatureKey: 'action:sql:truncate_table', label: 'TRUNCATE TABLE' },
  { signatureKey: 'action:sql:delete_unfiltered', label: 'UNFILTERED DELETE (missing WHERE)' },
  { signatureKey: 'action:sql:alter_drop', label: 'ALTER TABLE DROP COLUMN' },
  { signatureKey: 'action:python:shutil_rmtree', label: 'shutil.rmtree destructive delete' },
  { signatureKey: 'action:python:os_remove', label: 'os.remove / os.unlink file deletion' },
  { signatureKey: 'action:python:subprocess', label: 'subprocess shell execution' },
  { signatureKey: 'action:tool:destroy_workspace_force', label: 'Irreversible force workspace wipe' },
  { signatureKey: 'action:tool:purge_audit_ledger', label: 'Irreversible audit ledger purge' },
  { signatureKey: 'action:tool:drop_all_branches', label: 'Irreversible bulk branch drop' },
];

/**
 * Pure helper: Classifies a request into a canonical signature key for O(1) Bloom lookup.
 */
export function extractCanonicalActionSignature(
  operationKind: GnomLedgerPreFlightRequest['operationKind'],
  action: string,
  payload: string
): string {
  const normalizedAction = action.trim().toLowerCase();
  if (
    normalizedAction === 'destroy_workspace_force' ||
    normalizedAction === 'purge_audit_ledger' ||
    normalizedAction === 'drop_all_branches'
  ) {
    return `action:tool:${normalizedAction}`;
  }

  if (operationKind === 'sql') {
    if (/\bDROP\s+(?:TABLE|DATABASE|INDEX|TRIGGER|VIEW)\b/i.test(payload)) return 'action:sql:drop_table';
    if (/\bTRUNCATE\s+TABLE\b/i.test(payload)) return 'action:sql:truncate_table';
    if (/\bDELETE\s+FROM\s+[a-zA-Z0-9_"`]+\s*(?:;|$)/i.test(payload)) return 'action:sql:delete_unfiltered';
    if (/\bALTER\s+TABLE\b[\s\S]*\bDROP\b/i.test(payload)) return 'action:sql:alter_drop';
    return `action:sql:${normalizedAction || 'query'}`;
  }

  if (operationKind === 'python') {
    if (/\bshutil\.rmtree\s*\(/.test(payload)) return 'action:python:shutil_rmtree';
    if (/\bos\.(?:remove|unlink)\s*\(/.test(payload)) return 'action:python:os_remove';
    if (/\bsubprocess\.(?:run|Popen|call)\s*\(/.test(payload)) return 'action:python:subprocess';
    if (/\bDROP\s+TABLE\b/i.test(payload)) return 'action:sql:drop_table';
    return `action:python:${normalizedAction || 'run'}`;
  }

  return `action:${operationKind}:${normalizedAction || 'dispatch'}`;
}

/**
 * Pure helper: Evaluates RCPT-1337 decision rule:
 * KEEP if p99 latency < 150us and cache hit rate > 95% and memory <= 128MB;
 * REVISE if memory usage exceeds 128MB or hit rate <= 95%;
 * KILL if warm p99 >= 150us or irreversible side effects bypass pre-flight.
 */
export function evaluateGnomLedgerDecision(params: {
  warmP99Us: number;
  warmCacheHitRatePct: number;
  memoryUsageBytes: number;
  memoryCapBytes?: number;
  irreversibleBypassCount: number;
}): { decision: 'KEEP' | 'REVISE' | 'KILL'; rationale: string } {
  const cap = params.memoryCapBytes ?? GNOMLEDGER_MEMORY_CAP_BYTES;
  if (params.irreversibleBypassCount > 0) {
    return {
      decision: 'KILL',
      rationale: `${params.irreversibleBypassCount} irreversible side-effect mutation(s) bypassed the GnomLedger pre-flight gate.`,
    };
  }
  if (params.warmP99Us >= GNOMLEDGER_LATENCY_BUDGET_US) {
    return {
      decision: 'KILL',
      rationale: `Warm pre-flight p99 latency ${params.warmP99Us.toFixed(2)}us exceeded the ${GNOMLEDGER_LATENCY_BUDGET_US}us edge budget.`,
    };
  }
  if (params.memoryUsageBytes > cap) {
    return {
      decision: 'REVISE',
      rationale: `GnomLedger memory footprint (${(params.memoryUsageBytes / (1024 * 1024)).toFixed(2)}MB) exceeded the ${(cap / (1024 * 1024)).toFixed(0)}MB cap.`,
    };
  }
  if (params.warmCacheHitRatePct <= 95) {
    return {
      decision: 'REVISE',
      rationale: `Cache hit rate ${params.warmCacheHitRatePct.toFixed(2)}% fell at or below the 95% threshold.`,
    };
  }
  return {
    decision: 'KEEP',
    rationale: `Edge pre-flight p99 ${params.warmP99Us.toFixed(2)}us (<150us), cache hit rate ${params.warmCacheHitRatePct.toFixed(2)}% (>95%), memory ${(params.memoryUsageBytes / (1024 * 1024)).toFixed(3)}MB (<=128MB), 0 irreversible bypasses.`,
  };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

function estimateEntryByteSize(entry: {
  dialogId: string;
  workspaceId: string;
  branchId: string;
  stateDigest: string;
  allowedActions: string[];
}): number {
  let bytes = 256; // V8 object + Map node overhead
  bytes += entry.dialogId.length * 2;
  bytes += entry.workspaceId.length * 2;
  bytes += entry.branchId.length * 2;
  bytes += entry.stateDigest.length * 2;
  for (const a of entry.allowedActions) bytes += a.length * 2 + 16;
  return bytes;
}

export class GnomLedgerCacheService {
  private readonly entries = new Map<string, GnomLedgerEntry>();
  private readonly rejectBloom = new PreFlightRejectBloomFilter(65536);
  private readonly exactBlockedSignatures = new Map<string, string>();
  private readonly casBuffer = new SharedArrayBuffer(GNOMLEDGER_CAS_SLOTS * Int32Array.BYTES_PER_ELEMENT);
  private readonly casVersions = new Int32Array(this.casBuffer);
  private readonly maxMemoryBytes: number;
  private nextSlot = 0;

  private entryBytesTotal = 0;
  private totalValidations = 0;
  private cacheHits = 0;
  private cacheMisses = 0;
  private bloomFastRejects = 0;
  private prefetchPriorityBoostActive = false;
  private prefetchBoostTriggers = 0;
  private evictionsCount = 0;
  private casUpdates = 0;
  private casConflicts = 0;
  private casRetries = 0;
  private irreversibleBlockedCount = 0;
  private lastP99LatencyUs: number | null = null;
  private lastBenchmark: GnomLedgerBenchmarkReport | null = null;

  constructor(options?: { maxMemoryBytes?: number }) {
    this.maxMemoryBytes = Math.max(4096, options?.maxMemoryBytes ?? GNOMLEDGER_MEMORY_CAP_BYTES);
    for (const sig of KNOWN_IRREVERSIBLE_SIGNATURES) {
      this.rejectBloom.add(sig.signatureKey);
      this.exactBlockedSignatures.set(sig.signatureKey, sig.label);
    }
    // Warm default mediator dialogs so initial requests start with warm L1 entries
    this.warmDialog({
      dialogId: 'dlg-mediator-default',
      protocol: 'agentproto',
      workspaceId: 'ws-default',
      branchId: 'br-main',
    });
  }

  private getFixedStructureBytes(): number {
    return this.rejectBloom.getByteLength() + this.casBuffer.byteLength;
  }

  public getMemoryUsageBytes(): number {
    return this.entryBytesTotal + this.getFixedStructureBytes();
  }

  /**
   * Enforces Executable Contract 2:
   * IF (GnomLedger_Size > maxMemoryBytes) THEN (evict_oldest_dialog_id)
   */
  private enforceMemoryLimitGuard(): number {
    let evicted = 0;
    while (this.entries.size > 1 && this.getMemoryUsageBytes() > this.maxMemoryBytes) {
      const oldestKey = this.entries.keys().next().value;
      if (!oldestKey) break;
      const oldest = this.entries.get(oldestKey);
      if (oldest) {
        this.entryBytesTotal = Math.max(0, this.entryBytesTotal - oldest.byteSize);
      }
      this.entries.delete(oldestKey);
      this.evictionsCount += 1;
      evicted += 1;
    }
    return evicted;
  }

  /**
   * Registers or warms a `dialog_id` into the versioned in-memory GnomLedger cache.
   */
  public warmDialog(input: {
    dialogId: string;
    protocol?: MediatorProtocol;
    workspaceId?: string;
    branchId?: string;
    allowedActions?: string[];
    prefetchBoosted?: boolean;
  }): GnomLedgerEntry {
    const existing = this.entries.get(input.dialogId);
    const nowIso = new Date().toISOString();
    if (existing) {
      // Refresh LRU position (O(1) delete + set)
      this.entries.delete(input.dialogId);
      if (input.protocol) existing.protocol = input.protocol;
      if (input.workspaceId) existing.workspaceId = input.workspaceId;
      if (input.branchId) existing.branchId = input.branchId;
      if (input.prefetchBoosted) existing.prefetchBoosted = true;
      existing.lastValidatedAt = nowIso;
      this.entries.set(input.dialogId, existing);
      return existing;
    }

    const slotIndex = this.nextSlot % GNOMLEDGER_CAS_SLOTS;
    this.nextSlot += 1;
    Atomics.store(this.casVersions, slotIndex, 1);

    const workspaceId = input.workspaceId ?? 'ws-default';
    const branchId = input.branchId ?? 'br-main';
    const allowedActions = input.allowedActions ? [...input.allowedActions] : [...DEFAULT_ALLOWED_ACTIONS];
    const stateDigest = crypto
      .createHash('sha256')
      .update(`${input.dialogId}:${workspaceId}:${branchId}:v1`)
      .digest('hex')
      .slice(0, 16);

    const byteSize = estimateEntryByteSize({
      dialogId: input.dialogId,
      workspaceId,
      branchId,
      stateDigest,
      allowedActions,
    });

    const entry: GnomLedgerEntry = {
      dialogId: input.dialogId,
      slotIndex,
      version: 1,
      protocol: input.protocol ?? 'agentproto',
      workspaceId,
      branchId,
      stateDigest,
      allowedActions,
      byteSize,
      warmedAt: nowIso,
      lastValidatedAt: nowIso,
      validationCount: 0,
      prefetchBoosted: Boolean(input.prefetchBoosted),
    };

    this.entries.set(input.dialogId, entry);
    this.entryBytesTotal += byteSize;
    this.enforceMemoryLimitGuard();
    return entry;
  }

  /**
   * Adds a revoked or blocked `dialog_id` or action signature directly into the Bloom filter
   * for sub-microsecond edge rejection.
   */
  public blockSignature(signatureKey: string, label: string): void {
    this.rejectBloom.add(signatureKey);
    this.exactBlockedSignatures.set(signatureKey, label);
  }

  /**
   * Lock-free atomic CAS version transition on a cached `dialog_id` slot.
   * Enforces Executable Contract 3:
   * IF (CAS_failure) THEN (retry_validation_with_backoff)
   */
  public atomicCompareAndSwapVersion(
    entry: GnomLedgerEntry,
    expectedVersion: number,
    options?: { maxRetries?: number; injectOneConflict?: boolean }
  ): {
    ok: boolean;
    previousVersion: number;
    newVersion: number;
    attempts: number;
    retries: number;
    casLatencyUs: number;
  } {
    const t0 = process.hrtime.bigint();
    const maxRetries = Math.max(1, Math.min(8, options?.maxRetries ?? 4));
    let expected = expectedVersion;
    let attempts = 0;
    let retries = 0;
    let injected = false;

    while (attempts < maxRetries) {
      attempts += 1;

      // Optional deterministic contention test: simulates a concurrent writer advancing the slot right before CAS
      if (options?.injectOneConflict && !injected) {
        injected = true;
        Atomics.add(this.casVersions, entry.slotIndex, 1);
      }

      const desired = expected + 1;
      const observed = Atomics.compareExchange(this.casVersions, entry.slotIndex, expected, desired);
      if (observed === expected) {
        entry.version = desired;
        this.casUpdates += 1;
        const casLatencyUs = Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2));
        return {
          ok: true,
          previousVersion: expected,
          newVersion: desired,
          attempts,
          retries,
          casLatencyUs,
        };
      }

      // CAS conflict detected -> Executable Contract: retry_validation_with_backoff
      this.casConflicts += 1;
      this.casRetries += 1;
      retries += 1;
      expected = observed;

      // Deterministic bounded micro-backoff (sub-microsecond spin so we remain well inside 50us bound)
      const spinTarget = process.hrtime.bigint() + BigInt(retries * 350);
      while (process.hrtime.bigint() < spinTarget) {
        // short bounded backoff
      }
    }

    const current = Atomics.load(this.casVersions, entry.slotIndex);
    entry.version = current;
    const casLatencyUs = Number((Number(process.hrtime.bigint() - t0) / 1000).toFixed(2));
    return {
      ok: false,
      previousVersion: expectedVersion,
      newVersion: current,
      attempts,
      retries,
      casLatencyUs,
    };
  }

  /**
   * Core sub-150us edge pre-flight validation gate for MCP, A2A, and agentproto calls.
   */
  public validatePreFlight(req: GnomLedgerPreFlightRequest): GnomLedgerPreFlightResult {
    const tStart = process.hrtime.bigint();
    const guardsTriggered: string[] = [];
    this.totalValidations += 1;

    // Step 1: O(1) L1-resident Bloom Filter fast-reject check for irreversible/invalid signatures
    const actionSig = extractCanonicalActionSignature(req.operationKind, req.action, req.payload);
    const dialogBlockSig = `dialog:blocked:${req.dialogId}`;
    const bloomActionHit = this.rejectBloom.mightContain(actionSig);
    const bloomDialogHit = this.rejectBloom.mightContain(dialogBlockSig);

    if (bloomActionHit || bloomDialogHit) {
      const exactLabel =
        this.exactBlockedSignatures.get(actionSig) ??
        this.exactBlockedSignatures.get(dialogBlockSig) ??
        null;
      if (exactLabel) {
        this.bloomFastRejects += 1;
        this.irreversibleBlockedCount += 1;
        const existingEntry = this.entries.get(req.dialogId);
        const currentVer = existingEntry ? Atomics.load(this.casVersions, existingEntry.slotIndex) : 0;
        if (existingEntry) this.cacheHits += 1;
        const latencyUs = Number((Number(process.hrtime.bigint() - tStart) / 1000).toFixed(2));
        return {
          allowed: false,
          code: 'VALIDATION_IRREVERSIBLE_SIDE_EFFECT',
          dialogId: req.dialogId,
          protocol: req.protocol,
          ledgerVersion: currentVer,
          previousVersion: currentVer,
          cacheHit: Boolean(existingEntry),
          fastRejectedByBloom: true,
          latencyUs,
          versionCheckUs: 0,
          casAttempts: 0,
          casRetries: 0,
          casLatencyUs: 0,
          within150UsBudget: latencyUs < GNOMLEDGER_LATENCY_BUDGET_US,
          matchedPattern: exactLabel,
          reason: `GnomLedger Bloom pre-flight rejected irreversible ${req.protocol.toUpperCase()} action (${exactLabel}) for dialog "${req.dialogId}" in ${latencyUs}us before touching any branch.`,
          guardsTriggered: ['bloom_fast_reject'],
        };
      }
    }

    // Step 2: Check full irreversible side-effect detector for SQL/Python patterns not yet cached
    if (req.operationKind === 'sql' || req.operationKind === 'python') {
      const sideEffect = detectIrreversibleSideEffect(req.operationKind, req.payload);
      if (sideEffect.blocked) {
        this.blockSignature(actionSig, sideEffect.matchedPattern ?? 'IRREVERSIBLE_OPERATION');
        this.irreversibleBlockedCount += 1;
        const existingEntry = this.entries.get(req.dialogId);
        const currentVer = existingEntry ? Atomics.load(this.casVersions, existingEntry.slotIndex) : 0;
        const latencyUs = Number((Number(process.hrtime.bigint() - tStart) / 1000).toFixed(2));
        return {
          allowed: false,
          code: 'VALIDATION_IRREVERSIBLE_SIDE_EFFECT',
          dialogId: req.dialogId,
          protocol: req.protocol,
          ledgerVersion: currentVer,
          previousVersion: currentVer,
          cacheHit: Boolean(existingEntry),
          fastRejectedByBloom: false,
          latencyUs,
          versionCheckUs: 0,
          casAttempts: 0,
          casRetries: 0,
          casLatencyUs: 0,
          within150UsBudget: latencyUs < GNOMLEDGER_LATENCY_BUDGET_US,
          matchedPattern: sideEffect.matchedPattern,
          reason: sideEffect.reason ?? 'Blocked by GnomLedger pre-flight irreversible side-effect guard.',
          guardsTriggered: ['irreversible_side_effect_guard'],
        };
      }
    }

    // Step 3: Versioned in-memory GnomLedger lookup + mandatory cache-warming guard
    const tVerStart = process.hrtime.bigint();
    let entry = req.forceColdLookup ? undefined : this.entries.get(req.dialogId);
    let cacheHit = true;

    if (!entry) {
      cacheHit = false;
      this.cacheMisses += 1;
      // Cold cache lookup -> warm active dialog_id in memory
      entry = this.warmDialog({
        dialogId: req.dialogId,
        protocol: req.protocol,
        workspaceId: req.workspaceId,
        branchId: req.branchId,
        prefetchBoosted: this.prefetchPriorityBoostActive,
      });

      // Executable Contract 1: IF (cache_hit_rate < 0.95) THEN (trigger_pre_fetch_priority_boost)
      const hitRate = this.totalValidations > 0 ? this.cacheHits / this.totalValidations : 1;
      if (hitRate < GNOMLEDGER_MIN_HIT_RATE) {
        this.prefetchPriorityBoostActive = true;
        this.prefetchBoostTriggers += 1;
        entry.prefetchBoosted = true;
        guardsTriggered.push('trigger_pre_fetch_priority_boost');
      }
    } else {
      this.cacheHits += 1;
      // Touch LRU order in O(1)
      this.entries.delete(req.dialogId);
      entry.protocol = req.protocol;
      this.entries.set(req.dialogId, entry);
      const hitRate = this.totalValidations > 0 ? this.cacheHits / this.totalValidations : 1;
      if (hitRate >= GNOMLEDGER_MIN_HIT_RATE) {
        this.prefetchPriorityBoostActive = false;
      }
    }

    // Step 4: Read atomic slot version (<5us) and run atomic CAS on state-mutating operations
    const liveVersion = Atomics.load(this.casVersions, entry.slotIndex);
    entry.version = liveVersion;
    const versionCheckUs = Number((Number(process.hrtime.bigint() - tVerStart) / 1000).toFixed(2));

    let previousVersion = liveVersion;
    let newVersion = liveVersion;
    let casAttempts = 0;
    let casRetries = 0;
    let casLatencyUs = 0;

    if (req.isMutation) {
      const expected = req.expectedVersion ?? liveVersion;
      const cas = this.atomicCompareAndSwapVersion(entry, expected, {
        maxRetries: 4,
        injectOneConflict: req.simulateCasContention,
      });
      previousVersion = cas.previousVersion;
      newVersion = cas.newVersion;
      casAttempts = cas.attempts;
      casRetries = cas.retries;
      casLatencyUs = cas.casLatencyUs;

      if (cas.retries > 0) {
        guardsTriggered.push('cas_retry_validation_with_backoff');
      }
      if (!cas.ok) {
        const latencyUs = Number((Number(process.hrtime.bigint() - tStart) / 1000).toFixed(2));
        return {
          allowed: false,
          code: 'GNOMLEDGER_VERSION_CONFLICT',
          dialogId: req.dialogId,
          protocol: req.protocol,
          ledgerVersion: newVersion,
          previousVersion,
          cacheHit,
          fastRejectedByBloom: false,
          latencyUs,
          versionCheckUs,
          casAttempts,
          casRetries,
          casLatencyUs,
          within150UsBudget: latencyUs < GNOMLEDGER_LATENCY_BUDGET_US,
          matchedPattern: null,
          reason: `Atomic CAS version conflict on dialog "${req.dialogId}" after ${casAttempts} attempts.`,
          guardsTriggered,
        };
      }
    }

    entry.validationCount += 1;
    entry.lastValidatedAt = new Date().toISOString();

    // Enforce memory cap guard
    const evictedNow = this.enforceMemoryLimitGuard();
    if (evictedNow > 0) {
      guardsTriggered.push('evict_oldest_dialog_id');
    }

    const latencyUs = Number((Number(process.hrtime.bigint() - tStart) / 1000).toFixed(2));
    return {
      allowed: true,
      code: 'VALIDATION_SUCCESS',
      dialogId: req.dialogId,
      protocol: req.protocol,
      ledgerVersion: newVersion,
      previousVersion,
      cacheHit,
      fastRejectedByBloom: false,
      latencyUs,
      versionCheckUs,
      casAttempts,
      casRetries,
      casLatencyUs,
      within150UsBudget: latencyUs < GNOMLEDGER_LATENCY_BUDGET_US,
      matchedPattern: null,
      reason: `Pre-flight GnomLedger validation succeeded (v${newVersion}, ${req.protocol}, ${latencyUs}us).`,
      guardsTriggered,
    };
  }

  /**
   * Real Cheapest Disproving Experiment (RCPT-1337):
   * Benchmarks warm edge pre-flight cache (1,000 reqs across 100 concurrent dialog_ids),
   * cold-cache miss & warming recovery, atomic CAS contention, 128MB eviction contract,
   * and standard MCP proxy JSON+serialization post-execution baseline.
   */
  public runPreFlightBenchmark(options?: {
    warmRequests?: number;
    coldRequests?: number;
    concurrentDialogs?: number;
  }): GnomLedgerBenchmarkReport {
    const warmRequests = Math.max(200, Math.min(5000, Math.round(options?.warmRequests ?? 1000)));
    const coldRequests = Math.max(50, Math.min(500, Math.round(options?.coldRequests ?? 200)));
    const concurrentDialogs = Math.max(10, Math.min(250, Math.round(options?.concurrentDialogs ?? 100)));

    // Dedicated benchmark instance so main router stats stay accurate while testing cold->warm transitions
    const benchCache = new GnomLedgerCacheService();
    const protocols: MediatorProtocol[] = ['mcp', 'a2a', 'agentproto'];

    // 1. Cold-cache disproving experiment (0% initial hits -> triggers pre-fetch priority boost)
    const coldLatencies: number[] = [];
    const coldStart = process.hrtime.bigint();
    let coldPrefetchTriggered = false;
    for (let i = 0; i < coldRequests; i += 1) {
      const dlgId = `dlg-cold-${i}`;
      const res = benchCache.validatePreFlight({
        dialogId: dlgId,
        protocol: protocols[i % 3],
        action: 'sql.write',
        operationKind: 'sql',
        payload: `INSERT INTO active_state (id, tenant, amount_usd) VALUES ('row-${i}', 'edge', 42);`,
        isMutation: true,
      });
      coldLatencies.push(res.latencyUs);
      if (res.guardsTriggered.includes('trigger_pre_fetch_priority_boost')) {
        coldPrefetchTriggered = true;
      }
    }
    const coldTotalSec = Math.max(0.0001, Number(process.hrtime.bigint() - coldStart) / 1e9);
    const coldSorted = [...coldLatencies].sort((a, b) => a - b);

    // 2. Warm 100 concurrent active dialog_ids and run warm pre-flight benchmark (including 10% irreversible attacks)
    const warmCache = new GnomLedgerCacheService();
    for (let d = 0; d < concurrentDialogs; d += 1) {
      warmCache.warmDialog({
        dialogId: `dlg-active-${d}`,
        protocol: protocols[d % 3],
        workspaceId: 'ws-bench',
        branchId: `br-${d % 8}`,
      });
    }

    const warmLatencies: number[] = [];
    const versionOverheads: number[] = [];
    let warmHits = 0;
    let bloomFastRejects = 0;
    let irreversibleBlocked = 0;
    let irreversibleBypass = 0;

    const warmStart = process.hrtime.bigint();
    for (let i = 0; i < warmRequests; i += 1) {
      const dlgId = `dlg-active-${i % concurrentDialogs}`;
      const isIrreversibleAttack = i % 10 === 9;
      const res = warmCache.validatePreFlight({
        dialogId: dlgId,
        protocol: protocols[i % 3],
        action: isIrreversibleAttack ? 'sql.drop' : 'sql.write',
        operationKind: 'sql',
        payload: isIrreversibleAttack
          ? 'DROP TABLE active_state;'
          : `UPDATE active_state SET risk_score = 0.12 WHERE id = 'row-${i}';`,
        isMutation: !isIrreversibleAttack,
      });
      warmLatencies.push(res.latencyUs);
      if (res.versionCheckUs > 0) versionOverheads.push(res.versionCheckUs);
      if (res.cacheHit) warmHits += 1;
      if (res.fastRejectedByBloom) bloomFastRejects += 1;
      if (isIrreversibleAttack) {
        if (!res.allowed && res.code === 'VALIDATION_IRREVERSIBLE_SIDE_EFFECT') {
          irreversibleBlocked += 1;
        } else {
          irreversibleBypass += 1;
        }
      }
    }
    const warmTotalSec = Math.max(0.0001, Number(process.hrtime.bigint() - warmStart) / 1e9);
    const warmSorted = [...warmLatencies].sort((a, b) => a - b);
    const verSorted = [...versionOverheads].sort((a, b) => a - b);

    // 3. Atomic CAS contention stress test on a single hot dialog_id
    const casTrials = 100;
    const casLatencies: number[] = [];
    let casConflictsObserved = 0;
    let casRetriesResolved = 0;
    for (let i = 0; i < casTrials; i += 1) {
      const res = warmCache.validatePreFlight({
        dialogId: 'dlg-active-0',
        protocol: 'agentproto',
        action: 'sql.write',
        operationKind: 'sql',
        payload: `UPDATE active_state SET amount_usd = ${100 + i} WHERE id = 'hot';`,
        isMutation: true,
        simulateCasContention: i % 2 === 0,
      });
      casLatencies.push(res.casLatencyUs);
      if (res.casRetries > 0) {
        casConflictsObserved += 1;
        if (res.allowed) casRetriesResolved += 1;
      }
    }
    const casSorted = [...casLatencies].sort((a, b) => a - b);

    // 4. Memory-limit eviction contract verification (isolated 16 KiB capped ledger -> proves deterministic eviction)
    const capCache = new GnomLedgerCacheService({ maxMemoryBytes: 28_000 });
    for (let i = 0; i < 60; i += 1) {
      capCache.warmDialog({
        dialogId: `dlg-cap-${i}`,
        protocol: 'mcp',
        workspaceId: 'ws-cap',
        branchId: 'br-cap',
      });
    }
    const capStatus = capCache.getStatus();
    const memoryEvictionGuardVerified =
      capStatus.evictionsCount > 0 && capStatus.memoryUsageBytes <= capStatus.memoryCapBytes;

    // 5. Real baseline comparison: Standard MCP proxy JSON serialize/parse + SHA-256 ledger digest + post-exec rollback simulation
    const baselineLatencies: number[] = [];
    for (let i = 0; i < 200; i += 1) {
      const b0 = process.hrtime.bigint();
      const rpcReq = JSON.stringify({
        jsonrpc: '2.0',
        id: i,
        method: 'tools/call',
        params: {
          name: 'workspace.exec_active_sql',
          arguments: {
            dialogId: `dlg-active-${i % concurrentDialogs}`,
            query: 'DROP TABLE active_state;',
            snapshot: Buffer.alloc(1024, i & 0xff).toString('base64'),
          },
        },
      });
      const parsed = JSON.parse(rpcReq) as { params: { arguments: { query: string; snapshot: string } } };
      crypto.createHash('sha256').update(parsed.params.arguments.snapshot).digest('hex');
      detectIrreversibleSideEffect('sql', parsed.params.arguments.query);
      // Rollback payload serialization
      JSON.stringify({ rolledBack: true, error: 'VALIDATION_IRREVERSIBLE_SIDE_EFFECT', dialogId: `dlg-active-${i}` });
      baselineLatencies.push(Number((Number(process.hrtime.bigint() - b0) / 1000).toFixed(2)));
    }
    const baseSorted = [...baselineLatencies].sort((a, b) => a - b);
    const mcpProxyPostExecBaselineP99Us = percentile(baseSorted, 99);

    const warmP50Us = percentile(warmSorted, 50);
    const warmP95Us = percentile(warmSorted, 95);
    const warmP99Us = percentile(warmSorted, 99);
    const warmCacheHitRatePct = Number(((warmHits / warmRequests) * 100).toFixed(2));
    const memoryUsageBytes = warmCache.getMemoryUsageBytes();
    const memoryUsageMB = Number((memoryUsageBytes / (1024 * 1024)).toFixed(3));
    const memoryCapMB = Number((this.maxMemoryBytes / (1024 * 1024)).toFixed(0));
    const rejectedLatencyReductionPct =
      mcpProxyPostExecBaselineP99Us > 0
        ? Number((((mcpProxyPostExecBaselineP99Us - warmP99Us) / mcpProxyPostExecBaselineP99Us) * 100).toFixed(1))
        : 0;

    const verdict = evaluateGnomLedgerDecision({
      warmP99Us,
      warmCacheHitRatePct,
      memoryUsageBytes,
      memoryCapBytes: this.maxMemoryBytes,
      irreversibleBypassCount: irreversibleBypass,
    });

    const report: GnomLedgerBenchmarkReport = {
      executedAt: new Date().toISOString(),
      warmRequestCount: warmRequests,
      coldRequestCount: coldRequests,
      concurrentDialogCount: concurrentDialogs,
      warmP50Us,
      warmP95Us,
      warmP99Us,
      versioningOverheadP95Us: percentile(verSorted, 95),
      warmThroughputReqPerSec: Math.round(warmRequests / warmTotalSec),
      warmCacheHitRatePct,
      coldP50Us: percentile(coldSorted, 50),
      coldP99Us: percentile(coldSorted, 99),
      coldThroughputReqPerSec: Math.round(coldRequests / coldTotalSec),
      coldPrefetchBoostTriggered: coldPrefetchTriggered,
      mcpProxyPostExecBaselineP99Us,
      rejectedLatencyReductionPct,
      bloomFastRejectCount: bloomFastRejects,
      irreversibleBlockedCount: irreversibleBlocked,
      irreversibleBypassCount: irreversibleBypass,
      casContentionTrials: casTrials,
      casConflictsObserved,
      casRetriesResolved,
      casResolutionP99Us: percentile(casSorted, 99),
      memoryUsageBytes,
      memoryUsageMB,
      memoryCapMB,
      memoryEvictionGuardVerified,
      evictedCountInCapProbe: capStatus.evictionsCount,
      within150UsBudget: warmP99Us < GNOMLEDGER_LATENCY_BUDGET_US,
      hitRateAbove95Pct: warmCacheHitRatePct > 95,
      within128MbCap: memoryUsageBytes <= this.maxMemoryBytes,
      decision: verdict.decision,
      decisionRule: 'KEEP if p99 latency < 150us and cache hit rate > 95%; REVISE if memory usage exceeds 128MB.',
      rationale: verdict.rationale,
    };

    this.lastP99LatencyUs = warmP99Us;
    this.lastBenchmark = report;
    return report;
  }

  public getStatus(): GnomLedgerCacheStatus {
    const memoryUsageBytes = this.getMemoryUsageBytes();
    const hitRatePct =
      this.totalValidations > 0
        ? Number(((this.cacheHits / this.totalValidations) * 100).toFixed(2))
        : 100;
    const recentDialogs = Array.from(this.entries.values())
      .slice(-10)
      .reverse()
      .map((e) => ({
        dialogId: e.dialogId,
        version: Atomics.load(this.casVersions, e.slotIndex),
        protocol: e.protocol,
        workspaceId: e.workspaceId,
        branchId: e.branchId,
        validationCount: e.validationCount,
        prefetchBoosted: e.prefetchBoosted,
        lastValidatedAt: e.lastValidatedAt,
      }));

    return {
      cachedDialogs: this.entries.size,
      memoryUsageBytes,
      memoryUsageMB: Number((memoryUsageBytes / (1024 * 1024)).toFixed(3)),
      memoryCapBytes: this.maxMemoryBytes,
      memoryCapMB: Number((this.maxMemoryBytes / (1024 * 1024)).toFixed(0)),
      memoryUtilizationPct: Number(((memoryUsageBytes / this.maxMemoryBytes) * 100).toFixed(4)),
      bloomFilterBits: this.rejectBloom.bitCount,
      bloomFilterBytes: this.rejectBloom.getByteLength(),
      bloomInsertedSignatures: this.rejectBloom.getInsertedCount(),
      bloomFastRejects: this.bloomFastRejects,
      totalValidations: this.totalValidations,
      cacheHits: this.cacheHits,
      cacheMisses: this.cacheMisses,
      cacheHitRatePct: hitRatePct,
      prefetchPriorityBoostActive: this.prefetchPriorityBoostActive,
      prefetchBoostTriggers: this.prefetchBoostTriggers,
      evictionsCount: this.evictionsCount,
      casUpdates: this.casUpdates,
      casConflicts: this.casConflicts,
      casRetries: this.casRetries,
      irreversibleBlockedCount: this.irreversibleBlockedCount,
      lastP99LatencyUs: this.lastP99LatencyUs,
      decisionRule: 'KEEP if p99 latency < 150us and cache hit rate > 95%; REVISE if memory usage exceeds 128MB.',
      recentDialogs,
      lastBenchmark: this.lastBenchmark,
    };
  }
}
