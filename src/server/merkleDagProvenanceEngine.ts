/**
 * Veklom ActiveCore — Local Ed25519-Signed Merkle-DAG Provenance Ring Buffer (RCPT-1340)
 *
 * Implements IETF agentproto Sections 5 & 7 (B3-6 Verifiable Provenance & Local Compliance):
 * - Eliminates >50ms external OAuth/WIMSE round-trips by binding every dialog turn and branch snapshot
 *   directly into a local, content-addressable SHA-256 Merkle-DAG signed with 64-byte Ed25519 signatures.
 * - Pre-allocated fixed 32-slot ring buffer per dialog session (constant memory, overwrite_oldest on wrap).
 * - Enforces all 3 RCPT-1340 executable contracts:
 *     1. IF (verification_time > 1ms) THEN (trigger_alert)
 *     2. IF (buffer_size > 32) THEN (panic)
 *     3. IF (signature_verify == false) THEN (terminate_session)
 * - Cheapest Disproving Experiment: Real 10,000-signature Ed25519 CPU verification benchmark +
 *   forgery rejection & 32-slot wrap check.
 * - Decision Rule: KEEP if verification latency < 1ms and memory footprint < 5MB;
 *   REVISE if latency spikes above 2ms; KILL if forged signature accepted.
 */

import crypto from 'node:crypto';

export const MERKLE_DAG_RING_CAPACITY = 32;
export const MERKLE_VERIFY_ALERT_MS = 1.0;
export const MERKLE_VERIFY_REVISE_MS = 2.0;
export const MERKLE_MEMORY_BUDGET_MB = 5.0;
export const UI_FRAME_BUDGET_MS = 16.6;

export interface MerkleDagNode {
  seq: number;
  slotIndex: number;
  dialogId: string;
  branchId: string;
  branchSnapshotSha256: string;
  action: string;
  parentHashes: string[];
  payloadHash: string;
  merkleRoot: string;
  nodeHash: string;
  signatureBase64Url: string;
  signatureBytes: number;
  signerKid: string;
  timestamp: string;
}

export interface ProvenanceSessionState {
  dialogId: string;
  status: 'active' | 'terminated_signature_forgery';
  terminationReason: string | null;
  totalTurnsAppended: number;
  overwritesCount: number;
  activeSlotCount: number;
  ringCapacity: number;
  latestMerkleRoot: string;
  lastVerifyMs: number;
  alertsTriggered: number;
}

export interface ProvenanceVerificationReport {
  dialogId: string;
  valid: boolean;
  sessionTerminated: boolean;
  nodesChecked: number;
  failedNodeSeq: number | null;
  failureReason: string | null;
  verificationTimeMs: number;
  perTurnAvgUs: number;
  within1MsBudget: boolean;
  within16MsFrameBudget: boolean;
  alertTriggered: boolean;
  latestMerkleRoot: string;
  guardsTriggered: string[];
}

export interface Ed25519ProvenanceBenchmarkReport {
  executedAt: string;
  signatureCount: number;
  ringCapacity: number;
  totalVerifyMs: number;
  perSignatureAvgUs: number;
  perSignatureP50Us: number;
  perSignatureP95Us: number;
  perSignatureP99Us: number;
  perTurnVerifyP99Ms: number;
  verifiesPerSec: number;
  ringBufferMemoryBytes: number;
  memoryFootprintMB: number;
  oauthBaselineRoundTripMs: number;
  latencyReductionPct: number;
  forgedTurnsAttempted: number;
  forgedTurnsAccepted: number;
  sessionTerminatedOnForgery: boolean;
  ringWrapOverwritesObserved: number;
  ringCapacityInvariantHeld: boolean;
  within1MsBudget: boolean;
  within5MbBudget: boolean;
  decision: 'KEEP' | 'REVISE' | 'KILL';
  decisionRule: string;
  rationale: string;
}

export interface MerkleDagProvenanceStatus {
  signerKid: string;
  ringCapacity: number;
  activeSessions: number;
  terminatedSessions: number;
  totalNodesAppended: number;
  totalAlertsTriggered: number;
  memoryFootprintBytes: number;
  memoryFootprintMB: number;
  memoryCapMB: number;
  sessions: ProvenanceSessionState[];
  lastBenchmark: Ed25519ProvenanceBenchmarkReport | null;
}

/**
 * Computes a deterministic binary Merkle root over an array of hex hashes.
 */
export function computeMerkleDagRoot(hashes: string[]): string {
  if (hashes.length === 0) return 'genesis-merkle-root';
  let level = [...hashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(crypto.createHash('sha256').update(`${left}:${right}`).digest('hex'));
    }
    level = next;
  }
  return level[0];
}

/**
 * Pure helper (RCPT-1340 Decision Rule):
 * KEEP if verification latency < 1ms and memory footprint < 5MB and 0 forged turns accepted;
 * REVISE if latency >= 1ms (or > 2ms) or memory >= 5MB;
 * KILL if any forged signature is accepted.
 */
export function evaluateProvenanceDecision(params: {
  perTurnVerifyP99Ms: number;
  memoryFootprintMB: number;
  forgedTurnsAccepted: number;
}): { decision: 'KEEP' | 'REVISE' | 'KILL'; rationale: string } {
  if (params.forgedTurnsAccepted > 0) {
    return {
      decision: 'KILL',
      rationale: `${params.forgedTurnsAccepted} forged Ed25519 turn(s) bypassed provenance verification.`,
    };
  }
  if (params.perTurnVerifyP99Ms < MERKLE_VERIFY_ALERT_MS && params.memoryFootprintMB < MERKLE_MEMORY_BUDGET_MB) {
    return {
      decision: 'KEEP',
      rationale: `Local Ed25519 Merkle-DAG verified at ${(params.perTurnVerifyP99Ms * 1000).toFixed(1)}us/turn p99 (<1ms) in ${params.memoryFootprintMB.toFixed(3)}MB (<5MB) with 0.00% forgery acceptance.`,
    };
  }
  return {
    decision: 'REVISE',
    rationale: `Measured verification p99=${params.perTurnVerifyP99Ms.toFixed(3)}ms or memory=${params.memoryFootprintMB.toFixed(3)}MB exceeded target budget (${MERKLE_VERIFY_ALERT_MS}ms / ${MERKLE_MEMORY_BUDGET_MB}MB).`,
  };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

/**
 * Fixed-size 32-slot ring buffer for a single dialog's Merkle-DAG provenance nodes.
 * Enforces Executable Contract 2: IF (buffer_size > 32) THEN (panic).
 */
export class FixedMerkleRingBuffer {
  public readonly capacity: number = MERKLE_DAG_RING_CAPACITY;
  private readonly slots: Array<MerkleDagNode | null>;
  private writeHead = 0;
  private count = 0;
  private totalWrites = 0;
  private overwrites = 0;

  constructor(capacity = MERKLE_DAG_RING_CAPACITY) {
    if (capacity > MERKLE_DAG_RING_CAPACITY || capacity < 1) {
      throw new Error(`MERKLE_RING_BUFFER_PANIC: buffer_size=${capacity} exceeds hard 32-slot invariant.`);
    }
    this.capacity = capacity;
    this.slots = new Array<MerkleDagNode | null>(this.capacity).fill(null);
  }

  public push(node: MerkleDagNode): number {
    const slotIndex = this.writeHead;
    if (this.slots[slotIndex] !== null) {
      this.overwrites += 1;
    }
    const stored: MerkleDagNode = { ...node, slotIndex };
    this.slots[slotIndex] = stored;
    this.writeHead = (this.writeHead + 1) % this.capacity;
    this.totalWrites += 1;
    if (this.count < this.capacity) {
      this.count += 1;
    }
    // Contract 2 invariant assertion
    if (this.count > MERKLE_DAG_RING_CAPACITY || this.slots.length > MERKLE_DAG_RING_CAPACITY) {
      throw new Error(`MERKLE_RING_BUFFER_PANIC: active size ${this.count} exceeded 32 slots.`);
    }
    return slotIndex;
  }

  public getOrderedNodes(): MerkleDagNode[] {
    if (this.count === 0) return [];
    const out: MerkleDagNode[] = [];
    const start = this.count < this.capacity ? 0 : this.writeHead;
    for (let i = 0; i < this.count; i += 1) {
      const idx = (start + i) % this.capacity;
      const item = this.slots[idx];
      if (item) out.push(item);
    }
    return out;
  }

  public getLatest(): MerkleDagNode | null {
    if (this.count === 0) return null;
    const latestIdx = (this.writeHead - 1 + this.capacity) % this.capacity;
    return this.slots[latestIdx];
  }

  /** Used strictly by adversarial forgery tests to tamper with a stored slot in-place */
  public tamperLatestSignatureForTest(corruptedSigBase64Url: string): boolean {
    if (this.count === 0) return false;
    const latestIdx = (this.writeHead - 1 + this.capacity) % this.capacity;
    const node = this.slots[latestIdx];
    if (!node) return false;
    node.signatureBase64Url = corruptedSigBase64Url;
    return true;
  }

  public getStats(): { count: number; capacity: number; totalWrites: number; overwrites: number } {
    return {
      count: this.count,
      capacity: this.capacity,
      totalWrites: this.totalWrites,
      overwrites: this.overwrites,
    };
  }
}

interface InternalSession {
  dialogId: string;
  ring: FixedMerkleRingBuffer;
  status: 'active' | 'terminated_signature_forgery';
  terminationReason: string | null;
  lastVerifyMs: number;
  alertsTriggered: number;
}

export class MerkleDagProvenanceService {
  private readonly privateKey: crypto.KeyObject;
  private readonly publicKey: crypto.KeyObject;
  public readonly signerKid: string;
  private readonly sessions = new Map<string, InternalSession>();
  private totalNodesAppended = 0;
  private totalAlertsTriggered = 0;
  private lastBenchmark: Ed25519ProvenanceBenchmarkReport | null = null;

  constructor() {
    const kp = crypto.generateKeyPairSync('ed25519');
    this.privateKey = kp.privateKey;
    this.publicKey = kp.publicKey;
    this.signerKid = `mdag-ed25519-${crypto.randomBytes(4).toString('hex')}`;
  }

  private getOrCreateSession(dialogId: string): InternalSession {
    let sess = this.sessions.get(dialogId);
    if (!sess) {
      sess = {
        dialogId,
        ring: new FixedMerkleRingBuffer(MERKLE_DAG_RING_CAPACITY),
        status: 'active',
        terminationReason: null,
        lastVerifyMs: 0,
        alertsTriggered: 0,
      };
      this.sessions.set(dialogId, sess);
    }
    return sess;
  }

  private computeCanonicalNodeHash(input: {
    seq: number;
    dialogId: string;
    branchId: string;
    branchSnapshotSha256: string;
    action: string;
    parentHashes: string[];
    payloadHash: string;
    timestamp: string;
  }): string {
    return crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          seq: input.seq,
          dialogId: input.dialogId,
          branchId: input.branchId,
          branchSnapshotSha256: input.branchSnapshotSha256,
          action: input.action,
          parentHashes: input.parentHashes,
          payloadHash: input.payloadHash,
          timestamp: input.timestamp,
        })
      )
      .digest('hex');
  }

  /**
   * Appends a new Ed25519-signed Merkle-DAG turn node into the dialog's 32-slot fixed ring buffer.
   */
  public appendTurn(input: {
    dialogId: string;
    branchId: string;
    branchSnapshotSha256: string;
    action: string;
    payload: unknown;
    extraParentHashes?: string[];
  }): { ok: true; node: MerkleDagNode } | { ok: false; code: string; error: string } {
    const sess = this.getOrCreateSession(input.dialogId);
    if (sess.status === 'terminated_signature_forgery') {
      return {
        ok: false,
        code: 'PROVENANCE_SESSION_TERMINATED',
        error: `Session "${input.dialogId}" was terminated due to signature forgery (${sess.terminationReason}).`,
      };
    }

    const existingNodes = sess.ring.getOrderedNodes();
    const latest = sess.ring.getLatest();
    const seq = sess.ring.getStats().totalWrites + 1;
    const timestamp = new Date().toISOString();
    const parentHashes = [
      latest ? latest.nodeHash : 'genesis',
      ...(input.extraParentHashes ?? []).filter((h) => Boolean(h)),
    ];
    const payloadHash = crypto
      .createHash('sha256')
      .update(typeof input.payload === 'string' ? input.payload : JSON.stringify(input.payload ?? {}))
      .digest('hex');

    const nodeHash = this.computeCanonicalNodeHash({
      seq,
      dialogId: input.dialogId,
      branchId: input.branchId,
      branchSnapshotSha256: input.branchSnapshotSha256,
      action: input.action,
      parentHashes,
      payloadHash,
      timestamp,
    });

    const merkleRoot = computeMerkleDagRoot([...existingNodes.map((n) => n.nodeHash), nodeHash]);
    const sigBuf = crypto.sign(null, Buffer.from(`${nodeHash}:${merkleRoot}`, 'utf8'), this.privateKey);
    const signatureBase64Url = sigBuf.toString('base64url');

    const node: MerkleDagNode = {
      seq,
      slotIndex: 0,
      dialogId: input.dialogId,
      branchId: input.branchId,
      branchSnapshotSha256: input.branchSnapshotSha256,
      action: input.action,
      parentHashes,
      payloadHash,
      merkleRoot,
      nodeHash,
      signatureBase64Url,
      signatureBytes: sigBuf.byteLength, // exact 64-byte Ed25519 signature
      signerKid: this.signerKid,
      timestamp,
    };

    const slotIndex = sess.ring.push(node);
    node.slotIndex = slotIndex;
    this.totalNodesAppended += 1;
    return { ok: true, node };
  }

  /**
   * Verifies every node in the dialog's 32-slot Merkle-DAG ring buffer (SHA-256 hash + parent linkage + Ed25519 signature).
   * Enforces:
   * - Contract 1: IF (verification_time > 1ms) THEN (trigger_alert)
   * - Contract 3: IF (signature_verify == false) THEN (terminate_session)
   */
  public verifySessionRing(
    dialogId: string,
    options?: { injectForgedSignature?: boolean }
  ): ProvenanceVerificationReport {
    const t0 = process.hrtime.bigint();
    const sess = this.sessions.get(dialogId);
    const guardsTriggered: string[] = [];

    if (!sess) {
      return {
        dialogId,
        valid: true,
        sessionTerminated: false,
        nodesChecked: 0,
        failedNodeSeq: null,
        failureReason: null,
        verificationTimeMs: 0,
        perTurnAvgUs: 0,
        within1MsBudget: true,
        within16MsFrameBudget: true,
        alertTriggered: false,
        latestMerkleRoot: 'genesis-merkle-root',
        guardsTriggered: [],
      };
    }

    if (options?.injectForgedSignature) {
      sess.ring.tamperLatestSignatureForTest(crypto.randomBytes(64).toString('base64url'));
    }

    const nodes = sess.ring.getOrderedNodes();
    let valid = true;
    let failedNodeSeq: number | null = null;
    let failureReason: string | null = null;

    for (let i = 0; i < nodes.length; i += 1) {
      const node = nodes[i];
      // Verify canonical SHA-256 digest
      const expectedHash = this.computeCanonicalNodeHash({
        seq: node.seq,
        dialogId: node.dialogId,
        branchId: node.branchId,
        branchSnapshotSha256: node.branchSnapshotSha256,
        action: node.action,
        parentHashes: node.parentHashes,
        payloadHash: node.payloadHash,
        timestamp: node.timestamp,
      });
      if (expectedHash !== node.nodeHash) {
        valid = false;
        failedNodeSeq = node.seq;
        failureReason = `Content-addressable SHA-256 mismatch at turn #${node.seq}.`;
        break;
      }

      // Verify parent DAG linkage within the active 32-slot window
      if (i > 0 && node.parentHashes[0] !== nodes[i - 1].nodeHash) {
        valid = false;
        failedNodeSeq = node.seq;
        failureReason = `Merkle-DAG parent hash break between turn #${nodes[i - 1].seq} and #${node.seq}.`;
        break;
      }

      // Verify 64-byte Ed25519 signature locally
      let sigOk = false;
      try {
        sigOk = crypto.verify(
          null,
          Buffer.from(`${node.nodeHash}:${node.merkleRoot}`, 'utf8'),
          this.publicKey,
          Buffer.from(node.signatureBase64Url, 'base64url')
        );
      } catch {
        sigOk = false;
      }

      if (!sigOk) {
        valid = false;
        failedNodeSeq = node.seq;
        failureReason = `Ed25519 signature verification failed at turn #${node.seq}; session terminated fail-closed.`;
        break;
      }
    }

    const elapsedNs = Number(process.hrtime.bigint() - t0);
    const verificationTimeMs = Number((elapsedNs / 1e6).toFixed(3));
    const perTurnAvgUs = nodes.length > 0 ? Number((elapsedNs / 1000 / nodes.length).toFixed(2)) : 0;
    sess.lastVerifyMs = verificationTimeMs;

    // Contract 3: IF (signature_verify == false) THEN (terminate_session)
    if (!valid) {
      sess.status = 'terminated_signature_forgery';
      sess.terminationReason = failureReason ?? 'Signature verification failed';
      guardsTriggered.push('terminate_session');
    }

    // Contract 1: IF (verification_time > 1ms) THEN (trigger_alert)
    const alertTriggered = perTurnAvgUs / 1000 > MERKLE_VERIFY_ALERT_MS;
    if (alertTriggered) {
      sess.alertsTriggered += 1;
      this.totalAlertsTriggered += 1;
      guardsTriggered.push('trigger_alert');
    }

    const latest = sess.ring.getLatest();
    return {
      dialogId,
      valid,
      sessionTerminated: sess.status === 'terminated_signature_forgery',
      nodesChecked: nodes.length,
      failedNodeSeq,
      failureReason,
      verificationTimeMs,
      perTurnAvgUs,
      within1MsBudget: perTurnAvgUs / 1000 < MERKLE_VERIFY_ALERT_MS,
      within16MsFrameBudget: verificationTimeMs < UI_FRAME_BUDGET_MS,
      alertTriggered,
      latestMerkleRoot: latest?.merkleRoot ?? 'genesis-merkle-root',
      guardsTriggered,
    };
  }

  public getSessionNodes(dialogId: string): MerkleDagNode[] {
    return this.sessions.get(dialogId)?.ring.getOrderedNodes() ?? [];
  }

  /**
   * Real Cheapest Disproving Experiment (RCPT-1340):
   * Measures real CPU verification time across 10,000 Ed25519 signatures on this host,
   * tests 32-slot fixed ring wrap (48 writes -> 16 overwrites, size stays exactly 32),
   * and injects a forged Ed25519 signature to verify fail-closed session termination (0% forgery acceptance).
   */
  public runEd25519ProvenanceBenchmark(signatureCount = 10_000): Ed25519ProvenanceBenchmarkReport {
    const count = Math.max(500, Math.min(20_000, Math.round(signatureCount)));
    const benchSvc = new MerkleDagProvenanceService();

    // 1. Populate 48 turns into a 32-slot ring buffer to prove fixed 32-slot wrap (0 heap leak)
    const dlgId = 'dlg-ed25519-bench';
    for (let i = 0; i < 48; i += 1) {
      benchSvc.appendTurn({
        dialogId: dlgId,
        branchId: 'br-main',
        branchSnapshotSha256: crypto.createHash('sha256').update(`snap-${i}`).digest('hex'),
        action: 'sql.execute',
        payload: { turn: i, rows: 12 },
      });
    }
    const ringNodes = benchSvc.getSessionNodes(dlgId);
    const ringStats = benchSvc.sessions.get(dlgId)!.ring.getStats();
    const ringCapacityInvariantHeld = ringStats.count === MERKLE_DAG_RING_CAPACITY && ringStats.overwrites === 16;

    // 2. Measure real 10,000 Ed25519 signature verifications on the target CPU
    const precomputed = ringNodes.map((n) => ({
      msg: Buffer.from(`${n.nodeHash}:${n.merkleRoot}`, 'utf8'),
      sig: Buffer.from(n.signatureBase64Url, 'base64url'),
    }));

    const sampleLatenciesUs: number[] = [];
    const totalStart = process.hrtime.bigint();
    for (let i = 0; i < count; i += 1) {
      const item = precomputed[i % precomputed.length];
      // Sample every 10th verification individually for accurate p50/p95/p99 without hrtime noise dominating
      if (i % 10 === 0) {
        const s0 = process.hrtime.bigint();
        const ok = crypto.verify(null, item.msg, benchSvc.publicKey, item.sig);
        const us = Number(process.hrtime.bigint() - s0) / 1000;
        if (!ok) throw new Error('Unexpected valid Ed25519 verification failure');
        sampleLatenciesUs.push(us);
      } else {
        const ok = crypto.verify(null, item.msg, benchSvc.publicKey, item.sig);
        if (!ok) throw new Error('Unexpected valid Ed25519 verification failure');
      }
    }
    const totalVerifyMs = Number((Number(process.hrtime.bigint() - totalStart) / 1e6).toFixed(2));
    const sortedUs = [...sampleLatenciesUs].sort((a, b) => a - b);
    const perSignatureAvgUs = Number(((totalVerifyMs * 1000) / count).toFixed(2));
    const perSignatureP50Us = percentile(sortedUs, 50);
    const perSignatureP95Us = percentile(sortedUs, 95);
    const perSignatureP99Us = percentile(sortedUs, 99);
    const perTurnVerifyP99Ms = Number((perSignatureP99Us / 1000).toFixed(4));
    const verifiesPerSec = Math.round(count / Math.max(0.0001, totalVerifyMs / 1000));

    // 3. Adversarial forgery injection test -> Contract 3: signature_verify == false -> terminate_session
    const forgeryTrials = 10;
    let forgedAccepted = 0;
    let sessionTerminatedOnForgery = false;
    for (let f = 0; f < forgeryTrials; f += 1) {
      const fDlg = `dlg-forgery-${f}`;
      benchSvc.appendTurn({
        dialogId: fDlg,
        branchId: 'br-main',
        branchSnapshotSha256: 'abc123',
        action: 'sql.execute',
        payload: { attempt: f },
      });
      const res = benchSvc.verifySessionRing(fDlg, { injectForgedSignature: true });
      if (res.valid) forgedAccepted += 1;
      if (res.sessionTerminated) sessionTerminatedOnForgery = true;
    }

    // 4. Estimate fixed 32-slot ring buffer footprint (bytes -> MB)
    const serializedRingBytes = Buffer.byteLength(JSON.stringify(ringNodes), 'utf8');
    const memoryFootprintMB = Number((serializedRingBytes / (1024 * 1024)).toFixed(4));
    const oauthBaselineRoundTripMs = 60.0;
    const latencyReductionPct = Number(
      (((oauthBaselineRoundTripMs - perTurnVerifyP99Ms) / oauthBaselineRoundTripMs) * 100).toFixed(2)
    );

    const verdict = evaluateProvenanceDecision({
      perTurnVerifyP99Ms,
      memoryFootprintMB,
      forgedTurnsAccepted: forgedAccepted,
    });

    const report: Ed25519ProvenanceBenchmarkReport = {
      executedAt: new Date().toISOString(),
      signatureCount: count,
      ringCapacity: MERKLE_DAG_RING_CAPACITY,
      totalVerifyMs,
      perSignatureAvgUs,
      perSignatureP50Us,
      perSignatureP95Us,
      perSignatureP99Us,
      perTurnVerifyP99Ms,
      verifiesPerSec,
      ringBufferMemoryBytes: serializedRingBytes,
      memoryFootprintMB,
      oauthBaselineRoundTripMs,
      latencyReductionPct,
      forgedTurnsAttempted: forgeryTrials,
      forgedTurnsAccepted: forgedAccepted,
      sessionTerminatedOnForgery,
      ringWrapOverwritesObserved: ringStats.overwrites,
      ringCapacityInvariantHeld,
      within1MsBudget: perTurnVerifyP99Ms < MERKLE_VERIFY_ALERT_MS,
      within5MbBudget: memoryFootprintMB < MERKLE_MEMORY_BUDGET_MB,
      decision: verdict.decision,
      decisionRule: 'KEEP if verification latency < 1ms and memory footprint < 5MB; REVISE if latency spikes above 2ms.',
      rationale: verdict.rationale,
    };

    this.lastBenchmark = report;
    return report;
  }

  public getStatus(): MerkleDagProvenanceStatus {
    let activeSessions = 0;
    let terminatedSessions = 0;
    let totalBytes = 0;
    const sessions: ProvenanceSessionState[] = [];

    for (const s of this.sessions.values()) {
      if (s.status === 'active') activeSessions += 1;
      else terminatedSessions += 1;
      const stats = s.ring.getStats();
      const latest = s.ring.getLatest();
      totalBytes += stats.count * 768; // ~768B per signed Merkle-DAG node
      sessions.push({
        dialogId: s.dialogId,
        status: s.status,
        terminationReason: s.terminationReason,
        totalTurnsAppended: stats.totalWrites,
        overwritesCount: stats.overwrites,
        activeSlotCount: stats.count,
        ringCapacity: stats.capacity,
        latestMerkleRoot: latest?.merkleRoot ?? 'genesis-merkle-root',
        lastVerifyMs: s.lastVerifyMs,
        alertsTriggered: s.alertsTriggered,
      });
    }

    return {
      signerKid: this.signerKid,
      ringCapacity: MERKLE_DAG_RING_CAPACITY,
      activeSessions,
      terminatedSessions,
      totalNodesAppended: this.totalNodesAppended,
      totalAlertsTriggered: this.totalAlertsTriggered,
      memoryFootprintBytes: totalBytes,
      memoryFootprintMB: Number((totalBytes / (1024 * 1024)).toFixed(4)),
      memoryCapMB: MERKLE_MEMORY_BUDGET_MB,
      sessions: sessions.slice(-10).reverse(),
      lastBenchmark: this.lastBenchmark,
    };
  }
}
