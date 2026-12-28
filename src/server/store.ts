/**
 * Veklom ActiveCore — Real Persistent Enterprise Store (SQLite WAL via node:sqlite)
 *
 * Persists workspaces, real per-branch SQLite databases, binary CoW snapshots,
 * real SQLite triggers (ECA rules), host egress allowlists, enforceable runtime
 * guardrails, client billing/payment ledger, idempotency receipts, and audit logs.
 */

import type { ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { redactSecretsForLog } from './ismHardeningMiddleware.ts';
import {
  computePerSecondRunCostUsd,
  createDefaultEcaRules,
  type ActiveWorkspace,
  type DbEngine,
  type EcaRule,
  type GpuSliceProfile,
  type IsolationRuntime,
  type StorageSubstrate,
} from '../models/activeFabricEngine.ts';
import {
  BranchEngine,
  DEFAULT_GUARDRAIL_POLICY,
  type BranchDbInspection,
  type RealSqlExecutionResult,
  type RuntimeGuardrailPolicy,
} from './branchEngine.ts';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import {
  AgentProtoRegionManager,
  DEFAULT_AGENTPROTO_GUARDS,
  probeHostThpStatus,
  sanitizeDialogId,
  selectLeastLoadedCore,
  selectRecoveryTier,
  signHandoffToken,
  verifyHandoffToken,
  type AgentProtoDialogBinding,
  type AgentProtoGuardConfig,
  type AgentProtoGuardEvent,
  type AgentProtoSummary,
  type AgentProtoTransport,
  type CoreAffinityStat,
  type CowBenchmarkResult,
  type DialogCheckpoint,
  type DialogHandoffRecord,
  type DualPathEquivalenceReport,
  type HandoffTokenPayload,
} from './agentProtoEngine.ts';
import {
  ALL_DELEGATION_SCOPES,
  CLOCK_SKEW_GRACE_SEC,
  DynamicBloomFilter,
  TieredRevocationCache,
  classifyTieredAuthPath,
  evaluateDelegationLoadTestDecision,
  signAttenuatedJwt,
  validateSubDelegationAttenuation,
  verifyAttenuatedJwtLocal,
  type AttenuatedJwtClaims,
  type DelegatedTokenRecord,
  type DelegationAuthorizationResult,
  type DelegationLoadTestResult,
  type DelegationRiskTier,
  type DelegationScope,
  type DelegationSummary,
  type DelegationTxEvent,
} from './delegationEngine.ts';
import { executeRealPython, type PythonExecutionResult } from './pythonRunner.ts';

export type ByocTransport = 'aws-privatelink' | 'gcp-psc' | 'azure-pl' | 'byom-metal';

export interface RealBranchCheckpoint {
  id: string;
  label: string;
  createdAt: string;
  snapshotMs: number;
  fileSizeKB: number;
  rowCount: number;
  sha256: string;
}

export interface RealWorkspaceBranch {
  id: string;
  name: string;
  parentBranchId: string | null;
  status: 'active' | 'hibernated';
  createdAt: string;
  provisionMs: number;
  cowUsed: boolean;
  isolation: IsolationRuntime;
  gpuProfile: GpuSliceProfile;
  engines: DbEngine[];
  inspection: BranchDbInspection;
  checkpoints: RealBranchCheckpoint[];
  previewRows: Record<string, unknown>[];
}

export interface PersistedWorkspace {
  id: string;
  name: string;
  region: ActiveWorkspace['region'];
  claimed: boolean;
  claimedEmail: string | null;
  ttlHoursRemaining: number;
  provisionedMs: number;
  autoHibernateSec: number;
  strictRegionResidency: boolean;
  cmkKeyRef: string;
  planTier: ActiveWorkspace['planTier'];
  storageSubstrate: StorageSubstrate;
  byocEnabled: boolean;
  byocTransport: ByocTransport;
  egressAllowlist: string[];
  sessionCostUsd: number;
  createdAt: string;
  updatedAt: string;
  branches: RealWorkspaceBranch[];
  ecaRules: EcaRule[];
}

export interface AuditEvent {
  id: string;
  workspaceId: string | null;
  branchId: string | null;
  actor: string;
  action: string;
  method: string;
  path: string;
  statusCode: number;
  requestId: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface IdempotencyRecord {
  statusCode: number;
  body: unknown;
  createdAt: string;
}

export interface BillingAccount {
  workspaceId: string;
  planTier: ActiveWorkspace['planTier'];
  billingEmail: string;
  creditBalanceUsd: number;
  currentUsageUsd: number;
  monthlySpendCapUsd: number;
  autoReloadEnabled: boolean;
  autoReloadThresholdUsd: number;
  autoReloadAmountUsd: number;
  updatedAt: string;
}

export interface PaymentMethodRecord {
  id: string;
  workspaceId: string;
  type: 'card' | 'ach';
  brand: string;
  last4: string;
  expMonth: number;
  expYear: number;
  cardholderName: string;
  isDefault: boolean;
  createdAt: string;
}

export interface InvoiceLineItem {
  label: string;
  quantity: string;
  unitPrice: string;
  amountUsd: number;
}

export interface InvoiceRecord {
  id: string;
  invoiceNumber: string;
  workspaceId: string;
  description: string;
  amountUsd: number;
  status: 'paid' | 'open';
  paymentMethodLabel: string | null;
  lineItems: InvoiceLineItem[];
  paidAt: string | null;
  createdAt: string;
}

export interface BillingSummary {
  account: BillingAccount;
  paymentMethods: PaymentMethodRecord[];
  invoices: InvoiceRecord[];
  openBalanceUsd: number;
  stripeConfigured: boolean;
}

export const PLAN_PRICING_MONTHLY: Record<
  ActiveWorkspace['planTier'],
  { name: string; monthlyUsd: number; summary: string }
> = {
  'free-claimable': {
    name: 'Free Sandbox',
    monthlyUsd: 0,
    summary: 'Instant branchable workspaces · Auto-hibernate · Pay-as-you-go compute',
  },
  'pro-scale': {
    name: 'Pro / Scale',
    monthlyUsd: 29,
    summary: 'Unlimited seats · Dedicated compute bursts · $0 internal egress',
  },
  'enterprise-byoc': {
    name: 'Enterprise BYOC',
    monthlyUsd: 3333,
    summary: 'Private VPC peering · Customer KMS · Custom spend controls & audit logs',
  },
};

const DEFAULT_ALLOWLIST = ['api.openai.com', 'registry.npmjs.org', 'pypi.org'];

function resolveConfinedBaseDir(rawDataDir?: string): { baseDir: string; dbPath: string } {
  const osTmp = path.resolve(os.tmpdir());
  if (rawDataDir === ':memory:') {
    const tmpBase = path.resolve(osTmp, `activecore-test-${crypto.randomBytes(6).toString('hex')}`);
    fs.mkdirSync(tmpBase, { recursive: true });
    return { baseDir: tmpBase, dbPath: ':memory:' };
  }
  const cwd = path.resolve(process.cwd());
  const baseDir = rawDataDir ? path.resolve(cwd, rawDataDir) : path.resolve(cwd, '.data');
  const norm = (p: string) => (process.platform === 'win32' ? p.toLowerCase() : p);
  const normBase = norm(baseDir);
  const allowedRoots = [
    cwd,
    osTmp,
    '/tmp',
    process.env.APPDATA ? path.resolve(process.env.APPDATA) : '',
    process.env.LOCALAPPDATA ? path.resolve(process.env.LOCALAPPDATA) : '',
    path.join(os.homedir(), '.activecore'),
    path.join(os.homedir(), 'Library', 'Application Support'),
    path.join(os.homedir(), '.config'),
    path.join(os.homedir(), '.local', 'share'),
  ]
    .filter(Boolean)
    .map(norm);

  const isAllowed = allowedRoots.some(
    (root) => normBase === root || normBase.startsWith(root + path.sep)
  );
  if (!isAllowed) {
    throw new Error('Data directory must remain confined inside workspace, OS user-data directory, or /tmp.');
  }
  fs.mkdirSync(baseDir, { recursive: true });
  const dbPath = path.resolve(baseDir, 'activecore.db');
  if (!norm(dbPath).startsWith(normBase + path.sep)) {
    throw new Error('Invalid database file path.');
  }
  return { baseDir, dbPath };
}

export function computeEtag(payload: unknown): string {
  const hash = crypto
    .createHash('sha256')
    .update(JSON.stringify(payload))
    .digest('hex')
    .slice(0, 20);
  return `"acv3-${hash}"`;
}

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function defaultCmkForRegion(region: ActiveWorkspace['region']): string {
  if (region === 'ca-central-1') return 'arn:aws:kms:ca-central-1:cust:key/activecore-ca-cmk';
  if (region === 'eu-central-1') return 'arn:aws:kms:eu-central-1:cust:key/activecore-eu-cmk';
  if (region === 'ap-southeast-2') return 'arn:aws:kms:ap-southeast-2:cust:key/activecore-au-cmk';
  if (region === 'ap-southeast-1' || region === 'ap-south-1') return `arn:aws:kms:${region}:cust:key/activecore-apac-cmk`;
  if (region === 'ru-central1') return 'gost:kms:ru-central1:cust:key/activecore-ru-cmk';
  return 'arn:aws:kms:us-east-1:cust:key/activecore-us-cmk';
}

export class ActiveCoreStore {
  private readonly db: DatabaseSync;
  public readonly dbPath: string;
  public readonly baseDir: string;
  public readonly branchEngine: BranchEngine;
  public readonly agentProtoManager: AgentProtoRegionManager;
  public readonly revocationCache: TieredRevocationCache;
  public readonly sandboxBaseDir: string;
  private lastCowBenchmark: CowBenchmarkResult | null = null;
  private lastDelegationLoadTest: DelegationLoadTestResult | null = null;
  private cleanupCallbacks: Array<() => void> = [];

  constructor(dataDir?: string) {
    const resolved = resolveConfinedBaseDir(dataDir ?? process.env.ACTIVECORE_DATA_DIR);
    this.baseDir = resolved.baseDir;
    this.dbPath = resolved.dbPath;
    this.branchEngine = new BranchEngine(this.baseDir);
    this.agentProtoManager = new AgentProtoRegionManager(this.baseDir);
    this.revocationCache = new TieredRevocationCache({ lruCapacity: 4096, initialBloomCapacity: 16384, syncIntervalMs: 5000 });
    this.sandboxBaseDir = path.resolve(this.baseDir, 'sandboxes');
    fs.mkdirSync(this.sandboxBaseDir, { recursive: true });

    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
    this.seedIfEmpty();
    this.revocationCache.startBackgroundSync(() => this.listRevokedTokenJtis());
  }

  private listRevokedTokenJtis(): string[] {
    try {
      const rows = this.db
        .prepare('SELECT jti FROM delegated_tokens WHERE revoked = 1')
        .all() as { jti: string }[];
      return rows.map((r) => String(r.jti));
    } catch {
      return [];
    }
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        region TEXT NOT NULL,
        claimed INTEGER NOT NULL DEFAULT 0,
        claimed_email TEXT,
        ttl_hours_remaining INTEGER NOT NULL DEFAULT 72,
        provisioned_ms REAL NOT NULL DEFAULT 0,
        auto_hibernate_sec INTEGER NOT NULL DEFAULT 60,
        strict_region_residency INTEGER NOT NULL DEFAULT 1,
        cmk_key_ref TEXT NOT NULL,
        plan_tier TEXT NOT NULL,
        storage_substrate TEXT NOT NULL,
        byoc_enabled INTEGER NOT NULL DEFAULT 0,
        byoc_transport TEXT NOT NULL DEFAULT 'aws-privatelink',
        session_cost_usd REAL NOT NULL DEFAULT 0,
        claim_token_hash TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS branches (
        workspace_id TEXT NOT NULL,
        id TEXT NOT NULL,
        name TEXT NOT NULL,
        parent_branch_id TEXT,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        provision_ms REAL NOT NULL,
        cow_used INTEGER NOT NULL DEFAULT 0,
        isolation TEXT NOT NULL,
        gpu_profile TEXT NOT NULL,
        engines_json TEXT NOT NULL,
        checkpoints_json TEXT NOT NULL,
        sort_order INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (workspace_id, id),
        UNIQUE (workspace_id, name),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS eca_rules (
        workspace_id TEXT NOT NULL,
        id TEXT NOT NULL,
        name TEXT NOT NULL,
        table_event TEXT NOT NULL,
        transition_ref TEXT NOT NULL,
        condition_sql TEXT NOT NULL,
        action_summary TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        trigger_count INTEGER NOT NULL DEFAULT 0,
        max_risk_threshold REAL,
        max_amount_threshold REAL,
        PRIMARY KEY (workspace_id, id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS egress_allowlist (
        workspace_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        added_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, domain),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS billing_accounts (
        workspace_id TEXT PRIMARY KEY,
        billing_email TEXT NOT NULL,
        credit_balance_usd REAL NOT NULL DEFAULT 10.0,
        monthly_spend_cap_usd REAL NOT NULL DEFAULT 500.0,
        auto_reload_enabled INTEGER NOT NULL DEFAULT 0,
        auto_reload_threshold_usd REAL NOT NULL DEFAULT 10.0,
        auto_reload_amount_usd REAL NOT NULL DEFAULT 50.0,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS payment_methods (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        type TEXT NOT NULL,
        brand TEXT NOT NULL,
        last4 TEXT NOT NULL,
        exp_month INTEGER NOT NULL,
        exp_year INTEGER NOT NULL,
        cardholder_name TEXT NOT NULL,
        is_default INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS invoices (
        id TEXT PRIMARY KEY,
        invoice_number TEXT NOT NULL UNIQUE,
        workspace_id TEXT NOT NULL,
        description TEXT NOT NULL,
        amount_usd REAL NOT NULL,
        status TEXT NOT NULL,
        payment_method_label TEXT,
        line_items_json TEXT NOT NULL,
        paid_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS guardrail_policy (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        policy_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        workspace_id TEXT,
        branch_id TEXT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        request_id TEXT NOT NULL,
        details_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        prev_hash TEXT NOT NULL DEFAULT '',
        entry_hash TEXT NOT NULL DEFAULT ''
      );

      CREATE INDEX IF NOT EXISTS idx_audit_ws_created
        ON audit_events (workspace_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS idempotency_keys (
        key_hash TEXT PRIMARY KEY,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agentproto_guards (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        config_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agentproto_dialogs (
        dialog_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        branch_id TEXT NOT NULL,
        branch_name TEXT NOT NULL,
        transport TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        pinned_core_id INTEGER NOT NULL DEFAULT 0,
        hop_index INTEGER NOT NULL DEFAULT 0,
        state_digest TEXT NOT NULL,
        region_file_name TEXT NOT NULL,
        region_bytes INTEGER NOT NULL,
        pages_mapped INTEGER NOT NULL,
        cow_clone_us REAL NOT NULL,
        cow_used INTEGER NOT NULL DEFAULT 0,
        kernel_ref_count INTEGER NOT NULL DEFAULT 1,
        last_ipi_latency_us REAL NOT NULL DEFAULT 0,
        checkpoints_json TEXT NOT NULL,
        handoffs_json TEXT NOT NULL,
        latest_handoff_token TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS agentproto_guard_events (
        id TEXT PRIMARY KEY,
        contract TEXT NOT NULL,
        severity TEXT NOT NULL,
        dialog_id TEXT,
        measured_value REAL NOT NULL,
        threshold_value REAL NOT NULL,
        action_taken TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS delegated_tokens (
        jti TEXT PRIMARY KEY,
        parent_jti TEXT,
        label TEXT NOT NULL,
        subject_agent TEXT NOT NULL,
        owner TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        branch_id TEXT NOT NULL,
        branch_name TEXT NOT NULL,
        spend_cap_usd REAL NOT NULL,
        local_fast_cap_usd REAL NOT NULL,
        spent_usd REAL NOT NULL DEFAULT 0,
        delegation_depth INTEGER NOT NULL DEFAULT 1,
        max_delegation_depth INTEGER NOT NULL DEFAULT 3,
        scopes_json TEXT NOT NULL,
        risk_tier TEXT NOT NULL DEFAULT 'normal',
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_reason TEXT,
        request_count INTEGER NOT NULL DEFAULT 0,
        local_approved_count INTEGER NOT NULL DEFAULT 0,
        central_approved_count INTEGER NOT NULL DEFAULT 0,
        rejected_count INTEGER NOT NULL DEFAULT 0,
        jwt_token TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS delegation_tx_log (
        id TEXT PRIMARY KEY,
        jti TEXT NOT NULL,
        action TEXT NOT NULL,
        amount_usd REAL NOT NULL,
        auth_path TEXT NOT NULL,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        latency_us REAL NOT NULL,
        spent_after_usd REAL NOT NULL,
        cap_usd REAL NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_delegation_tx_created
        ON delegation_tx_log (created_at DESC);
    `);
  }

  private seedIfEmpty(): void {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM workspaces').get() as { cnt: number };
    if (row.cnt === 0) {
      this.createWorkspace({
        idOverride: 'ws-default-us',
        name: 'app-prod-us',
        region: 'us-east-1',
        claimed: false,
        planTier: 'free-claimable',
      });
      this.createWorkspace({
        idOverride: 'ws-analytics-eu',
        name: 'analytics-eu',
        region: 'eu-central-1',
        claimed: true,
        claimedEmail: 'ops@example.com',
        planTier: 'pro-scale',
      });
    }

    const gRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM guardrail_policy WHERE id = 1').get() as {
      cnt: number;
    };
    if (gRow.cnt === 0) {
      this.db
        .prepare('INSERT INTO guardrail_policy (id, policy_json, updated_at) VALUES (1, ?, ?)')
        .run(JSON.stringify(DEFAULT_GUARDRAIL_POLICY), new Date().toISOString());
    }

    const apgRow = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM agentproto_guards WHERE id = 1')
      .get() as { cnt: number };
    if (apgRow.cnt === 0) {
      this.db
        .prepare('INSERT INTO agentproto_guards (id, config_json, updated_at) VALUES (1, ?, ?)')
        .run(JSON.stringify(DEFAULT_AGENTPROTO_GUARDS), new Date().toISOString());
    }
  }

  private hydrateWorkspaceRow(row: Record<string, unknown>): PersistedWorkspace {
    const wsId = String(row.id);

    const ecaRows = this.db
      .prepare('SELECT * FROM eca_rules WHERE workspace_id = ? ORDER BY id ASC')
      .all(wsId) as Record<string, unknown>[];

    const ecaRules: EcaRule[] = ecaRows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      tableEvent: String(r.table_event) as EcaRule['tableEvent'],
      transitionRef: String(r.transition_ref),
      conditionSql: String(r.condition_sql),
      actionSummary: String(r.action_summary),
      enabled: Number(r.enabled) === 1,
      triggerCount: Number(r.trigger_count),
      maxRiskThreshold: r.max_risk_threshold !== null ? Number(r.max_risk_threshold) : undefined,
      maxAmountThreshold: r.max_amount_threshold !== null ? Number(r.max_amount_threshold) : undefined,
    }));

    const branchRows = this.db
      .prepare('SELECT * FROM branches WHERE workspace_id = ? ORDER BY sort_order ASC, created_at ASC')
      .all(wsId) as Record<string, unknown>[];

    const branches: RealWorkspaceBranch[] = branchRows.map((b) => {
      const branchId = String(b.id);
      const dbPath = this.branchEngine.getBranchDbPath(wsId, branchId);
      if (!fs.existsSync(dbPath)) {
        this.branchEngine.initBranchDatabase(wsId, branchId, ecaRules, true);
      }
      const inspection = this.branchEngine.inspectBranchDatabase(wsId, branchId);
      const previewRows = this.branchEngine.readActiveStateRows(wsId, branchId, 20);

      return {
        id: branchId,
        name: String(b.name),
        parentBranchId: b.parent_branch_id ? String(b.parent_branch_id) : null,
        status: b.status === 'hibernated' ? 'hibernated' : 'active',
        createdAt: String(b.created_at),
        provisionMs: Number(b.provision_ms),
        cowUsed: Number(b.cow_used) === 1,
        isolation: b.isolation === 'kata-vfio' ? 'kata-vfio' : 'firecracker',
        gpuProfile: String(b.gpu_profile) as GpuSliceProfile,
        engines: JSON.parse(String(b.engines_json)) as DbEngine[],
        inspection,
        checkpoints: JSON.parse(String(b.checkpoints_json)) as RealBranchCheckpoint[],
        previewRows,
      };
    });

    const allowRows = this.db
      .prepare('SELECT domain FROM egress_allowlist WHERE workspace_id = ? ORDER BY added_at ASC')
      .all(wsId) as { domain: string }[];

    return {
      id: wsId,
      name: String(row.name),
      region: String(row.region) as ActiveWorkspace['region'],
      claimed: Number(row.claimed) === 1,
      claimedEmail: row.claimed_email ? String(row.claimed_email) : null,
      ttlHoursRemaining: Number(row.ttl_hours_remaining),
      provisionedMs: Number(row.provisioned_ms),
      autoHibernateSec: Number(row.auto_hibernate_sec),
      strictRegionResidency: Number(row.strict_region_residency) === 1,
      cmkKeyRef: String(row.cmk_key_ref),
      planTier: String(row.plan_tier) as ActiveWorkspace['planTier'],
      storageSubstrate: String(row.storage_substrate) as StorageSubstrate,
      byocEnabled: Number(row.byoc_enabled) === 1,
      byocTransport: String(row.byoc_transport) as ByocTransport,
      egressAllowlist: allowRows.map((a) => a.domain),
      sessionCostUsd: Number(row.session_cost_usd),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      branches,
      ecaRules,
    };
  }

  public getStats(): { workspaces: number; branches: number; auditEvents: number; journalMode: string; branchDiskBytes: number } {
    const ws = this.db.prepare('SELECT COUNT(*) AS cnt FROM workspaces').get() as { cnt: number };
    const br = this.db.prepare('SELECT COUNT(*) AS cnt FROM branches').get() as { cnt: number };
    const au = this.db.prepare('SELECT COUNT(*) AS cnt FROM audit_events').get() as { cnt: number };
    const jm = this.db.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
    return {
      workspaces: ws.cnt,
      branches: br.cnt,
      auditEvents: au.cnt,
      journalMode: jm?.journal_mode ?? 'wal',
      branchDiskBytes: this.branchEngine.getTotalDiskBytes(),
    };
  }

  public listWorkspaces(filters?: {
    region?: string;
    planTier?: string;
    claimed?: boolean;
    q?: string;
    limit?: number;
    offset?: number;
  }): { items: PersistedWorkspace[]; total: number } {
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (filters?.region) {
      clauses.push('region = ?');
      params.push(filters.region);
    }
    if (filters?.planTier) {
      clauses.push('plan_tier = ?');
      params.push(filters.planTier);
    }
    if (typeof filters?.claimed === 'boolean') {
      clauses.push('claimed = ?');
      params.push(filters.claimed ? 1 : 0);
    }
    if (filters?.q) {
      clauses.push('(LOWER(name) LIKE ? OR LOWER(id) LIKE ?)');
      const like = `%${filters.q.toLowerCase()}%`;
      params.push(like, like);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM workspaces ${where}`)
      .get(...params) as { cnt: number };

    const limit = Math.max(1, Math.min(100, filters?.limit ?? 50));
    const offset = Math.max(0, filters?.offset ?? 0);

    const rows = this.db
      .prepare(`SELECT * FROM workspaces ${where} ORDER BY created_at ASC LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as Record<string, unknown>[];

    return {
      items: rows.map((r) => this.hydrateWorkspaceRow(r)),
      total: totalRow.cnt,
    };
  }

  public getWorkspace(idOrName: string): PersistedWorkspace | null {
    const row = this.db
      .prepare('SELECT * FROM workspaces WHERE id = ? OR name = ? LIMIT 1')
      .get(idOrName, idOrName) as Record<string, unknown> | undefined;
    return row ? this.hydrateWorkspaceRow(row) : null;
  }

  public createWorkspace(params: {
    idOverride?: string;
    name?: string;
    region?: ActiveWorkspace['region'];
    claimed?: boolean;
    claimedEmail?: string;
    planTier?: ActiveWorkspace['planTier'];
  }): { workspace: PersistedWorkspace; claimToken: string } {
    const countRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM workspaces').get() as { cnt: number };
    const cleanName = (
      params.name?.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-') || `workspace-${countRow.cnt + 1}`
    ).slice(0, 48);

    const existing = this.db.prepare('SELECT id FROM workspaces WHERE name = ?').get(cleanName) as
      | { id: string }
      | undefined;
    const finalName = existing ? `${cleanName}-${crypto.randomBytes(2).toString('hex')}` : cleanName;

    const wsId = params.idOverride ?? `ws-${crypto.randomBytes(4).toString('hex')}`;
    const region: ActiveWorkspace['region'] = params.region ?? 'us-east-1';
    const planTier: ActiveWorkspace['planTier'] = params.planTier ?? 'free-claimable';
    const claimed = Boolean(params.claimed);
    const claimedEmail = claimed ? params.claimedEmail ?? null : null;
    const claimToken = `ac_claim_${crypto.randomBytes(16).toString('hex')}`;
    const now = new Date().toISOString();

    const defaultRules = createDefaultEcaRules().map((r) => ({ ...r, triggerCount: 0 }));

    // 1. Initialize REAL SQLite database file on disk for `main` branch + initial binary snapshot
    const mainInit = this.branchEngine.initBranchDatabase(wsId, 'br-main', defaultRules, true);
    const initChkId = 'chk-init';
    const initSnap = this.branchEngine.createBranchSnapshot(wsId, 'br-main', initChkId);

    const mainCheckpoints: RealBranchCheckpoint[] = [
      {
        id: initChkId,
        label: 'Initial Baseline',
        createdAt: now,
        snapshotMs: initSnap.snapshotMs,
        fileSizeKB: initSnap.fileSizeKB,
        rowCount: initSnap.rowCount,
        sha256: initSnap.sha256,
      },
    ];

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT INTO workspaces (
            id, name, region, claimed, claimed_email, ttl_hours_remaining,
            provisioned_ms, auto_hibernate_sec, strict_region_residency, cmk_key_ref,
            plan_tier, storage_substrate, byoc_enabled, byoc_transport,
            session_cost_usd, claim_token_hash, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          wsId,
          finalName,
          region,
          claimed ? 1 : 0,
          claimedEmail,
          72,
          mainInit.provisionMs,
          60,
          1,
          defaultCmkForRegion(region),
          planTier,
          'xfs-reflink-zfs',
          planTier === 'enterprise-byoc' ? 1 : 0,
          'aws-privatelink',
          0,
          hashToken(claimToken),
          now,
          now
        );

      this.db
        .prepare(
          `INSERT INTO branches (
            workspace_id, id, name, parent_branch_id, status, created_at, provision_ms,
            cow_used, isolation, gpu_profile, engines_json, checkpoints_json, sort_order
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          wsId,
          'br-main',
          'main',
          null,
          'active',
          now,
          mainInit.provisionMs,
          0,
          'firecracker',
          'auto-cpu-only',
          JSON.stringify(['postgres-18', 'duckdb', 'valkey-9.2']),
          JSON.stringify(mainCheckpoints),
          0
        );

      const ecaStmt = this.db.prepare(
        `INSERT INTO eca_rules (
          workspace_id, id, name, table_event, transition_ref, condition_sql,
          action_summary, enabled, trigger_count, max_risk_threshold, max_amount_threshold
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const rule of defaultRules) {
        ecaStmt.run(
          wsId,
          rule.id,
          rule.name,
          rule.tableEvent,
          rule.transitionRef,
          rule.conditionSql,
          rule.actionSummary,
          rule.enabled ? 1 : 0,
          0,
          rule.maxRiskThreshold ?? null,
          rule.maxAmountThreshold ?? null
        );
      }

      const allowStmt = this.db.prepare(
        'INSERT INTO egress_allowlist (workspace_id, domain, added_at) VALUES (?, ?, ?)'
      );
      for (const domain of DEFAULT_ALLOWLIST) {
        allowStmt.run(wsId, domain, now);
      }

      this.db
        .prepare(
          `INSERT INTO billing_accounts (
            workspace_id, billing_email, credit_balance_usd, monthly_spend_cap_usd,
            auto_reload_enabled, auto_reload_threshold_usd, auto_reload_amount_usd, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          wsId,
          claimedEmail ?? `billing@${finalName}.activecore.io`,
          planTier === 'free-claimable' ? 10.0 : 25.0,
          planTier === 'enterprise-byoc' ? 10000.0 : 500.0,
          0,
          10.0,
          50.0,
          now
        );

      const planPrice = PLAN_PRICING_MONTHLY[planTier].monthlyUsd;
      if (planPrice > 0) {
        const invId = `inv-${crypto.randomBytes(4).toString('hex')}`;
        const invNum = `INV-2026-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const items: InvoiceLineItem[] = [
          {
            label: `${PLAN_PRICING_MONTHLY[planTier].name} — Monthly Base`,
            quantity: '1 mo',
            unitPrice: `$${planPrice.toFixed(2)}`,
            amountUsd: planPrice,
          },
        ];
        this.db
          .prepare(
            `INSERT INTO invoices (
              id, invoice_number, workspace_id, description, amount_usd, status,
              payment_method_label, line_items_json, paid_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            invId,
            invNum,
            wsId,
            `${PLAN_PRICING_MONTHLY[planTier].name} Subscription`,
            planPrice,
            'open',
            null,
            JSON.stringify(items),
            null,
            now
          );
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const hydrated = this.getWorkspace(wsId);
    if (!hydrated) {
      throw new Error('Failed to load newly provisioned workspace.');
    }
    return { workspace: hydrated, claimToken };
  }

  public updateWorkspace(
    wsId: string,
    patch: {
      planTier?: ActiveWorkspace['planTier'];
      strictRegionResidency?: boolean;
      cmkKeyRef?: string;
      autoHibernateSec?: number;
      storageSubstrate?: StorageSubstrate;
      byocEnabled?: boolean;
      byocTransport?: ByocTransport;
    }
  ): PersistedWorkspace | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE workspaces SET
          plan_tier = ?,
          strict_region_residency = ?,
          cmk_key_ref = ?,
          auto_hibernate_sec = ?,
          storage_substrate = ?,
          byoc_enabled = ?,
          byoc_transport = ?,
          updated_at = ?
        WHERE id = ?`
      )
      .run(
        patch.planTier ?? ws.planTier,
        typeof patch.strictRegionResidency === 'boolean'
          ? patch.strictRegionResidency
            ? 1
            : 0
          : ws.strictRegionResidency
          ? 1
          : 0,
        patch.cmkKeyRef ?? ws.cmkKeyRef,
        typeof patch.autoHibernateSec === 'number'
          ? Math.max(15, Math.min(3600, Math.round(patch.autoHibernateSec)))
          : ws.autoHibernateSec,
        patch.storageSubstrate ?? ws.storageSubstrate,
        typeof patch.byocEnabled === 'boolean'
          ? patch.byocEnabled
            ? 1
            : 0
          : ws.byocEnabled
          ? 1
          : 0,
        patch.byocTransport ?? ws.byocTransport,
        now,
        ws.id
      );

    return this.getWorkspace(ws.id);
  }

  public claimWorkspace(wsId: string, email: string): PersistedWorkspace | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;
    const nextTier = ws.planTier === 'free-claimable' ? 'pro-scale' : ws.planTier;
    this.db
      .prepare(
        'UPDATE workspaces SET claimed = 1, claimed_email = ?, plan_tier = ?, updated_at = ? WHERE id = ?'
      )
      .run(email, nextTier, new Date().toISOString(), ws.id);
    return this.getWorkspace(ws.id);
  }

  public deleteWorkspace(wsId: string): boolean {
    const ws = this.getWorkspace(wsId);
    if (!ws) return false;
    const res = this.db.prepare('DELETE FROM workspaces WHERE id = ?').run(ws.id);
    this.branchEngine.deleteWorkspaceFiles(ws.id);
    return Number(res.changes) > 0;
  }

  public getBranch(
    wsId: string,
    branchIdOrName: string
  ): { workspace: PersistedWorkspace; branch: RealWorkspaceBranch } | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;
    const branch = ws.branches.find((b) => b.id === branchIdOrName || b.name === branchIdOrName);
    if (!branch) return null;
    return { workspace: ws, branch };
  }

  public forkBranch(
    wsId: string,
    params: {
      parentBranchId?: string;
      name: string;
      isolation?: IsolationRuntime;
      gpuProfile?: GpuSliceProfile;
      substrate?: StorageSubstrate;
      engines?: DbEngine[];
    }
  ): { workspace: PersistedWorkspace; branch: RealWorkspaceBranch } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };

    const policy = this.getGuardrailPolicy();
    if (ws.branches.length >= policy.maxBranchesPerWorkspace) {
      return {
        error: `Branch limit reached (${policy.maxBranchesPerWorkspace}). Raise Max Branches in Guardrails or delete an unused branch.`,
        status: 429,
      };
    }

    const cleanName = params.name.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-');
    if (cleanName.length < 2 || cleanName.length > 48) {
      return { error: 'Branch name must be 2–48 alphanumeric characters.', status: 400 };
    }
    if (ws.branches.some((b) => b.name === cleanName)) {
      return { error: `Branch "${cleanName}" already exists in workspace "${ws.name}".`, status: 409 };
    }

    const parent =
      ws.branches.find((b) => b.id === params.parentBranchId || b.name === params.parentBranchId) ??
      ws.branches[0];
    if (!parent) return { error: 'Parent branch not found.', status: 404 };

    const newBranchId = `br-${crypto.randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();

    // REAL OS Copy-on-Write file clone of parent SQLite database + baseline snapshot
    const cloned = this.branchEngine.cloneBranchDatabase(ws.id, parent.id, newBranchId);
    const initChkId = `chk-${crypto.randomBytes(3).toString('hex')}`;
    const snap = this.branchEngine.createBranchSnapshot(ws.id, newBranchId, initChkId);

    const checkpoints: RealBranchCheckpoint[] = [
      {
        id: initChkId,
        label: `Forked from ${parent.name}`,
        createdAt: now,
        snapshotMs: snap.snapshotMs,
        fileSizeKB: snap.fileSizeKB,
        rowCount: snap.rowCount,
        sha256: snap.sha256,
      },
    ];

    const maxOrder = this.db
      .prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM branches WHERE workspace_id = ?')
      .get(ws.id) as { m: number };

    const engines = params.engines && params.engines.length > 0 ? params.engines : parent.engines;

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT INTO branches (
            workspace_id, id, name, parent_branch_id, status, created_at, provision_ms,
            cow_used, isolation, gpu_profile, engines_json, checkpoints_json, sort_order
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          ws.id,
          newBranchId,
          cleanName,
          parent.id,
          'active',
          now,
          cloned.provisionMs,
          cloned.cowUsed ? 1 : 0,
          params.isolation ?? parent.isolation,
          params.gpuProfile ?? parent.gpuProfile,
          JSON.stringify(engines),
          JSON.stringify(checkpoints),
          maxOrder.m + 1
        );

      if (params.substrate) {
        this.db
          .prepare('UPDATE workspaces SET storage_substrate = ?, updated_at = ? WHERE id = ?')
          .run(params.substrate, now, ws.id);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      this.branchEngine.deleteBranchFiles(ws.id, newBranchId);
      throw err;
    }

    const updated = this.getWorkspace(ws.id)!;
    const savedBranch = updated.branches.find((b) => b.id === newBranchId)!;
    return { workspace: updated, branch: savedBranch };
  }

  public createManualSnapshot(
    wsId: string,
    branchIdOrName: string,
    label?: string
  ): { workspace: PersistedWorkspace; branch: RealWorkspaceBranch; checkpoint: RealBranchCheckpoint } | { error: string; status: number } {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Branch not found.', status: 404 };

    const chkId = `chk-${crypto.randomBytes(3).toString('hex')}`;
    const snap = this.branchEngine.createBranchSnapshot(found.workspace.id, found.branch.id, chkId);
    const checkpoint: RealBranchCheckpoint = {
      id: chkId,
      label: label?.trim().slice(0, 64) || `Snapshot #${found.branch.checkpoints.length + 1}`,
      createdAt: new Date().toISOString(),
      snapshotMs: snap.snapshotMs,
      fileSizeKB: snap.fileSizeKB,
      rowCount: snap.rowCount,
      sha256: snap.sha256,
    };

    const nextCheckpoints = [...found.branch.checkpoints, checkpoint].slice(-25);
    this.db
      .prepare('UPDATE branches SET checkpoints_json = ? WHERE workspace_id = ? AND id = ?')
      .run(JSON.stringify(nextCheckpoints), found.workspace.id, found.branch.id);

    const updated = this.getWorkspace(found.workspace.id)!;
    return {
      workspace: updated,
      branch: updated.branches.find((b) => b.id === found.branch.id)!,
      checkpoint,
    };
  }

  public deleteBranch(
    wsId: string,
    branchIdOrName: string
  ): { workspace: PersistedWorkspace; deletedId: string } | { error: string; status: number } {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Branch not found.', status: 404 };
    if (found.branch.name === 'main') {
      return { error: 'Cannot delete the protected main branch.', status: 400 };
    }
    this.db
      .prepare('DELETE FROM branches WHERE workspace_id = ? AND id = ?')
      .run(found.workspace.id, found.branch.id);
    this.branchEngine.deleteBranchFiles(found.workspace.id, found.branch.id);
    return { workspace: this.getWorkspace(found.workspace.id)!, deletedId: found.branch.id };
  }

  public ephemeralWipeBranch(
    wsId: string,
    branchIdOrName: string
  ):
    | {
        workspace: PersistedWorkspace;
        deletedId: string;
        branchName: string;
        wipedFiles: string[];
        bytesOverwrittenZero: number;
        verifiedUnlinked: boolean;
        wipeDurationMs: number;
      }
    | { error: string; status: number } {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Branch not found.', status: 404 };
    if (found.branch.name === 'main') {
      return { error: 'Cannot ephemeral-wipe the protected main branch.', status: 400 };
    }
    this.db
      .prepare('DELETE FROM branches WHERE workspace_id = ? AND id = ?')
      .run(found.workspace.id, found.branch.id);
    const wipe = this.branchEngine.secureWipeBranchFiles(found.workspace.id, found.branch.id);
    return {
      workspace: this.getWorkspace(found.workspace.id)!,
      deletedId: found.branch.id,
      branchName: found.branch.name,
      ...wipe,
    };
  }

  public rollbackBranch(
    wsId: string,
    branchIdOrName: string,
    checkpointId?: string
  ):
    | { workspace: PersistedWorkspace; branch: RealWorkspaceBranch; restoredCheckpointId: string; rollbackMs: number }
    | { error: string; status: number } {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Branch not found.', status: 404 };

    const targetId = checkpointId ?? found.branch.checkpoints[0]?.id;
    const idx = found.branch.checkpoints.findIndex((c) => c.id === targetId);
    if (!targetId || idx === -1) {
      return { error: 'Checkpoint not found on target branch.', status: 404 };
    }

    const restored = this.branchEngine.restoreBranchSnapshot(found.workspace.id, found.branch.id, targetId);
    const trimmedCheckpoints = found.branch.checkpoints.slice(0, idx + 1);

    this.db
      .prepare('UPDATE branches SET checkpoints_json = ? WHERE workspace_id = ? AND id = ?')
      .run(JSON.stringify(trimmedCheckpoints), found.workspace.id, found.branch.id);

    const updated = this.getWorkspace(found.workspace.id)!;
    return {
      workspace: updated,
      branch: updated.branches.find((b) => b.id === found.branch.id)!,
      restoredCheckpointId: targetId,
      rollbackMs: restored.rollbackMs,
    };
  }

  public promoteBranchToMain(
    wsId: string,
    branchIdOrName: string
  ): { workspace: PersistedWorkspace; mainBranch: RealWorkspaceBranch; promoteMs: number } | { error: string; status: number } {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Source branch not found.', status: 404 };
    const main = found.workspace.branches.find((b) => b.name === 'main');
    if (!main) return { error: 'Main branch not found.', status: 404 };
    if (found.branch.id === main.id) {
      return { error: 'Source branch is already main.', status: 400 };
    }

    const promoted = this.branchEngine.promoteBranchDatabase(found.workspace.id, found.branch.id, main.id);
    const chkId = `chk-promote-${crypto.randomBytes(3).toString('hex')}`;
    const snap = this.branchEngine.createBranchSnapshot(found.workspace.id, main.id, chkId);

    const nextCheckpoints: RealBranchCheckpoint[] = [
      ...main.checkpoints,
      {
        id: chkId,
        label: `Promoted from ${found.branch.name}`,
        createdAt: new Date().toISOString(),
        snapshotMs: snap.snapshotMs,
        fileSizeKB: snap.fileSizeKB,
        rowCount: snap.rowCount,
        sha256: snap.sha256,
      },
    ].slice(-25);

    this.db
      .prepare('UPDATE branches SET checkpoints_json = ? WHERE workspace_id = ? AND id = ?')
      .run(JSON.stringify(nextCheckpoints), found.workspace.id, main.id);

    const updated = this.getWorkspace(found.workspace.id)!;
    return {
      workspace: updated,
      mainBranch: updated.branches.find((b) => b.id === main.id)!,
      promoteMs: promoted.promoteMs,
    };
  }

  public setBranchStatus(
    wsId: string,
    branchIdOrName: string,
    status: 'active' | 'hibernated'
  ): { workspace: PersistedWorkspace; branch: RealWorkspaceBranch } | null {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return null;
    this.db
      .prepare('UPDATE branches SET status = ? WHERE workspace_id = ? AND id = ?')
      .run(status, found.workspace.id, found.branch.id);
    const updated = this.getWorkspace(found.workspace.id)!;
    return { workspace: updated, branch: updated.branches.find((b) => b.id === found.branch.id)! };
  }

  private assertWithinSpendCap(ws: PersistedWorkspace, policy: RuntimeGuardrailPolicy): string | null {
    if (!policy.enforceSpendCap) return null;
    const summary = this.getBillingSummary(ws.id);
    if (!summary) return null;
    if (summary.account.currentUsageUsd >= summary.account.monthlySpendCapUsd) {
      return `Monthly spend cap ($${summary.account.monthlySpendCapUsd.toFixed(2)}) reached. Raise your cap in Billing to continue.`;
    }
    return null;
  }

  public runBranchSql(
    wsId: string,
    branchIdOrName: string,
    query: string
  ):
    | {
        workspace: PersistedWorkspace;
        branch: RealWorkspaceBranch;
        result: RealSqlExecutionResult;
        runCostUsd: number;
      }
    | { error: string; status: number } {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Workspace or branch not found.', status: 404 };
    if (found.branch.status === 'hibernated') {
      return { error: `Branch "${found.branch.name}" is hibernated. Resume it before running queries.`, status: 409 };
    }

    const policy = this.getGuardrailPolicy();
    const capErr = this.assertWithinSpendCap(found.workspace, policy);
    if (capErr) return { error: capErr, status: 402 };

    let result: RealSqlExecutionResult;
    try {
      result = this.branchEngine.executeBranchSql(found.workspace.id, found.branch.id, query, policy);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'SQL execution failed.';
      return {
        error: msg,
        status: msg.toLowerCase().includes('read-only') ? 403 : 400,
      };
    }

    const billSec = Math.max(0.05, result.durationMs / 1000);
    const runCostUsd = computePerSecondRunCostUsd(billSec, found.branch.gpuProfile, false);
    const nextSessionCost = Number((found.workspace.sessionCostUsd + runCostUsd).toFixed(6));

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare('UPDATE workspaces SET session_cost_usd = ?, updated_at = ? WHERE id = ?')
        .run(nextSessionCost, new Date().toISOString(), found.workspace.id);

      if (result.ecaEventsFired.length > 0) {
        const incRule = this.db.prepare(
          'UPDATE eca_rules SET trigger_count = trigger_count + 1 WHERE workspace_id = ? AND id = ?'
        );
        for (const ev of result.ecaEventsFired) {
          incRule.run(found.workspace.id, ev.ruleId);
        }
      }

      if (result.mutated) {
        const chkId = `chk-sql-${crypto.randomBytes(3).toString('hex')}`;
        const snap = this.branchEngine.createBranchSnapshot(found.workspace.id, found.branch.id, chkId);
        const verb = query.trim().split(/\s+/)[0].toUpperCase().slice(0, 12);
        const nextCheckpoints: RealBranchCheckpoint[] = [
          ...found.branch.checkpoints,
          {
            id: chkId,
            label: `${verb} (${result.rowsAffected} chg)`,
            createdAt: new Date().toISOString(),
            snapshotMs: snap.snapshotMs,
            fileSizeKB: snap.fileSizeKB,
            rowCount: snap.rowCount,
            sha256: snap.sha256,
          },
        ].slice(-25);

        this.db
          .prepare('UPDATE branches SET checkpoints_json = ? WHERE workspace_id = ? AND id = ?')
          .run(JSON.stringify(nextCheckpoints), found.workspace.id, found.branch.id);
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const updated = this.getWorkspace(found.workspace.id)!;
    return {
      workspace: updated,
      branch: updated.branches.find((b) => b.id === found.branch.id)!,
      result,
      runCostUsd,
    };
  }

  public async runBranchPython(
    wsId: string,
    branchIdOrName: string,
    code: string,
    options?: { onSpawn?: (child: ChildProcess) => void }
  ): Promise<
    | {
        workspace: PersistedWorkspace;
        branch: RealWorkspaceBranch;
        execution: PythonExecutionResult;
        runCostUsd: number;
      }
    | { error: string; status: number }
  > {
    const found = this.getBranch(wsId, branchIdOrName);
    if (!found) return { error: 'Workspace or branch not found.', status: 404 };
    if (found.branch.status === 'hibernated') {
      return { error: `Branch "${found.branch.name}" is hibernated. Resume it before running Python.`, status: 409 };
    }

    const policy = this.getGuardrailPolicy();
    const capErr = this.assertWithinSpendCap(found.workspace, policy);
    if (capErr) return { error: capErr, status: 402 };

    const branchDbPath = this.branchEngine.getBranchDbPath(found.workspace.id, found.branch.id);

    let execution: PythonExecutionResult;
    try {
      execution = await executeRealPython({
        sandboxBaseDir: this.sandboxBaseDir,
        workspaceId: found.workspace.id,
        branchName: found.branch.name,
        branchDbPath,
        egressAllowlist: found.workspace.egressAllowlist,
        code,
        policy,
        onSpawn: options?.onSpawn,
      });
    } catch (err) {
      return {
        error: err instanceof Error ? err.message : 'Python execution failed.',
        status: 400,
      };
    }

    const billSec = Math.max(0.1, execution.durationMs / 1000);
    const runCostUsd = computePerSecondRunCostUsd(billSec, found.branch.gpuProfile, false);
    const nextSessionCost = Number((found.workspace.sessionCostUsd + runCostUsd).toFixed(6));

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare('UPDATE workspaces SET session_cost_usd = ?, updated_at = ? WHERE id = ?')
        .run(nextSessionCost, new Date().toISOString(), found.workspace.id);

      if (execution.dbMutated) {
        const chkId = `chk-py-${crypto.randomBytes(3).toString('hex')}`;
        const snap = this.branchEngine.createBranchSnapshot(found.workspace.id, found.branch.id, chkId);
        const nextCheckpoints: RealBranchCheckpoint[] = [
          ...found.branch.checkpoints,
          {
            id: chkId,
            label: `py: ${execution.fnName}`,
            createdAt: new Date().toISOString(),
            snapshotMs: snap.snapshotMs,
            fileSizeKB: snap.fileSizeKB,
            rowCount: snap.rowCount,
            sha256: snap.sha256,
          },
        ].slice(-25);

        this.db
          .prepare('UPDATE branches SET checkpoints_json = ? WHERE workspace_id = ? AND id = ?')
          .run(JSON.stringify(nextCheckpoints), found.workspace.id, found.branch.id);
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const updated = this.getWorkspace(found.workspace.id)!;
    return {
      workspace: updated,
      branch: updated.branches.find((b) => b.id === found.branch.id)!,
      execution,
      runCostUsd,
    };
  }

  public updateEcaRule(wsId: string, ruleId: string, enabled: boolean): PersistedWorkspace | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;
    const res = this.db
      .prepare('UPDATE eca_rules SET enabled = ? WHERE workspace_id = ? AND id = ?')
      .run(enabled ? 1 : 0, ws.id, ruleId);
    if (Number(res.changes) === 0) return null;

    const updated = this.getWorkspace(ws.id)!;
    // Sync REAL SQLite triggers on every branch in this workspace!
    for (const br of updated.branches) {
      this.branchEngine.syncBranchTriggers(updated.id, br.id, updated.ecaRules);
    }
    return this.getWorkspace(ws.id);
  }

  public addAllowlistDomain(
    wsId: string,
    domain: string
  ): { workspace: PersistedWorkspace } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };
    if (ws.egressAllowlist.includes(domain)) {
      return { error: `Domain "${domain}" is already in the allowlist.`, status: 409 };
    }
    this.db
      .prepare('INSERT INTO egress_allowlist (workspace_id, domain, added_at) VALUES (?, ?, ?)')
      .run(ws.id, domain, new Date().toISOString());
    return { workspace: this.getWorkspace(ws.id)! };
  }

  public removeAllowlistDomain(
    wsId: string,
    domain: string
  ): { workspace: PersistedWorkspace } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };
    const res = this.db
      .prepare('DELETE FROM egress_allowlist WHERE workspace_id = ? AND domain = ?')
      .run(ws.id, domain);
    if (Number(res.changes) === 0) {
      return { error: `Domain "${domain}" not found in allowlist.`, status: 404 };
    }
    return { workspace: this.getWorkspace(ws.id)! };
  }

  public getGuardrailPolicy(): RuntimeGuardrailPolicy {
    const row = this.db.prepare('SELECT policy_json FROM guardrail_policy WHERE id = 1').get() as
      | { policy_json: string }
      | undefined;
    if (!row) return { ...DEFAULT_GUARDRAIL_POLICY };
    return { ...DEFAULT_GUARDRAIL_POLICY, ...(JSON.parse(row.policy_json) as Partial<RuntimeGuardrailPolicy>) };
  }

  public updateGuardrailPolicy(patch: Partial<RuntimeGuardrailPolicy>): RuntimeGuardrailPolicy {
    const current = this.getGuardrailPolicy();
    const next: RuntimeGuardrailPolicy = { ...current, ...patch };
    this.db
      .prepare('UPDATE guardrail_policy SET policy_json = ?, updated_at = ? WHERE id = 1')
      .run(JSON.stringify(next), new Date().toISOString());
    return next;
  }

  public recordAudit(event: Omit<AuditEvent, 'id' | 'createdAt'>): AuditEvent {
    const redactedDetails = redactSecretsForLog(event.details);
    const entry: AuditEvent = {
      ...event,
      details: redactedDetails,
      id: `aud-${crypto.randomBytes(6).toString('hex')}`,
      createdAt: new Date().toISOString(),
    };
    const lastRow = this.db
      .prepare('SELECT entry_hash FROM audit_events ORDER BY rowid DESC LIMIT 1')
      .get() as { entry_hash?: string } | undefined;
    const prevHash = lastRow?.entry_hash || 'GENESIS-ACSC-ISM-V3';
    const detailsJson = JSON.stringify(entry.details);
    const entryHash = crypto
      .createHash('sha256')
      .update(
        `${prevHash}|${entry.id}|${entry.actor}|${entry.action}|${entry.method}|${entry.path}|${entry.statusCode}|${entry.requestId}|${detailsJson}|${entry.createdAt}`
      )
      .digest('hex');

    this.db
      .prepare(
        `INSERT INTO audit_events (
          id, workspace_id, branch_id, actor, action, method, path, status_code, request_id, details_json, created_at, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        entry.id,
        entry.workspaceId,
        entry.branchId,
        entry.actor,
        entry.action,
        entry.method,
        entry.path,
        entry.statusCode,
        entry.requestId,
        detailsJson,
        entry.createdAt,
        prevHash,
        entryHash
      );
    return entry;
  }

  public verifyAuditLogChain(): {
    intact: boolean;
    totalEntries: number;
    verifiedEntries: number;
    tamperedEntryIds: string[];
    latestHash: string;
    verifiedAt: string;
  } {
    const rows = this.db
      .prepare(
        'SELECT id, actor, action, method, path, status_code, request_id, details_json, created_at, prev_hash, entry_hash FROM audit_events ORDER BY rowid ASC'
      )
      .all() as Array<Record<string, unknown>>;

    let expectedPrev = 'GENESIS-ACSC-ISM-V3';
    let verifiedEntries = 0;
    const tamperedEntryIds: string[] = [];

    for (const r of rows) {
      const id = String(r.id);
      const prevHash = String(r.prev_hash || '');
      const storedHash = String(r.entry_hash || '');
      const computed = crypto
        .createHash('sha256')
        .update(
          `${prevHash}|${id}|${String(r.actor)}|${String(r.action)}|${String(r.method)}|${String(r.path)}|${Number(r.status_code)}|${String(r.request_id)}|${String(r.details_json)}|${String(r.created_at)}`
        )
        .digest('hex');
      if (prevHash === expectedPrev && storedHash === computed) {
        verifiedEntries += 1;
      } else {
        tamperedEntryIds.push(id);
      }
      expectedPrev = storedHash || computed;
    }

    return {
      intact: tamperedEntryIds.length === 0,
      totalEntries: rows.length,
      verifiedEntries,
      tamperedEntryIds,
      latestHash: expectedPrev,
      verifiedAt: new Date().toISOString(),
    };
  }

  public listAuditEvents(workspaceId?: string, limit = 50): AuditEvent[] {
    const clamped = Math.max(1, Math.min(200, limit));
    const rows = workspaceId
      ? (this.db
          .prepare('SELECT * FROM audit_events WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?')
          .all(workspaceId, clamped) as Record<string, unknown>[])
      : (this.db
          .prepare('SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?')
          .all(clamped) as Record<string, unknown>[]);

    return rows.map((r) => ({
      id: String(r.id),
      workspaceId: r.workspace_id ? String(r.workspace_id) : null,
      branchId: r.branch_id ? String(r.branch_id) : null,
      actor: String(r.actor),
      action: String(r.action),
      method: String(r.method),
      path: String(r.path),
      statusCode: Number(r.status_code),
      requestId: String(r.request_id),
      details: JSON.parse(String(r.details_json)) as Record<string, unknown>,
      createdAt: String(r.created_at),
    }));
  }

  public getIdempotency(key: string, method: string, reqPath: string): IdempotencyRecord | null {
    const keyHash = hashToken(`${method}:${reqPath}:${key}`);
    const row = this.db
      .prepare('SELECT status_code, response_json, created_at FROM idempotency_keys WHERE key_hash = ?')
      .get(keyHash) as { status_code: number; response_json: string; created_at: string } | undefined;
    if (!row) return null;
    return {
      statusCode: row.status_code,
      body: JSON.parse(row.response_json),
      createdAt: row.created_at,
    };
  }

  public saveIdempotency(
    key: string,
    method: string,
    reqPath: string,
    statusCode: number,
    body: unknown
  ): void {
    const keyHash = hashToken(`${method}:${reqPath}:${key}`);
    this.db
      .prepare(
        `INSERT OR REPLACE INTO idempotency_keys (key_hash, method, path, status_code, response_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(keyHash, method, reqPath, statusCode, JSON.stringify(body), new Date().toISOString());
  }

  // ==================== CLIENT BILLING & PAYMENTS LEDGER ====================

  private ensureBillingAccount(ws: PersistedWorkspace): BillingAccount {
    let row = this.db
      .prepare('SELECT * FROM billing_accounts WHERE workspace_id = ?')
      .get(ws.id) as Record<string, unknown> | undefined;

    if (!row) {
      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO billing_accounts (
            workspace_id, billing_email, credit_balance_usd, monthly_spend_cap_usd,
            auto_reload_enabled, auto_reload_threshold_usd, auto_reload_amount_usd, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          ws.id,
          ws.claimedEmail ?? `billing@${ws.name}.activecore.io`,
          10.0,
          500.0,
          0,
          10.0,
          50.0,
          now
        );
      row = this.db
        .prepare('SELECT * FROM billing_accounts WHERE workspace_id = ?')
        .get(ws.id) as Record<string, unknown>;
    }

    return {
      workspaceId: ws.id,
      planTier: ws.planTier,
      billingEmail: String(row.billing_email),
      creditBalanceUsd: Number(Number(row.credit_balance_usd).toFixed(2)),
      currentUsageUsd: Number(ws.sessionCostUsd.toFixed(6)),
      monthlySpendCapUsd: Number(Number(row.monthly_spend_cap_usd).toFixed(2)),
      autoReloadEnabled: Number(row.auto_reload_enabled) === 1,
      autoReloadThresholdUsd: Number(Number(row.auto_reload_threshold_usd).toFixed(2)),
      autoReloadAmountUsd: Number(Number(row.auto_reload_amount_usd).toFixed(2)),
      updatedAt: String(row.updated_at),
    };
  }

  public getBillingSummary(wsId: string): BillingSummary | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;

    const account = this.ensureBillingAccount(ws);
    const pmRows = this.db
      .prepare('SELECT * FROM payment_methods WHERE workspace_id = ? ORDER BY is_default DESC, created_at DESC')
      .all(ws.id) as Record<string, unknown>[];

    const paymentMethods: PaymentMethodRecord[] = pmRows.map((p) => ({
      id: String(p.id),
      workspaceId: ws.id,
      type: p.type === 'ach' ? 'ach' : 'card',
      brand: String(p.brand),
      last4: String(p.last4),
      expMonth: Number(p.exp_month),
      expYear: Number(p.exp_year),
      cardholderName: String(p.cardholder_name),
      isDefault: Number(p.is_default) === 1,
      createdAt: String(p.created_at),
    }));

    const invRows = this.db
      .prepare('SELECT * FROM invoices WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 50')
      .all(ws.id) as Record<string, unknown>[];

    const invoices: InvoiceRecord[] = invRows.map((i) => ({
      id: String(i.id),
      invoiceNumber: String(i.invoice_number),
      workspaceId: ws.id,
      description: String(i.description),
      amountUsd: Number(Number(i.amount_usd).toFixed(2)),
      status: i.status === 'paid' ? 'paid' : 'open',
      paymentMethodLabel: i.payment_method_label ? String(i.payment_method_label) : null,
      lineItems: JSON.parse(String(i.line_items_json)) as InvoiceLineItem[],
      paidAt: i.paid_at ? String(i.paid_at) : null,
      createdAt: String(i.created_at),
    }));

    const openInvoicesTotal = invoices
      .filter((i) => i.status === 'open')
      .reduce((acc, i) => acc + i.amountUsd, 0);
    const openBalanceUsd = Number((openInvoicesTotal + account.currentUsageUsd).toFixed(2));

    return {
      account,
      paymentMethods,
      invoices,
      openBalanceUsd,
      stripeConfigured: Boolean(process.env.STRIPE_SECRET_KEY && process.env.STRIPE_SECRET_KEY.trim().length > 0),
    };
  }

  public addPaymentMethod(
    wsId: string,
    params: {
      type?: 'card' | 'ach';
      brand: string;
      last4: string;
      expMonth: number;
      expYear: number;
      cardholderName: string;
      setDefault?: boolean;
    }
  ): { summary: BillingSummary; paymentMethod: PaymentMethodRecord } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };
    this.ensureBillingAccount(ws);

    const existingCount = (
      this.db.prepare('SELECT COUNT(*) AS cnt FROM payment_methods WHERE workspace_id = ?').get(ws.id) as {
        cnt: number;
      }
    ).cnt;
    const isDefault = params.setDefault !== false || existingCount === 0;
    const id = `pm-${crypto.randomBytes(5).toString('hex')}`;
    const now = new Date().toISOString();

    this.db.exec('BEGIN');
    try {
      if (isDefault) {
        this.db.prepare('UPDATE payment_methods SET is_default = 0 WHERE workspace_id = ?').run(ws.id);
      }
      this.db
        .prepare(
          `INSERT INTO payment_methods (
            id, workspace_id, type, brand, last4, exp_month, exp_year, cardholder_name, is_default, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          ws.id,
          params.type === 'ach' ? 'ach' : 'card',
          params.brand,
          params.last4,
          params.expMonth,
          params.expYear,
          params.cardholderName,
          isDefault ? 1 : 0,
          now
        );
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const summary = this.getBillingSummary(ws.id)!;
    const pm = summary.paymentMethods.find((p) => p.id === id)!;
    return { summary, paymentMethod: pm };
  }

  public setDefaultPaymentMethod(wsId: string, pmId: string): BillingSummary | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;
    const exists = this.db
      .prepare('SELECT id FROM payment_methods WHERE workspace_id = ? AND id = ?')
      .get(ws.id, pmId) as { id: string } | undefined;
    if (!exists) return null;

    this.db.exec('BEGIN');
    try {
      this.db.prepare('UPDATE payment_methods SET is_default = 0 WHERE workspace_id = ?').run(ws.id);
      this.db
        .prepare('UPDATE payment_methods SET is_default = 1 WHERE workspace_id = ? AND id = ?')
        .run(ws.id, pmId);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.getBillingSummary(ws.id);
  }

  public removePaymentMethod(wsId: string, pmId: string): BillingSummary | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;
    const res = this.db
      .prepare('DELETE FROM payment_methods WHERE workspace_id = ? AND id = ?')
      .run(ws.id, pmId);
    if (Number(res.changes) === 0) return null;

    const remaining = this.db
      .prepare('SELECT id, is_default FROM payment_methods WHERE workspace_id = ? ORDER BY created_at DESC')
      .all(ws.id) as { id: string; is_default: number }[];
    if (remaining.length > 0 && !remaining.some((r) => r.is_default === 1)) {
      this.db
        .prepare('UPDATE payment_methods SET is_default = 1 WHERE workspace_id = ? AND id = ?')
        .run(ws.id, remaining[0].id);
    }
    return this.getBillingSummary(ws.id);
  }

  public updateBillingSettings(
    wsId: string,
    patch: {
      billingEmail?: string;
      monthlySpendCapUsd?: number;
      autoReloadEnabled?: boolean;
      autoReloadThresholdUsd?: number;
      autoReloadAmountUsd?: number;
    }
  ): BillingSummary | null {
    const ws = this.getWorkspace(wsId);
    if (!ws) return null;
    const current = this.ensureBillingAccount(ws);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE billing_accounts SET
          billing_email = ?,
          monthly_spend_cap_usd = ?,
          auto_reload_enabled = ?,
          auto_reload_threshold_usd = ?,
          auto_reload_amount_usd = ?,
          updated_at = ?
        WHERE workspace_id = ?`
      )
      .run(
        patch.billingEmail ?? current.billingEmail,
        typeof patch.monthlySpendCapUsd === 'number'
          ? Math.max(1, Math.min(250000, Number(patch.monthlySpendCapUsd.toFixed(2))))
          : current.monthlySpendCapUsd,
        typeof patch.autoReloadEnabled === 'boolean'
          ? patch.autoReloadEnabled
            ? 1
            : 0
          : current.autoReloadEnabled
          ? 1
          : 0,
        typeof patch.autoReloadThresholdUsd === 'number'
          ? Math.max(1, Math.min(10000, Number(patch.autoReloadThresholdUsd.toFixed(2))))
          : current.autoReloadThresholdUsd,
        typeof patch.autoReloadAmountUsd === 'number'
          ? Math.max(10, Math.min(25000, Number(patch.autoReloadAmountUsd.toFixed(2))))
          : current.autoReloadAmountUsd,
        now,
        ws.id
      );

    return this.getBillingSummary(ws.id);
  }

  public topUpCredits(
    wsId: string,
    amountUsd: number,
    paymentMethodId?: string
  ): { summary: BillingSummary; invoice: InvoiceRecord } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };
    const current = this.getBillingSummary(ws.id)!;

    const pm =
      (paymentMethodId
        ? current.paymentMethods.find((p) => p.id === paymentMethodId)
        : current.paymentMethods.find((p) => p.isDefault) ?? current.paymentMethods[0]) ?? null;
    if (!pm) {
      return { error: 'Add a payment method before purchasing prepaid compute credits.', status: 400 };
    }

    const amount = Number(amountUsd.toFixed(2));
    const nextBalance = Number((current.account.creditBalanceUsd + amount).toFixed(2));
    const now = new Date().toISOString();
    const invId = `inv-${crypto.randomBytes(4).toString('hex')}`;
    const invNum = `INV-2026-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const pmLabel = `${pm.brand} •••• ${pm.last4}`;
    const items: InvoiceLineItem[] = [
      {
        label: 'Prepaid Compute Credit Top-Up',
        quantity: '1',
        unitPrice: `$${amount.toFixed(2)}`,
        amountUsd: amount,
      },
    ];

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare('UPDATE billing_accounts SET credit_balance_usd = ?, updated_at = ? WHERE workspace_id = ?')
        .run(nextBalance, now, ws.id);
      this.db
        .prepare(
          `INSERT INTO invoices (
            id, invoice_number, workspace_id, description, amount_usd, status,
            payment_method_label, line_items_json, paid_at, created_at
          ) VALUES (?, ?, ?, ?, ?, 'paid', ?, ?, ?, ?)`
        )
        .run(
          invId,
          invNum,
          ws.id,
          `Compute Credits Top-Up ($${amount.toFixed(2)})`,
          amount,
          pmLabel,
          JSON.stringify(items),
          now,
          now
        );
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const updated = this.getBillingSummary(ws.id)!;
    const invoice = updated.invoices.find((i) => i.id === invId)!;
    return { summary: updated, invoice };
  }

  public subscribePlan(
    wsId: string,
    planTier: ActiveWorkspace['planTier'],
    paymentMethodId?: string
  ): { workspace: PersistedWorkspace; summary: BillingSummary; invoice: InvoiceRecord | null } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };
    const current = this.getBillingSummary(ws.id)!;
    const planInfo = PLAN_PRICING_MONTHLY[planTier];
    const now = new Date().toISOString();

    const pm =
      (paymentMethodId
        ? current.paymentMethods.find((p) => p.id === paymentMethodId)
        : current.paymentMethods.find((p) => p.isDefault) ?? current.paymentMethods[0]) ?? null;

    let invId: string | null = null;
    this.db.exec('BEGIN');
    try {
      this.db
        .prepare('UPDATE workspaces SET plan_tier = ?, byoc_enabled = ?, updated_at = ? WHERE id = ?')
        .run(planTier, planTier === 'enterprise-byoc' ? 1 : ws.byocEnabled ? 1 : 0, now, ws.id);

      if (planInfo.monthlyUsd > 0 && planTier !== ws.planTier) {
        invId = `inv-${crypto.randomBytes(4).toString('hex')}`;
        const invNum = `INV-2026-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const paidNow = pm !== null;
        const pmLabel = pm ? `${pm.brand} •••• ${pm.last4}` : null;
        const items: InvoiceLineItem[] = [
          {
            label: `${planInfo.name} — Monthly Subscription`,
            quantity: '1 mo',
            unitPrice: `$${planInfo.monthlyUsd.toFixed(2)}`,
            amountUsd: planInfo.monthlyUsd,
          },
        ];
        this.db
          .prepare(
            `INSERT INTO invoices (
              id, invoice_number, workspace_id, description, amount_usd, status,
              payment_method_label, line_items_json, paid_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            invId,
            invNum,
            ws.id,
            `${planInfo.name} Plan Activation`,
            planInfo.monthlyUsd,
            paidNow ? 'paid' : 'open',
            pmLabel,
            JSON.stringify(items),
            paidNow ? now : null,
            now
          );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const updatedWs = this.getWorkspace(ws.id)!;
    const updatedSummary = this.getBillingSummary(ws.id)!;
    const invoice = invId ? updatedSummary.invoices.find((i) => i.id === invId) ?? null : null;
    return { workspace: updatedWs, summary: updatedSummary, invoice };
  }

  public payInvoiceOrBalance(
    wsId: string,
    params: {
      invoiceId?: string;
      paymentMethodId?: string;
      useCredits?: boolean;
    }
  ): { summary: BillingSummary; paidAmountUsd: number; settledInvoiceIds: string[] } | { error: string; status: number } {
    const ws = this.getWorkspace(wsId);
    if (!ws) return { error: 'Workspace not found.', status: 404 };
    const current = this.getBillingSummary(ws.id)!;

    const targetInvoices = params.invoiceId
      ? current.invoices.filter((i) => i.id === params.invoiceId && i.status === 'open')
      : current.invoices.filter((i) => i.status === 'open');

    const includeSessionUsage = !params.invoiceId && current.account.currentUsageUsd >= 0.01;
    const totalToPay = Number(
      (
        targetInvoices.reduce((acc, i) => acc + i.amountUsd, 0) +
        (includeSessionUsage ? current.account.currentUsageUsd : 0)
      ).toFixed(2)
    );

    if (totalToPay <= 0) {
      return { error: 'No open balance or unpaid invoices to settle.', status: 400 };
    }

    const pm =
      (params.paymentMethodId
        ? current.paymentMethods.find((p) => p.id === params.paymentMethodId)
        : current.paymentMethods.find((p) => p.isDefault) ?? current.paymentMethods[0]) ?? null;

    let label = '';
    let nextCredits = current.account.creditBalanceUsd;

    if (params.useCredits && current.account.creditBalanceUsd >= totalToPay) {
      nextCredits = Number((current.account.creditBalanceUsd - totalToPay).toFixed(2));
      label = 'Prepaid Credits';
    } else if (pm) {
      label = `${pm.brand} •••• ${pm.last4}`;
    } else if (current.account.creditBalanceUsd >= totalToPay) {
      nextCredits = Number((current.account.creditBalanceUsd - totalToPay).toFixed(2));
      label = 'Prepaid Credits';
    } else {
      return {
        error: 'Add a payment method or top up credits to pay this balance.',
        status: 400,
      };
    }

    const now = new Date().toISOString();
    const settledIds: string[] = [];

    this.db.exec('BEGIN');
    try {
      if (nextCredits !== current.account.creditBalanceUsd) {
        this.db
          .prepare('UPDATE billing_accounts SET credit_balance_usd = ?, updated_at = ? WHERE workspace_id = ?')
          .run(nextCredits, now, ws.id);
      }

      const markPaid = this.db.prepare(
        `UPDATE invoices SET status = 'paid', payment_method_label = ?, paid_at = ? WHERE id = ? AND workspace_id = ?`
      );
      for (const inv of targetInvoices) {
        markPaid.run(label, now, inv.id, ws.id);
        settledIds.push(inv.id);
      }

      if (includeSessionUsage) {
        const usageInvId = `inv-${crypto.randomBytes(4).toString('hex')}`;
        const invNum = `INV-2026-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const usageAmt = Number(current.account.currentUsageUsd.toFixed(2));
        const items: InvoiceLineItem[] = [
          {
            label: 'Metered Per-Second Compute Usage',
            quantity: 'Active session',
            unitPrice: 'Per-second',
            amountUsd: usageAmt,
          },
        ];
        this.db
          .prepare(
            `INSERT INTO invoices (
              id, invoice_number, workspace_id, description, amount_usd, status,
              payment_method_label, line_items_json, paid_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'paid', ?, ?, ?, ?)`
          )
          .run(
            usageInvId,
            invNum,
            ws.id,
            'Metered Compute Settlement',
            usageAmt,
            label,
            JSON.stringify(items),
            now,
            now
          );
        this.db
          .prepare('UPDATE workspaces SET session_cost_usd = 0, updated_at = ? WHERE id = ?')
          .run(now, ws.id);
        settledIds.push(usageInvId);
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      summary: this.getBillingSummary(ws.id)!,
      paidAmountUsd: totalToPay,
      settledInvoiceIds: settledIds,
    };
  }

  // ==================== AGENTPROTO DIALOG CoW STATE RECOVERY (RCPT-1323) ====================

  public getAgentProtoGuards(): AgentProtoGuardConfig {
    const row = this.db
      .prepare('SELECT config_json FROM agentproto_guards WHERE id = 1')
      .get() as { config_json: string } | undefined;
    if (!row) return { ...DEFAULT_AGENTPROTO_GUARDS };
    try {
      return { ...DEFAULT_AGENTPROTO_GUARDS, ...(JSON.parse(row.config_json) as Partial<AgentProtoGuardConfig>) };
    } catch {
      return { ...DEFAULT_AGENTPROTO_GUARDS };
    }
  }

  public updateAgentProtoGuards(patch: Partial<AgentProtoGuardConfig>): AgentProtoGuardConfig {
    const current = this.getAgentProtoGuards();
    const next: AgentProtoGuardConfig = {
      maxActiveDialogs:
        typeof patch.maxActiveDialogs === 'number' && Number.isFinite(patch.maxActiveDialogs)
          ? Math.max(1, Math.min(10000, Math.round(patch.maxActiveDialogs)))
          : current.maxActiveDialogs,
      ipiLatencyThresholdUs:
        typeof patch.ipiLatencyThresholdUs === 'number' && Number.isFinite(patch.ipiLatencyThresholdUs)
          ? Math.max(10, Math.min(5000, Math.round(patch.ipiLatencyThresholdUs)))
          : current.ipiLatencyThresholdUs,
      maxPageFaultsPerSec:
        typeof patch.maxPageFaultsPerSec === 'number' && Number.isFinite(patch.maxPageFaultsPerSec)
          ? Math.max(1, Math.min(50000, Math.round(patch.maxPageFaultsPerSec)))
          : current.maxPageFaultsPerSec,
      affinityPinningEnabled:
        typeof patch.affinityPinningEnabled === 'boolean'
          ? patch.affinityPinningEnabled
          : current.affinityPinningEnabled,
      cowMaxWorkspaceMB:
        typeof patch.cowMaxWorkspaceMB === 'number' && Number.isFinite(patch.cowMaxWorkspaceMB)
          ? Math.max(1, Math.min(2048, Math.round(patch.cowMaxWorkspaceMB)))
          : current.cowMaxWorkspaceMB,
      cowLatencyFallbackUs:
        typeof patch.cowLatencyFallbackUs === 'number' && Number.isFinite(patch.cowLatencyFallbackUs)
          ? Math.max(50, Math.min(10000, Math.round(patch.cowLatencyFallbackUs)))
          : current.cowLatencyFallbackUs,
      maxMemoryFragmentationPct:
        typeof patch.maxMemoryFragmentationPct === 'number' && Number.isFinite(patch.maxMemoryFragmentationPct)
          ? Math.max(1, Math.min(90, Math.round(patch.maxMemoryFragmentationPct)))
          : current.maxMemoryFragmentationPct,
    };
    this.db
      .prepare('UPDATE agentproto_guards SET config_json = ?, updated_at = ? WHERE id = 1')
      .run(JSON.stringify(next), new Date().toISOString());
    return next;
  }

  private recordAgentProtoGuardEvent(ev: Omit<AgentProtoGuardEvent, 'id' | 'timestamp'>): AgentProtoGuardEvent {
    const record: AgentProtoGuardEvent = {
      id: `apg-${crypto.randomBytes(4).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...ev,
    };
    this.db
      .prepare(
        `INSERT INTO agentproto_guard_events (
          id, contract, severity, dialog_id, measured_value, threshold_value, action_taken, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.id,
        record.contract,
        record.severity,
        record.dialogId,
        record.measuredValue,
        record.thresholdValue,
        record.actionTaken,
        record.timestamp
      );
    return record;
  }

  private hydrateDialogRow(row: Record<string, unknown>): AgentProtoDialogBinding {
    const dialogId = String(row.dialog_id);
    let latestState: Record<string, unknown> = {};
    try {
      latestState = this.agentProtoManager.readDialogRegion(dialogId).state;
    } catch {
      latestState = {};
    }
    return {
      dialogId,
      workspaceId: String(row.workspace_id),
      branchId: String(row.branch_id),
      branchName: String(row.branch_name),
      transport: String(row.transport) as AgentProtoTransport,
      agentId: String(row.agent_id),
      pinnedCoreId: Number(row.pinned_core_id),
      hopIndex: Number(row.hop_index),
      stateDigest: String(row.state_digest),
      regionFileName: String(row.region_file_name),
      regionBytes: Number(row.region_bytes),
      pagesMapped: Number(row.pages_mapped),
      cowCloneUs: Number(row.cow_clone_us),
      cowUsed: Number(row.cow_used) === 1,
      kernelRefCount: Number(row.kernel_ref_count),
      lastIpiLatencyUs: Number(row.last_ipi_latency_us),
      checkpoints: JSON.parse(String(row.checkpoints_json)) as DialogCheckpoint[],
      handoffs: JSON.parse(String(row.handoffs_json)) as DialogHandoffRecord[],
      latestState,
      latestHandoffToken: String(row.latest_handoff_token),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  public getAgentProtoDialog(dialogId: string): AgentProtoDialogBinding | null {
    const row = this.db
      .prepare('SELECT * FROM agentproto_dialogs WHERE dialog_id = ? LIMIT 1')
      .get(dialogId) as Record<string, unknown> | undefined;
    return row ? this.hydrateDialogRow(row) : null;
  }

  private computeCoreLoadMap(): Map<number, number> {
    const counts = new Map<number, number>();
    const rows = this.db
      .prepare('SELECT pinned_core_id, COUNT(*) AS cnt FROM agentproto_dialogs GROUP BY pinned_core_id')
      .all() as { pinned_core_id: number; cnt: number }[];
    for (const r of rows) {
      counts.set(Number(r.pinned_core_id), Number(r.cnt));
    }
    return counts;
  }

  public getAgentProtoSummary(wsId?: string): AgentProtoSummary {
    const rows = (
      wsId
        ? this.db
            .prepare('SELECT * FROM agentproto_dialogs WHERE workspace_id = ? ORDER BY updated_at DESC')
            .all(wsId)
        : this.db.prepare('SELECT * FROM agentproto_dialogs ORDER BY updated_at DESC').all()
    ) as Record<string, unknown>[];

    const dialogs = rows.map((r) => this.hydrateDialogRow(r));
    const coreCount = Math.max(1, os.cpus().length);
    const loadMap = this.computeCoreLoadMap();
    const coreAffinity: CoreAffinityStat[] = Array.from({ length: coreCount }, (_, coreId) => ({
      coreId,
      dialogCount: loadMap.get(coreId) ?? 0,
    }));

    const eventRows = this.db
      .prepare('SELECT * FROM agentproto_guard_events ORDER BY created_at DESC LIMIT 20')
      .all() as Record<string, unknown>[];

    const guardEvents: AgentProtoGuardEvent[] = eventRows.map((e) => ({
      id: String(e.id),
      timestamp: String(e.created_at),
      contract: String(e.contract) as AgentProtoGuardEvent['contract'],
      severity: e.severity === 'critical' ? 'critical' : 'warning',
      dialogId: e.dialog_id ? String(e.dialog_id) : null,
      measuredValue: Number(e.measured_value),
      thresholdValue: Number(e.threshold_value),
      actionTaken: String(e.action_taken),
    }));

    return {
      dialogs,
      activeCount: dialogs.length,
      guards: this.getAgentProtoGuards(),
      currentPageFaultRatePerSec: this.agentProtoManager.getCurrentPageFaultRate(),
      coreAffinity,
      guardEvents,
      lastBenchmark: this.lastCowBenchmark,
      hostThpStatus: probeHostThpStatus(),
      specs: {
        moqt: 'draft-jennings-agentproto-mcp-over-moqt-01',
        agtp: 'draft-hood-agentproto-mcp-over-agtp-00',
        handoff: 'draft-srivastava-agentproto-handoff-context-02',
      },
    };
  }

  public openAgentProtoDialog(params: {
    workspaceId: string;
    dialogId?: string;
    parentBranchId?: string;
    transport?: AgentProtoTransport;
    agentId?: string;
    initialState?: Record<string, unknown>;
    forkNewBranch?: boolean;
  }):
    | { dialog: AgentProtoDialogBinding; workspace: PersistedWorkspace; branch: RealWorkspaceBranch }
    | { error: string; status: number; code?: string } {
    const ws = this.getWorkspace(params.workspaceId);
    if (!ws) return { error: 'Workspace not found.', status: 404, code: 'workspace_not_found' };

    const guards = this.getAgentProtoGuards();
    const totalDialogs = (
      this.db.prepare('SELECT COUNT(*) AS cnt FROM agentproto_dialogs').get() as { cnt: number }
    ).cnt;

    // Executable Contract 1: If (Active_Branches > maxActiveDialogs) then (Reject_New_Dialog)
    if (totalDialogs >= guards.maxActiveDialogs) {
      this.recordAgentProtoGuardEvent({
        contract: 'MAX_ACTIVE_DIALOGS',
        severity: 'critical',
        dialogId: params.dialogId ?? null,
        measuredValue: totalDialogs + 1,
        thresholdValue: guards.maxActiveDialogs,
        actionTaken: `Rejected new agentproto dialog: active count ${totalDialogs} reached hard cap (${guards.maxActiveDialogs}).`,
      });
      return {
        error: `Active dialog branch limit reached (${totalDialogs}/${guards.maxActiveDialogs}). Close an inactive dialog or raise maxActiveDialogs.`,
        status: 429,
        code: 'dialog_branch_limit_exceeded',
      };
    }

    let dialogId: string;
    try {
      dialogId = sanitizeDialogId(params.dialogId || `dlg-${crypto.randomBytes(4).toString('hex')}`);
    } catch (err) {
      return { error: err instanceof Error ? err.message : 'Invalid dialogId.', status: 400 };
    }

    if (this.getAgentProtoDialog(dialogId)) {
      return { error: `Dialog "${dialogId}" is already bound.`, status: 409, code: 'dialog_exists' };
    }

    const transport: AgentProtoTransport = params.transport ?? 'moqt-01';
    const agentId = (params.agentId?.trim() || 'planner-agent-01').slice(0, 64);

    let boundWorkspace = ws;
    let boundBranch: RealWorkspaceBranch;

    if (params.forkNewBranch !== false) {
      const branchName = `ap-${dialogId.toLowerCase().replace(/[^a-z0-9-_]/g, '-')}`.slice(0, 44);
      const forked = this.forkBranch(ws.id, {
        parentBranchId: params.parentBranchId ?? ws.branches[0]?.id,
        name: branchName,
        substrate: 'xfs-reflink-zfs',
      });
      if ('error' in forked) {
        return forked;
      }
      boundWorkspace = forked.workspace;
      boundBranch = forked.branch;
    } else {
      const found = this.getBranch(ws.id, params.parentBranchId ?? ws.branches[0]?.id ?? 'br-main');
      if (!found) return { error: 'Target branch not found.', status: 404 };
      boundWorkspace = found.workspace;
      boundBranch = found.branch;
    }

    const now = new Date().toISOString();
    const initialState: Record<string, unknown> = {
      dialogId,
      transport,
      ownerAgent: agentId,
      branchId: boundBranch.id,
      turn: 0,
      context: params.initialState ?? { goal: 'Atomic CoW dialog state initialized' },
    };

    const written = this.agentProtoManager.writeDialogRegion(dialogId, initialState);
    const chkId = `dchk-${crypto.randomBytes(3).toString('hex')}`;
    const snap = this.agentProtoManager.snapshotDialogRegion(dialogId, chkId);
    const branchCheckpointId = boundBranch.checkpoints[boundBranch.checkpoints.length - 1]?.id ?? 'chk-init';

    const coreCount = Math.max(1, os.cpus().length);
    const pinnedCoreId = guards.affinityPinningEnabled
      ? selectLeastLoadedCore(coreCount, this.computeCoreLoadMap())
      : 0;

    const checkpoints: DialogCheckpoint[] = [
      {
        id: chkId,
        branchCheckpointId,
        label: 'Initial Dialog CoW Bind',
        stateDigest: snap.stateDigest,
        regionBytes: snap.regionBytes,
        pagesMapped: snap.pagesMapped,
        snapshotUs: snap.snapshotUs,
        cowUsed: snap.cowUsed,
        createdAt: now,
      },
    ];

    const tokenPayload: HandoffTokenPayload = {
      spec: 'draft-srivastava-agentproto-handoff-context-02',
      dialogId,
      workspaceId: boundWorkspace.id,
      branchId: boundBranch.id,
      checkpointId: chkId,
      stateDigest: snap.stateDigest,
      pinnedCoreId,
      hopIndex: 0,
      transport,
      fromAgent: agentId,
      toAgent: agentId,
      issuedAt: now,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    };
    const handoffToken = signHandoffToken(tokenPayload);

    this.db
      .prepare(
        `INSERT INTO agentproto_dialogs (
          dialog_id, workspace_id, branch_id, branch_name, transport, agent_id,
          pinned_core_id, hop_index, state_digest, region_file_name, region_bytes,
          pages_mapped, cow_clone_us, cow_used, kernel_ref_count, last_ipi_latency_us,
          checkpoints_json, handoffs_json, latest_handoff_token, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        dialogId,
        boundWorkspace.id,
        boundBranch.id,
        boundBranch.name,
        transport,
        agentId,
        pinnedCoreId,
        0,
        snap.stateDigest,
        written.regionFileName,
        snap.regionBytes,
        snap.pagesMapped,
        snap.snapshotUs,
        snap.cowUsed || boundBranch.cowUsed ? 1 : 0,
        1,
        snap.snapshotUs,
        JSON.stringify(checkpoints),
        JSON.stringify([]),
        handoffToken,
        now,
        now
      );

    // Append initial entry to hash-chained event log for Tiered Log-Replay Recovery (RCPT-1327)
    this.agentProtoManager.appendStateLog(dialogId, params.initialState ?? {}, 'dchk-init');

    return {
      dialog: this.getAgentProtoDialog(dialogId)!,
      workspace: this.getWorkspace(boundWorkspace.id)!,
      branch: this.getBranch(boundWorkspace.id, boundBranch.id)!.branch,
    };
  }

  public writeAgentProtoDialogState(
    dialogId: string,
    nextState: Record<string, unknown>,
    label?: string
  ):
    | { dialog: AgentProtoDialogBinding; checkpoint: DialogCheckpoint; currentPageFaultRate: number }
    | { error: string; status: number; code?: string } {
    const existing = this.getAgentProtoDialog(dialogId);
    if (!existing) return { error: `Dialog "${dialogId}" not found.`, status: 404, code: 'dialog_not_found' };

    const guards = this.getAgentProtoGuards();
    const approxBytes = Buffer.byteLength(JSON.stringify(nextState), 'utf8');
    if (approxBytes > 128 * 1024) {
      return { error: 'Dialog state payload exceeds 128 KB per-turn limit.', status: 400 };
    }
    const pagesTouched = Math.max(1, Math.ceil((approxBytes + 8) / 4096));

    // Executable Contract 3: If (Page_Fault_Rate > maxPageFaultsPerSec) then (Throttle_Writes)
    const faultCheck = this.agentProtoManager.recordWritePageFaults(pagesTouched, guards.maxPageFaultsPerSec);
    if (!faultCheck.allowed) {
      this.recordAgentProtoGuardEvent({
        contract: 'COW_PAGE_FAULT_THROTTLE',
        severity: 'critical',
        dialogId,
        measuredValue: faultCheck.currentRate + pagesTouched,
        thresholdValue: guards.maxPageFaultsPerSec,
        actionTaken: `Throttled CoW state write on "${dialogId}" (${faultCheck.currentRate}/${guards.maxPageFaultsPerSec} faults/s).`,
      });
      return {
        error: `CoW page-fault storm guard active (${faultCheck.currentRate}/${guards.maxPageFaultsPerSec} faults/s). Retry shortly.`,
        status: 429,
        code: 'cow_page_fault_throttle',
      };
    }

    const written = this.agentProtoManager.writeDialogRegion(dialogId, nextState);
    const chkId = `dchk-${crypto.randomBytes(3).toString('hex')}`;
    const snap = this.agentProtoManager.snapshotDialogRegion(dialogId, chkId);
    // Record hash-chained log entry alongside CoW snapshot for tiered recovery equivalence
    this.agentProtoManager.appendStateLog(dialogId, nextState, chkId);
    const branchSnap = this.createManualSnapshot(
      existing.workspaceId,
      existing.branchId,
      label || `Dialog ${dialogId} state turn`
    );
    const branchCheckpointId =
      'checkpoint' in branchSnap
        ? branchSnap.checkpoint.id
        : existing.checkpoints[existing.checkpoints.length - 1]?.branchCheckpointId ?? 'chk-init';

    const now = new Date().toISOString();
    const checkpoint: DialogCheckpoint = {
      id: chkId,
      branchCheckpointId,
      label: label?.trim().slice(0, 64) || `State Turn #${existing.checkpoints.length}`,
      stateDigest: snap.stateDigest,
      regionBytes: snap.regionBytes,
      pagesMapped: snap.pagesMapped,
      snapshotUs: snap.snapshotUs,
      cowUsed: snap.cowUsed,
      createdAt: now,
    };

    const nextCheckpoints = [...existing.checkpoints, checkpoint].slice(-25);
    const tokenPayload: HandoffTokenPayload = {
      spec: 'draft-srivastava-agentproto-handoff-context-02',
      dialogId,
      workspaceId: existing.workspaceId,
      branchId: existing.branchId,
      checkpointId: chkId,
      stateDigest: snap.stateDigest,
      pinnedCoreId: existing.pinnedCoreId,
      hopIndex: existing.hopIndex,
      transport: existing.transport,
      fromAgent: existing.agentId,
      toAgent: existing.agentId,
      issuedAt: now,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    };
    const nextToken = signHandoffToken(tokenPayload);

    this.db
      .prepare(
        `UPDATE agentproto_dialogs SET
          state_digest = ?,
          region_bytes = ?,
          pages_mapped = ?,
          cow_clone_us = ?,
          kernel_ref_count = ?,
          checkpoints_json = ?,
          latest_handoff_token = ?,
          updated_at = ?
        WHERE dialog_id = ?`
      )
      .run(
        snap.stateDigest,
        written.regionBytes,
        written.pagesMapped,
        snap.snapshotUs,
        nextCheckpoints.length,
        JSON.stringify(nextCheckpoints),
        nextToken,
        now,
        dialogId
      );

    return {
      dialog: this.getAgentProtoDialog(dialogId)!,
      checkpoint,
      currentPageFaultRate: faultCheck.currentRate,
    };
  }

  public handoffAgentProtoDialog(
    dialogId: string,
    params: {
      targetAgent: string;
      transport?: AgentProtoTransport;
      handoffToken?: string;
    }
  ):
    | { dialog: AgentProtoDialogBinding; handoff: DialogHandoffRecord; nextToken: string; rebalanced: boolean }
    | { error: string; status: number; code?: string } {
    const existing = this.getAgentProtoDialog(dialogId);
    if (!existing) return { error: `Dialog "${dialogId}" not found.`, status: 404, code: 'dialog_not_found' };

    const t0 = performance.now();
    const tokenToVerify = params.handoffToken?.trim() || existing.latestHandoffToken;
    const verified = verifyHandoffToken(tokenToVerify);
    if (!verified.valid) {
      return { error: verified.error, status: 403, code: 'invalid_handoff_token' };
    }
    if (verified.payload.dialogId !== existing.dialogId) {
      return { error: 'Handoff token dialogId does not match target dialog.', status: 403, code: 'dialog_mismatch' };
    }

    const guards = this.getAgentProtoGuards();
    const targetAgent = params.targetAgent.trim().slice(0, 64);
    if (targetAgent.length < 2) {
      return { error: 'targetAgent name must be 2–64 characters.', status: 400 };
    }

    // Verify zero-drift binary state pointer directly from disk mmap region
    const liveRegion = this.agentProtoManager.readDialogRegion(dialogId);
    const handoffUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));

    let nextCoreId = existing.pinnedCoreId;
    let rebalanced = false;
    const coreCount = Math.max(1, os.cpus().length);

    // Executable Contract 2: If (IPI_Latency > ipiLatencyThresholdUs) then (Rebalance_Threads)
    if (guards.affinityPinningEnabled && handoffUs > guards.ipiLatencyThresholdUs && coreCount > 1) {
      nextCoreId = selectLeastLoadedCore(coreCount, this.computeCoreLoadMap(), existing.pinnedCoreId);
      rebalanced = nextCoreId !== existing.pinnedCoreId;
      if (rebalanced) {
        this.recordAgentProtoGuardEvent({
          contract: 'IPI_TLB_REBALANCE',
          severity: 'warning',
          dialogId,
          measuredValue: handoffUs,
          thresholdValue: guards.ipiLatencyThresholdUs,
          actionTaken: `Rebalanced "${dialogId}" thread affinity Core ${existing.pinnedCoreId} -> Core ${nextCoreId} after ${handoffUs} µs latency spike.`,
        });
      }
    }

    const nextHop = existing.hopIndex + 1;
    const transport = params.transport ?? existing.transport;
    const now = new Date().toISOString();

    const handoff: DialogHandoffRecord = {
      hopIndex: nextHop,
      fromAgent: existing.agentId,
      toAgent: targetAgent,
      transport,
      stateDigest: liveRegion.stateDigest,
      pinnedCoreId: nextCoreId,
      verifiedSignature: true,
      handoffUs,
      rebalanced,
      timestamp: now,
    };

    const nextHandoffs = [...existing.handoffs, handoff].slice(-25);
    const nextTokenPayload: HandoffTokenPayload = {
      spec: 'draft-srivastava-agentproto-handoff-context-02',
      dialogId,
      workspaceId: existing.workspaceId,
      branchId: existing.branchId,
      checkpointId: existing.checkpoints[existing.checkpoints.length - 1]?.id ?? 'dchk-init',
      stateDigest: liveRegion.stateDigest,
      pinnedCoreId: nextCoreId,
      hopIndex: nextHop,
      transport,
      fromAgent: existing.agentId,
      toAgent: targetAgent,
      issuedAt: now,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    };
    const nextToken = signHandoffToken(nextTokenPayload);

    this.db
      .prepare(
        `UPDATE agentproto_dialogs SET
          agent_id = ?,
          transport = ?,
          pinned_core_id = ?,
          hop_index = ?,
          state_digest = ?,
          last_ipi_latency_us = ?,
          handoffs_json = ?,
          latest_handoff_token = ?,
          updated_at = ?
        WHERE dialog_id = ?`
      )
      .run(
        targetAgent,
        transport,
        nextCoreId,
        nextHop,
        liveRegion.stateDigest,
        handoffUs,
        JSON.stringify(nextHandoffs),
        nextToken,
        now,
        dialogId
      );

    return {
      dialog: this.getAgentProtoDialog(dialogId)!,
      handoff,
      nextToken,
      rebalanced,
    };
  }

  public rollbackAgentProtoDialog(
    dialogId: string,
    checkpointId?: string
  ):
    | {
        dialog: AgentProtoDialogBinding;
        workspace: PersistedWorkspace;
        branch: RealWorkspaceBranch;
        restoredCheckpointId: string;
        rollbackUs: number;
      }
    | { error: string; status: number; code?: string } {
    const existing = this.getAgentProtoDialog(dialogId);
    if (!existing) return { error: `Dialog "${dialogId}" not found.`, status: 404, code: 'dialog_not_found' };

    const targetId = checkpointId || existing.checkpoints[0]?.id;
    const idx = existing.checkpoints.findIndex((c) => c.id === targetId);
    if (!targetId || idx === -1) {
      return { error: 'Dialog checkpoint not found.', status: 404, code: 'checkpoint_not_found' };
    }

    const targetCheckpoint = existing.checkpoints[idx];
    const guards = this.getAgentProtoGuards();
    const t0 = performance.now();

    // 1. Tiered State Recovery (RCPT-1327): CoW fast-path <= 128MB & <= 500us; else Log-Replay fallback
    const tierDecision = selectRecoveryTier({
      workspaceBytes: targetCheckpoint.regionBytes,
      observedCowLatencyUs: existing.cowCloneUs,
      memoryFragmentationPct: 0,
      guards,
    });
    const restoredRegion = this.agentProtoManager.restoreDialogTiered({
      dialogId,
      checkpointId: targetCheckpoint.id,
      workspaceBytes: targetCheckpoint.regionBytes,
      observedCowLatencyUs: existing.cowCloneUs,
      memoryFragmentationPct: 0,
      guards,
    });
    if (tierDecision.selectedTier === 'log_replay_fallback') {
      this.recordAgentProtoGuardEvent({
        contract: 'COW_LATENCY_LOG_FALLBACK',
        severity: 'warning',
        dialogId,
        measuredValue: existing.cowCloneUs,
        thresholdValue: guards.cowLatencyFallbackUs,
        actionTaken: `Tiered recovery routed "${dialogId}" to hash-chained log-replay (${tierDecision.reason}).`,
      });
    }

    // 2. Restore coupled ActiveCore SQLite branch snapshot atomically
    const branchRollback = this.rollbackBranch(
      existing.workspaceId,
      existing.branchId,
      targetCheckpoint.branchCheckpointId
    );
    if ('error' in branchRollback) {
      return branchRollback;
    }

    const totalRollbackUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
    const trimmedCheckpoints = existing.checkpoints.slice(0, idx + 1);
    const now = new Date().toISOString();

    const nextToken = signHandoffToken({
      spec: 'draft-srivastava-agentproto-handoff-context-02',
      dialogId,
      workspaceId: existing.workspaceId,
      branchId: existing.branchId,
      checkpointId: targetCheckpoint.id,
      stateDigest: restoredRegion.stateDigest,
      pinnedCoreId: existing.pinnedCoreId,
      hopIndex: existing.hopIndex,
      transport: existing.transport,
      fromAgent: existing.agentId,
      toAgent: existing.agentId,
      issuedAt: now,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    });

    this.db
      .prepare(
        `UPDATE agentproto_dialogs SET
          state_digest = ?,
          region_bytes = ?,
          pages_mapped = ?,
          kernel_ref_count = ?,
          checkpoints_json = ?,
          latest_handoff_token = ?,
          updated_at = ?
        WHERE dialog_id = ?`
      )
      .run(
        restoredRegion.stateDigest,
        restoredRegion.regionBytes,
        restoredRegion.pagesMapped,
        trimmedCheckpoints.length,
        JSON.stringify(trimmedCheckpoints),
        nextToken,
        now,
        dialogId
      );

    return {
      dialog: this.getAgentProtoDialog(dialogId)!,
      workspace: branchRollback.workspace,
      branch: branchRollback.branch,
      restoredCheckpointId: targetCheckpoint.id,
      rollbackUs: totalRollbackUs,
    };
  }

  public verifyAgentProtoDualPath(
    dialogId: string,
    checkpointId?: string
  ): DualPathEquivalenceReport | { error: string; status: number } {
    const existing = this.getAgentProtoDialog(dialogId);
    if (!existing) return { error: `Dialog "${dialogId}" not found.`, status: 404 };
    const targetId = checkpointId || existing.checkpoints[existing.checkpoints.length - 1]?.id;
    if (!targetId) return { error: 'No checkpoint available for dual-path verification.', status: 400 };
    return this.agentProtoManager.verifyDualPathEquivalence(dialogId, targetId);
  }

  public closeAgentProtoDialog(dialogId: string): { deleted: boolean; dialogId: string } {
    const existing = this.getAgentProtoDialog(dialogId);
    if (!existing) return { deleted: false, dialogId };
    this.db.prepare('DELETE FROM agentproto_dialogs WHERE dialog_id = ?').run(dialogId);
    this.agentProtoManager.deleteDialogFiles(dialogId);
    return { deleted: true, dialogId };
  }

  public runAgentProtoCowBenchmark(options?: {
    regionSizeMB?: number;
    iterations?: number;
    pinnedCoreId?: number;
  }): CowBenchmarkResult {
    const result = this.agentProtoManager.runRealCowBenchmark(options);
    this.lastCowBenchmark = result;
    return result;
  }

  // ==================== ATTENUATED DELEGATION & ATOMIC SPEND CAP (RCPT-1324) ====================

  private hydrateDelegatedTokenRow(row: Record<string, unknown>): DelegatedTokenRecord {
    const cap = Number(row.spend_cap_usd);
    const spent = Number(row.spent_usd);
    const expiresAt = String(row.expires_at);
    const expired = Date.now() > Date.parse(expiresAt) + CLOCK_SKEW_GRACE_SEC * 1000;
    return {
      jti: String(row.jti),
      parentJti: row.parent_jti ? String(row.parent_jti) : null,
      label: String(row.label),
      subjectAgent: String(row.subject_agent),
      owner: String(row.owner),
      workspaceId: String(row.workspace_id),
      branchId: String(row.branch_id),
      branchName: String(row.branch_name),
      spendCapUsd: cap,
      localFastCapUsd: Number(row.local_fast_cap_usd),
      spentUsd: spent,
      remainingUsd: Number(Math.max(0, cap - spent).toFixed(6)),
      delegationDepth: Number(row.delegation_depth),
      maxDelegationDepth: Number(row.max_delegation_depth),
      scopes: JSON.parse(String(row.scopes_json)) as DelegationScope[],
      riskTier: row.risk_tier === 'high' ? 'high' : 'normal',
      revoked: Number(row.revoked) === 1,
      revokedReason: row.revoked_reason ? String(row.revoked_reason) : null,
      requestCount: Number(row.request_count),
      localApprovedCount: Number(row.local_approved_count),
      centralApprovedCount: Number(row.central_approved_count),
      rejectedCount: Number(row.rejected_count),
      jwtToken: String(row.jwt_token),
      issuedAt: String(row.issued_at),
      expiresAt,
      expired,
    };
  }

  public getDelegatedToken(jti: string): DelegatedTokenRecord | null {
    const row = this.db
      .prepare('SELECT * FROM delegated_tokens WHERE jti = ? LIMIT 1')
      .get(jti) as Record<string, unknown> | undefined;
    return row ? this.hydrateDelegatedTokenRow(row) : null;
  }

  public getDelegationSummary(wsId?: string): DelegationSummary {
    const rows = (
      wsId
        ? this.db
            .prepare('SELECT * FROM delegated_tokens WHERE workspace_id = ? ORDER BY issued_at DESC')
            .all(wsId)
        : this.db.prepare('SELECT * FROM delegated_tokens ORDER BY issued_at DESC').all()
    ) as Record<string, unknown>[];

    const tokens = rows.map((r) => this.hydrateDelegatedTokenRow(r));
    const txRows = this.db
      .prepare('SELECT * FROM delegation_tx_log ORDER BY created_at DESC LIMIT 25')
      .all() as Record<string, unknown>[];

    const recentTransactions: DelegationTxEvent[] = txRows.map((t) => ({
      id: String(t.id),
      jti: String(t.jti),
      action: String(t.action),
      amountUsd: Number(t.amount_usd),
      authPath: t.auth_path === 'central_sync' ? 'central_sync' : 'local_stateless',
      decision: t.decision === 'approved' ? 'approved' : 'rejected',
      reason: String(t.reason),
      latencyUs: Number(t.latency_us),
      spentAfterUsd: Number(t.spent_after_usd),
      capUsd: Number(t.cap_usd),
      createdAt: String(t.created_at),
    }));

    return {
      tokens,
      activeCount: tokens.filter((t) => !t.revoked && !t.expired).length,
      revokedCount: tokens.filter((t) => t.revoked).length,
      totalAllocatedCapUsd: Number(tokens.reduce((acc, t) => acc + t.spendCapUsd, 0).toFixed(2)),
      totalSpentUsd: Number(tokens.reduce((acc, t) => acc + t.spentUsd, 0).toFixed(6)),
      recentTransactions,
      lastLoadTest: this.lastDelegationLoadTest,
      revocationCache: this.revocationCache.getMetrics(),
      clockSkewGraceSec: CLOCK_SKEW_GRACE_SEC,
      specs: {
        crossOwner: 'draft-curtis-agentproto-cross-owner-usecases-00',
        paceAuthz: 'draft-nandakumar-agentproto-pace-authz-00',
        tokenExchange: 'RFC 8693 OAuth 2.0 Token Exchange (HS256 Attenuated JWT + Tiered LRU/Bloom Revocation)',
      },
    };
  }

  public syncDelegationRevocationCache() {
    this.revocationCache.syncFromRevokedList(this.listRevokedTokenJtis());
    return this.revocationCache.getMetrics();
  }

  public mintDelegatedToken(params: {
    workspaceId: string;
    branchId: string;
    label?: string;
    subjectAgent: string;
    owner?: string;
    spendCapUsd: number;
    localFastCapUsd?: number;
    ttlMinutes: number;
    scopes?: DelegationScope[];
    maxDelegationDepth?: number;
    riskTier?: DelegationRiskTier;
    parentJti?: string;
  }): { token: DelegatedTokenRecord } | { error: string; status: number } {
    const found = this.getBranch(params.workspaceId, params.branchId);
    if (!found) return { error: 'Workspace or branch not found.', status: 404 };

    const spendCapUsd = Number(params.spendCapUsd);
    if (!Number.isFinite(spendCapUsd) || spendCapUsd < 0.01 || spendCapUsd > 10000) {
      return { error: 'spendCapUsd must be between $0.01 and $10,000.00.', status: 400 };
    }
    const ttlMinutes = Number(params.ttlMinutes);
    if (!Number.isFinite(ttlMinutes) || ttlMinutes < 1 || ttlMinutes > 1440) {
      return { error: 'ttlMinutes must be between 1 and 1440 minutes.', status: 400 };
    }
    const subjectAgent = params.subjectAgent.trim().slice(0, 64);
    if (subjectAgent.length < 2) {
      return { error: 'subjectAgent must be 2–64 characters.', status: 400 };
    }

    const scopes: DelegationScope[] =
      params.scopes && params.scopes.length > 0
        ? params.scopes.filter((s) => ALL_DELEGATION_SCOPES.includes(s))
        : ['sql:read', 'sql:write', 'python:run', 'mcp:call'];
    if (scopes.length === 0) {
      return { error: 'At least one valid delegation scope is required.', status: 400 };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = nowSec + Math.round(ttlMinutes * 60);
    let delegationDepth = 1;
    let maxDelegationDepth = Math.max(1, Math.min(5, Math.round(params.maxDelegationDepth ?? 3)));
    let parentJti: string | null = null;
    let owner = (params.owner?.trim() || found.workspace.claimedEmail || 'workspace-owner').slice(0, 80);

    if (params.parentJti) {
      const parent = this.getDelegatedToken(params.parentJti);
      if (!parent) return { error: 'Parent delegation token not found.', status: 404 };
      const att = validateSubDelegationAttenuation(
        {
          workspaceId: parent.workspaceId,
          branchId: parent.branchId,
          remainingUsd: parent.remainingUsd,
          expiresAtEpochSec: Math.floor(Date.parse(parent.expiresAt) / 1000),
          delegationDepth: parent.delegationDepth,
          maxDelegationDepth: parent.maxDelegationDepth,
          scopes: parent.scopes,
          revoked: parent.revoked,
        },
        {
          workspaceId: found.workspace.id,
          branchId: found.branch.id,
          spendCapUsd,
          expiresAtEpochSec: expSec,
          scopes,
        }
      );
      if (!att.ok) {
        return { error: att.error, status: 403 };
      }
      parentJti = parent.jti;
      delegationDepth = parent.delegationDepth + 1;
      maxDelegationDepth = parent.maxDelegationDepth;
      owner = parent.owner;
    }

    const localFastCapUsd =
      typeof params.localFastCapUsd === 'number' && Number.isFinite(params.localFastCapUsd)
        ? Number(Math.max(0.01, Math.min(spendCapUsd, params.localFastCapUsd)).toFixed(4))
        : Number(Math.min(0.25, spendCapUsd).toFixed(4));

    const jti = `del_${crypto.randomBytes(6).toString('hex')}`;
    const riskTier: DelegationRiskTier = params.riskTier === 'high' ? 'high' : 'normal';
    const claims: AttenuatedJwtClaims = {
      jti,
      iss: 'veklom-activecore-v3',
      sub: subjectAgent,
      owner,
      parent_jti: parentJti,
      workspace_id: found.workspace.id,
      branch_id: found.branch.id,
      spend_cap_usd: Number(spendCapUsd.toFixed(6)),
      local_fast_cap_usd: localFastCapUsd,
      delegation_depth: delegationDepth,
      max_delegation_depth: maxDelegationDepth,
      scopes,
      risk_tier: riskTier,
      iat: nowSec,
      exp: expSec,
      spec: 'draft-curtis-agentproto-cross-owner-usecases-00;draft-nandakumar-agentproto-pace-authz-00',
    };

    const jwtToken = signAttenuatedJwt(claims);
    const issuedAt = new Date(nowSec * 1000).toISOString();
    const expiresAt = new Date(expSec * 1000).toISOString();
    const label =
      params.label?.trim().slice(0, 64) ||
      `${subjectAgent} ($${spendCapUsd.toFixed(2)} · ${found.branch.name})`;

    this.db
      .prepare(
        `INSERT INTO delegated_tokens (
          jti, parent_jti, label, subject_agent, owner, workspace_id, branch_id, branch_name,
          spend_cap_usd, local_fast_cap_usd, spent_usd, delegation_depth, max_delegation_depth,
          scopes_json, risk_tier, revoked, revoked_reason, request_count, local_approved_count,
          central_approved_count, rejected_count, jwt_token, issued_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 0, NULL, 0, 0, 0, 0, ?, ?, ?)`
      )
      .run(
        jti,
        parentJti,
        label,
        subjectAgent,
        owner,
        found.workspace.id,
        found.branch.id,
        found.branch.name,
        claims.spend_cap_usd,
        localFastCapUsd,
        delegationDepth,
        maxDelegationDepth,
        JSON.stringify(scopes),
        riskTier,
        jwtToken,
        issuedAt,
        expiresAt
      );

    return { token: this.getDelegatedToken(jti)! };
  }

  public setDelegatedTokenRisk(jti: string, riskTier: DelegationRiskTier): DelegatedTokenRecord | null {
    const existing = this.getDelegatedToken(jti);
    if (!existing) return null;
    this.db.prepare('UPDATE delegated_tokens SET risk_tier = ? WHERE jti = ?').run(riskTier, jti);
    return this.getDelegatedToken(jti);
  }

  public revokeDelegatedToken(jti: string, reason?: string): DelegatedTokenRecord | null {
    const existing = this.getDelegatedToken(jti);
    if (!existing) return null;
    const cleanReason = reason?.trim().slice(0, 120) || 'Revoked by workspace owner';
    this.db
      .prepare('UPDATE delegated_tokens SET revoked = 1, revoked_reason = ? WHERE jti = ?')
      .run(cleanReason, jti);
    // Immediately insert into Tiered Revocation Cache (LRU + Dynamic Bloom Filter)
    this.revocationCache.recordRevocation(jti, cleanReason);
    return this.getDelegatedToken(jti);
  }

  private recordDelegationTx(tx: Omit<DelegationTxEvent, 'id' | 'createdAt'>): void {
    this.db
      .prepare(
        `INSERT INTO delegation_tx_log (
          id, jti, action, amount_usd, auth_path, decision, reason, latency_us, spent_after_usd, cap_usd, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        `dtx-${crypto.randomBytes(4).toString('hex')}`,
        tx.jti,
        tx.action,
        tx.amountUsd,
        tx.authPath,
        tx.decision,
        tx.reason,
        tx.latencyUs,
        tx.spentAfterUsd,
        tx.capUsd,
        new Date().toISOString()
      );
  }

  public authorizeDelegatedSpend(params: {
    jwtToken: string;
    workspaceId?: string;
    branchId?: string;
    requiredScope?: DelegationScope;
    requestCostUsd: number;
    action?: string;
    logTx?: boolean;
  }): DelegationAuthorizationResult {
    const t0 = performance.now();
    const cost = Number(Math.max(0, params.requestCostUsd).toFixed(6));

    // Step 1: Local stateless HS256 JWT validation + 5s clock-skew grace window
    const localCheck = verifyAttenuatedJwtLocal(params.jwtToken);
    if (!localCheck.valid) {
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      return {
        allowed: false,
        statusCode: 401,
        authPath: 'local_stateless',
        reason: localCheck.error,
        latencyUs,
        jti: null,
        spentAfterUsd: 0,
        remainingUsd: 0,
        capUsd: 0,
      };
    }

    const claims = localCheck.claims;
    const action = params.action || params.requiredScope || 'api.request';

    // Step 2: Enforce branch & workspace isolation lock
    if (params.workspaceId && params.workspaceId !== claims.workspace_id) {
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      return {
        allowed: false,
        statusCode: 403,
        authPath: 'local_stateless',
        reason: `Token locked to workspace "${claims.workspace_id}"; access to "${params.workspaceId}" denied.`,
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: 0,
        remainingUsd: 0,
        capUsd: claims.spend_cap_usd,
        claims,
      };
    }
    if (params.branchId && params.branchId !== claims.branch_id) {
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      return {
        allowed: false,
        statusCode: 403,
        authPath: 'local_stateless',
        reason: `Token locked to branch "${claims.branch_id}"; access to "${params.branchId}" denied.`,
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: 0,
        remainingUsd: 0,
        capUsd: claims.spend_cap_usd,
        claims,
      };
    }
    if (params.requiredScope && !claims.scopes.includes(params.requiredScope)) {
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      return {
        allowed: false,
        statusCode: 403,
        authPath: 'local_stateless',
        reason: `Missing required delegated scope "${params.requiredScope}".`,
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: 0,
        remainingUsd: 0,
        capUsd: claims.spend_cap_usd,
        claims,
      };
    }

    // Step 2b: Tiered Revocation Cache fast-path (LRU -> Dynamic Bloom Filter -> SQLite Oracle)
    const revCheck = this.revocationCache.checkRevocation(claims.jti, (id) => {
      const r = this.db
        .prepare('SELECT revoked, revoked_reason FROM delegated_tokens WHERE jti = ?')
        .get(id) as { revoked: number; revoked_reason: string | null } | undefined;
      return { revoked: r?.revoked === 1, reason: r?.revoked_reason ?? null, oracleReachable: true };
    });
    if (revCheck.revoked) {
      this.db.prepare('UPDATE delegated_tokens SET rejected_count = rejected_count + 1 WHERE jti = ?').run(claims.jti);
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      const reason = `Token revoked via ${revCheck.outcome} (${revCheck.reason || 'tiered revocation cache'}).`;
      if (params.logTx !== false) {
        this.recordDelegationTx({
          jti: claims.jti,
          action,
          amountUsd: cost,
          authPath: 'local_stateless',
          decision: 'rejected',
          reason,
          latencyUs,
          spentAfterUsd: 0,
          capUsd: claims.spend_cap_usd,
        });
      }
      return {
        allowed: false,
        statusCode: 403,
        authPath: 'local_stateless',
        reason,
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: 0,
        remainingUsd: 0,
        capUsd: claims.spend_cap_usd,
        claims,
        revocationCheck: revCheck.outcome,
      };
    }

    // Step 3: Fetch central token state (revocation, risk_tier, atomic spend counter)
    const row = this.db
      .prepare('SELECT spend_cap_usd, local_fast_cap_usd, spent_usd, risk_tier, revoked, revoked_reason FROM delegated_tokens WHERE jti = ?')
      .get(claims.jti) as
      | {
          spend_cap_usd: number;
          local_fast_cap_usd: number;
          spent_usd: number;
          risk_tier: string;
          revoked: number;
          revoked_reason: string | null;
        }
      | undefined;

    if (!row) {
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      return {
        allowed: false,
        statusCode: 401,
        authPath: 'central_sync',
        reason: 'Delegation token not found in central authorization ledger.',
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: 0,
        remainingUsd: 0,
        capUsd: claims.spend_cap_usd,
        claims,
        revocationCheck: revCheck.outcome,
      };
    }

    const effectiveRisk: DelegationRiskTier =
      row.risk_tier === 'high' || claims.risk_tier === 'high' ? 'high' : 'normal';
    const authPath = classifyTieredAuthPath({
      riskTier: effectiveRisk,
      requestCostUsd: cost,
      localFastCapUsd: row.local_fast_cap_usd,
      revoked: row.revoked === 1,
    });

    if (row.revoked === 1) {
      this.revocationCache.recordRevocation(claims.jti, row.revoked_reason || 'central revocation');
      this.db.prepare('UPDATE delegated_tokens SET rejected_count = rejected_count + 1 WHERE jti = ?').run(claims.jti);
      const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));
      const reason = `Token revoked (${row.revoked_reason || 'central revocation'}).`;
      if (params.logTx !== false) {
        this.recordDelegationTx({
          jti: claims.jti,
          action,
          amountUsd: cost,
          authPath: 'central_sync',
          decision: 'rejected',
          reason,
          latencyUs,
          spentAfterUsd: row.spent_usd,
          capUsd: row.spend_cap_usd,
        });
      }
      return {
        allowed: false,
        statusCode: 403,
        authPath: 'central_sync',
        reason,
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: row.spent_usd,
        remainingUsd: Number(Math.max(0, row.spend_cap_usd - row.spent_usd).toFixed(6)),
        capUsd: row.spend_cap_usd,
        claims,
        revocationCheck: revCheck.outcome,
      };
    }

    // Step 4: Executable Contract 2 — Atomic SQLite spend-cap increment (0.00% overspend)
    // If (current_spend + request_cost > cap) then (reject_request)
    const updateCol = authPath === 'central_sync' ? 'central_approved_count' : 'local_approved_count';
    const res = this.db
      .prepare(
        `UPDATE delegated_tokens
            SET spent_usd = ROUND(spent_usd + ?, 6),
                request_count = request_count + 1,
                ${updateCol} = ${updateCol} + 1
          WHERE jti = ?
            AND revoked = 0
            AND ROUND(spent_usd + ?, 6) <= ROUND(spend_cap_usd, 6)`
      )
      .run(cost, claims.jti, cost);

    const afterRow = this.db
      .prepare('SELECT spent_usd, spend_cap_usd FROM delegated_tokens WHERE jti = ?')
      .get(claims.jti) as { spent_usd: number; spend_cap_usd: number };

    const latencyUs = Math.max(1, Number(((performance.now() - t0) * 1000).toFixed(2)));

    if (Number(res.changes) === 0) {
      this.db.prepare('UPDATE delegated_tokens SET rejected_count = rejected_count + 1 WHERE jti = ?').run(claims.jti);
      const reason = `Hard spend cap exceeded: $${afterRow.spent_usd.toFixed(4)} + $${cost.toFixed(4)} > $${afterRow.spend_cap_usd.toFixed(2)}.`;
      if (params.logTx !== false) {
        this.recordDelegationTx({
          jti: claims.jti,
          action,
          amountUsd: cost,
          authPath,
          decision: 'rejected',
          reason,
          latencyUs,
          spentAfterUsd: afterRow.spent_usd,
          capUsd: afterRow.spend_cap_usd,
        });
      }
      return {
        allowed: false,
        statusCode: 402,
        authPath,
        reason,
        latencyUs,
        jti: claims.jti,
        spentAfterUsd: afterRow.spent_usd,
        remainingUsd: Number(Math.max(0, afterRow.spend_cap_usd - afterRow.spent_usd).toFixed(6)),
        capUsd: afterRow.spend_cap_usd,
        claims,
      };
    }

    const reason =
      authPath === 'central_sync'
        ? effectiveRisk === 'high'
          ? 'Approved via mandatory central synchronous check (high-risk token).'
          : `Approved via central synchronous check ($${cost.toFixed(2)} > local fast cap $${row.local_fast_cap_usd.toFixed(2)}).`
        : `Approved via local stateless HS256 check + atomic counter ($${cost.toFixed(4)} <= $${row.local_fast_cap_usd.toFixed(2)}).`;

    if (params.logTx !== false) {
      this.recordDelegationTx({
        jti: claims.jti,
        action,
        amountUsd: cost,
        authPath,
        decision: 'approved',
        reason,
        latencyUs,
        spentAfterUsd: afterRow.spent_usd,
        capUsd: afterRow.spend_cap_usd,
      });
    }

    return {
      allowed: true,
      statusCode: 200,
      authPath,
      reason,
      latencyUs,
      jti: claims.jti,
      spentAfterUsd: afterRow.spent_usd,
      remainingUsd: Number(Math.max(0, afterRow.spend_cap_usd - afterRow.spent_usd).toFixed(6)),
      capUsd: afterRow.spend_cap_usd,
      claims,
    };
  }

  /**
   * Executes the REAL RCPT-1324 Cheapest Disproving Experiment:
   * Runs up to 10,000 real HS256 JWT verifications + atomic SQLite spend-cap counter deductions
   * against a live $2.00 hard-capped token, measuring P50/P95/P99 ms and exact $0.00 overspend accuracy.
   */
  public runDelegationLoadTest(options?: {
    workspaceId?: string;
    totalRequests?: number;
    spendCapUsd?: number;
    requestCostUsd?: number;
  }): DelegationLoadTestResult {
    const ws = (options?.workspaceId ? this.getWorkspace(options.workspaceId) : null) ?? this.listWorkspaces().items[0];
    if (!ws) throw new Error('No workspace available for delegation load test.');
    const br = ws.branches[0];
    const totalRequests = Math.max(100, Math.min(10000, Math.round(options?.totalRequests ?? 10000)));
    const spendCapUsd = Number(Math.max(0.1, Math.min(100, options?.spendCapUsd ?? 2.0)).toFixed(2));
    const requestCostUsd = Number(Math.max(0.0005, Math.min(1, options?.requestCostUsd ?? 0.001)).toFixed(6));

    const minted = this.mintDelegatedToken({
      workspaceId: ws.id,
      branchId: br.id,
      label: `loadtest-${totalRequests}`,
      subjectAgent: 'loadtest-agent',
      spendCapUsd,
      localFastCapUsd: 0.25,
      ttlMinutes: 15,
      scopes: ['sql:read', 'mcp:call'],
    });
    if ('error' in minted) throw new Error(minted.error);
    const testToken = minted.token;

    const latenciesMs: number[] = [];
    const localVerifyUs: number[] = [];
    const revocationCheckUs: number[] = [];
    let approvedCount = 0;
    let rejectedCapCount = 0;
    let localFastPathCount = 0;
    let centralSyncCount = 0;

    // Prepare isolated tiered revocation cache populated with 1,000 revoked JTIs to test
    // real LRU + DynamicBloomFilter lookup latency, auto-resize (>90% capacity), and empirical FPR
    const benchCache = new TieredRevocationCache({ lruCapacity: 1024, initialBloomCapacity: 1000 });
    for (let r = 0; r < 950; r += 1) {
      benchCache.recordRevocation(`revoked-bench-${r}`, 'loadtest revocation');
    }
    const benchBloomMetricsAfterPopulate = benchCache.getMetrics();
    const bloomResizeTriggered = benchBloomMetricsAfterPopulate.bloomResizeCount > 0;

    // Test partition-mode LRU revocation block (oracle intentionally unavailable -> LRU must still block!)
    const partitionJti = 'revoked-bench-949';
    const partitionProbe = benchCache.checkRevocation(partitionJti, () => ({ revoked: false, oracleReachable: false }));
    const partitionLruBlockVerified = partitionProbe.revoked && partitionProbe.outcome === 'rejected_lru_cache';

    // Test strict 5-second NTP clock-skew guard (future iat +15s must be rejected)
    const nowSec = Math.floor(Date.now() / 1000);
    const skewedToken = signAttenuatedJwt({
      jti: 'skew-probe-jti',
      sub: 'skew-agent',
      iss: 'veklom-activecore-v3',
      owner: 'skew-owner',
      workspace_id: ws.id,
      branch_id: br.id,
      scopes: ['sql:read'],
      spend_cap_usd: 1.0,
      local_fast_cap_usd: 0.25,
      risk_tier: 'normal',
      delegation_depth: 0,
      max_delegation_depth: 1,
      parent_jti: null,
      iat: nowSec + 15,
      exp: nowSec + 300,
      spec: 'draft-curtis-agentproto-cross-owner-usecases-00;draft-nandakumar-agentproto-pace-authz-00',
    });
    const clockSkewRejectVerified = !verifyAttenuatedJwtLocal(skewedToken).valid;

    // Measure empirical Bloom false-positive rate across 10,000 non-revoked tokens
    const fprBloom = new DynamicBloomFilter(1000, 0.00005);
    for (let r = 0; r < 950; r += 1) {
      fprBloom.add(`revoked-fpr-${r}`);
    }
    let bloomFalsePositives = 0;
    const fprProbes = 10_000;
    for (let p = 0; p < fprProbes; p += 1) {
      if (fprBloom.mightContain(`clean-unrevoked-token-${p}`)) {
        bloomFalsePositives += 1;
      }
    }
    const bloomEmpiricalFprPct = Number(((bloomFalsePositives / fprProbes) * 100).toFixed(4));

    // Prepare tight atomic SQLite statements to benchmark true gateway + central counter throughput
    const atomicDeductStmt = this.db.prepare(
      `UPDATE delegated_tokens
          SET spent_usd = ROUND(spent_usd + ?, 6),
              request_count = request_count + 1
        WHERE jti = ?
          AND revoked = 0
          AND ROUND(spent_usd + ?, 6) <= ROUND(spend_cap_usd, 6)`
    );

    const tStart = performance.now();
    this.db.exec('BEGIN');
    try {
      for (let i = 0; i < totalRequests; i += 1) {
        const reqT0 = performance.now();
        // 1. Real HS256 HMAC-SHA256 signature + 5s NTP clock-skew verification on every request
        const v0 = performance.now();
        const verified = verifyAttenuatedJwtLocal(testToken.jwtToken);
        const v1 = performance.now();
        localVerifyUs.push((v1 - v0) * 1000);

        // 2. Real Tiered Revocation Cache check (LRU -> Dynamic Bloom Filter)
        const rc = benchCache.checkRevocation(testToken.jti, () => ({ revoked: false, oracleReachable: true }));
        revocationCheckUs.push(rc.lookupUs);

        if (!verified.valid || rc.revoked) {
          rejectedCapCount += 1;
          latenciesMs.push(performance.now() - reqT0);
          continue;
        }

        // Every 20th request simulates a high-value central check (5% central, 95% local fast-path)
        const isHighValue = i % 20 === 19;
        const cost = isHighValue ? Math.min(0.3, requestCostUsd * 10) : requestCostUsd;
        const pathKind = classifyTieredAuthPath({
          riskTier: verified.claims.risk_tier,
          requestCostUsd: cost,
          localFastCapUsd: verified.claims.local_fast_cap_usd,
          revoked: false,
        });
        if (pathKind === 'central_sync') centralSyncCount += 1;
        else localFastPathCount += 1;

        // 3. Real atomic SQLite spend-cap check & increment
        const res = atomicDeductStmt.run(cost, testToken.jti, cost);
        if (Number(res.changes) > 0) {
          approvedCount += 1;
        } else {
          rejectedCapCount += 1;
        }
        latenciesMs.push(performance.now() - reqT0);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    const totalDurationMs = Number(Math.max(0.1, performance.now() - tStart).toFixed(2));

    const finalRow = this.db
      .prepare('SELECT spent_usd FROM delegated_tokens WHERE jti = ?')
      .get(testToken.jti) as { spent_usd: number };
    const finalSpentUsd = Number(finalRow.spent_usd.toFixed(6));

    // Clean up ephemeral benchmark token so user token list stays clean
    this.db.prepare('DELETE FROM delegated_tokens WHERE jti = ?').run(testToken.jti);

    const overspendUsd = Number(Math.max(0, finalSpentUsd - spendCapUsd).toFixed(6));
    const spendCapAccuracyPct = overspendUsd === 0 ? 100 : Number(Math.max(0, 100 - (overspendUsd / spendCapUsd) * 100).toFixed(4));

    latenciesMs.sort((a, b) => a - b);
    localVerifyUs.sort((a, b) => a - b);
    revocationCheckUs.sort((a, b) => a - b);
    const pick = (arr: number[], p: number) =>
      Number(arr[Math.min(arr.length - 1, Math.max(0, Math.ceil((p / 100) * arr.length) - 1))].toFixed(4));

    const p50LatencyMs = pick(latenciesMs, 50);
    const p95LatencyMs = pick(latenciesMs, 95);
    const p99LatencyMs = pick(latenciesMs, 99);
    const localJwtVerifyP50Us = pick(localVerifyUs, 50);
    const localJwtVerifyP99Us = pick(localVerifyUs, 99);
    const revocationCheckP50Us = pick(revocationCheckUs, 50);
    const revocationCheckP99Us = pick(revocationCheckUs, 99);
    const throughputReqPerSec = Math.round((totalRequests / totalDurationMs) * 1000);

    const verdict = evaluateDelegationLoadTestDecision({
      p99LatencyMs,
      overspendUsd,
      localJwtVerifyP99Us,
      revocationCheckP99Us,
      bloomEmpiricalFprPct,
    });

    const result: DelegationLoadTestResult = {
      timestamp: new Date().toISOString(),
      totalRequests,
      requestCostUsd,
      spendCapUsd,
      approvedCount,
      rejectedCapCount,
      localFastPathCount,
      centralSyncCount,
      finalSpentUsd,
      overspendUsd,
      spendCapAccuracyPct,
      localJwtVerifyP50Us,
      localJwtVerifyP99Us,
      revocationCheckP50Us,
      revocationCheckP99Us,
      bloomEmpiricalFprPct,
      bloomFprProbeCount: fprProbes,
      bloomResizeTriggered,
      partitionLruBlockVerified,
      clockSkewRejectVerified,
      p50LatencyMs,
      p95LatencyMs,
      p99LatencyMs,
      throughputReqPerSec,
      totalDurationMs,
      decision: verdict.decision,
      decisionReason: verdict.reason,
      decisionRule:
        'KEEP if validation+revocation P99 < 500µs, Bloom FPR <= 0.01%, and $0.00 overspend; REVISE if FPR > 0.01%; KILL if > 1ms or overspend > $0',
    };
    this.lastDelegationLoadTest = result;
    return result;
  }

  public registerCleanup(fn: () => void): void {
    this.cleanupCallbacks.push(fn);
  }

  public close(): void {
    for (const fn of this.cleanupCallbacks) {
      try {
        fn();
      } catch {
        // ignore cleanup errors
      }
    }
    this.cleanupCallbacks = [];
    this.revocationCache.stopBackgroundSync();
    this.db.close();
  }
}
