/**
 * Veklom ActiveCore — Typed Frontend Client for Live /api/v3/* Control Plane
 */

import type {
  ActiveWorkspace,
  DbEngine,
  EcaRule,
  GpuSliceProfile,
  IsolationRuntime,
  StorageSubstrate,
} from '../models/activeFabricEngine';

export type ByocTransport = 'aws-privatelink' | 'gcp-psc' | 'azure-pl' | 'byom-metal';

export interface BranchTableSummary {
  name: string;
  rowCount: number;
}

export interface BranchDbInspection {
  dbFileName: string;
  fileSizeBytes: number;
  fileSizeKB: number;
  sha256: string;
  pageCount: number;
  pageSize: number;
  dataVersion: number;
  journalMode: string;
  tables: BranchTableSummary[];
  triggers: string[];
}

export interface RealBranchCheckpoint {
  id: string;
  label: string;
  createdAt: string;
  snapshotMs: number;
  fileSizeKB: number;
  rowCount: number;
  sha256: string;
}

export interface ClientWorkspaceBranch {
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

export interface ClientWorkspace {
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
  branches: ClientWorkspaceBranch[];
  ecaRules: EcaRule[];
}

export interface RealEcaEvent {
  id: number;
  ruleId: string;
  ruleName: string;
  rowId: string;
  actionTaken: string;
  createdAt: string;
}

export interface RealSqlExecutionResult {
  query: string;
  columns: string[];
  rows: Record<string, unknown>[];
  rowsAffected: number;
  truncated: boolean;
  mutated: boolean;
  durationUs: number;
  durationMs: number;
  ecaEventsFired: RealEcaEvent[];
  branchInspection: BranchDbInspection;
}

export interface PythonExecutionResult {
  fnName: string;
  pythonVersion: string;
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  outputTruncated: boolean;
  returnValue: unknown;
  durationMs: number;
  dbMutated: boolean;
}

export interface PortableOciBundle {
  fnName: string;
  imageRef: string;
  sourceSha256: string;
  dockerfile: string;
  k8sManifest: string;
}

export interface RuntimeGuardrailPolicy {
  sqlTimeoutMs: number;
  pythonTimeoutMs: number;
  maxResultRows: number;
  maxOutputKB: number;
  maxBranchesPerWorkspace: number;
  autoHibernateSec: number;
  readOnlyMode: boolean;
  enforceSpendCap: boolean;
}

export interface HostTelemetrySnapshot {
  hostname: string;
  platform: string;
  nodeVersion: string;
  cpuCores: number;
  cpuUtilPct: number;
  loadAvg1m: number;
  loadAvg5m: number;
  totalMemGB: number;
  usedMemGB: number;
  freeMemGB: number;
  memUtilPct: number;
  processRssMB: number;
  processHeapUsedMB: number;
  uptimeSec: number;
  branchDiskKB: number;
  executions: {
    sqlRuns: number;
    pythonRuns: number;
    errors: number;
    lastLatencyMs: number | null;
    p50LatencyMs: number | null;
    p95LatencyMs: number | null;
  };
}

export type MonitorSeverity = 'nominal' | 'warning' | 'critical';
export type Avx512ClockState = 'L0_NOMINAL' | 'L1_LIGHT_SIMD' | 'L2_HEAVY_AVX512_THROTTLE';

export interface CoreFrequencyReading {
  coreId: number;
  freqMHz: number;
  baselineMHz: number;
  dropPct: number;
  downclocked: boolean;
}

export interface FabricMonitorConfig {
  rssThresholdPct: number;
  downclockWarnPct: number;
  downclockCriticalPct: number;
  baselineFreqMHzOverride: number | null;
}

export interface FabricAlertEvent {
  id: string;
  timestamp: string;
  code: 'RSS_EXCEEDS_THRESHOLD' | 'AVX512_DOWNCLOCKING' | 'CPU_FREQ_DROP';
  severity: 'warning' | 'critical';
  message: string;
  nodeName: string;
  metrics: {
    rssPctOfPhysicalRam: number;
    minCoreFreqMHz: number;
    baselineFreqMHz: number;
    frequencyDropPct: number;
  };
}

export interface FabricMonitorEvaluation {
  timestamp: string;
  source: 'local-host' | 'remote-probe';
  nodeName: string;
  overallStatus: MonitorSeverity;
  memory: {
    physicalRamGB: number;
    rssMB: number;
    heapUsedMB: number;
    rssPctOfPhysicalRam: number;
    rssThresholdPct: number;
    headroomMB: number;
    rssViolation: boolean;
    severity: MonitorSeverity;
    statusMessage: string;
  };
  cpuFrequency: {
    freqSource: 'sysfs-cpufreq' | 'proc-cpuinfo' | 'os-cpus' | 'probe';
    coreCount: number;
    baselineFreqMHz: number;
    avgFreqMHz: number;
    minCoreFreqMHz: number;
    maxCoreFreqMHz: number;
    frequencyDropPct: number;
    avx512Capable: boolean;
    avx512Flags: string[];
    clockState: Avx512ClockState;
    avx512DownclockingFlagged: boolean;
    severity: MonitorSeverity;
    statusMessage: string;
    cores: CoreFrequencyReading[];
  };
  activeFlags: string[];
}

export interface FabricHistoryPoint {
  timestamp: string;
  rssPctOfPhysicalRam: number;
  rssMB: number;
  avgFreqMHz: number;
  minCoreFreqMHz: number;
  frequencyDropPct: number;
  rssViolation: boolean;
  avx512DownclockingFlagged: boolean;
}

export interface FabricMonitorSnapshot {
  current: FabricMonitorEvaluation;
  config: FabricMonitorConfig;
  history: FabricHistoryPoint[];
  alerts: FabricAlertEvent[];
  totalSamples: number;
}

export interface LiveTelemetryPayload {
  timestamp?: string;
  host: HostTelemetrySnapshot;
  counts: {
    workspaces: number;
    branches: number;
    auditEvents: number;
  };
  policy: RuntimeGuardrailPolicy;
  monitor?: FabricMonitorSnapshot;
}

export interface AuditEventRecord {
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

export interface BillingSummaryResponse {
  account: BillingAccount;
  paymentMethods: PaymentMethodRecord[];
  invoices: InvoiceRecord[];
  openBalanceUsd: number;
  stripeConfigured: boolean;
  plans?: Record<ActiveWorkspace['planTier'], { name: string; monthlyUsd: number; summary: string }>;
}

interface V3Envelope<T> {
  apiVersion: 'v3';
  requestId: string;
  timestamp: string;
  data: T;
  meta?: Record<string, unknown>;
}

export interface RawGetInspection {
  path: string;
  status: number;
  latencyMs: number;
  requestId: string | null;
  etag: string | null;
  body: unknown;
}

async function requestV3<T>(
  path: string,
  options?: { method?: string; body?: unknown; idempotencyKey?: string }
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Actor': 'client-os',
  };
  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options?.idempotencyKey) {
    headers['Idempotency-Key'] = options.idempotencyKey;
  }

  const res = await fetch(`/api/v3${path}`, {
    method: options?.method ?? 'GET',
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail =
      typeof payload?.detail === 'string'
        ? payload.detail
        : typeof payload?.title === 'string'
        ? payload.title
        : `Request failed (${res.status})`;
    throw new Error(detail);
  }
  return (payload as V3Envelope<T>).data;
}

export const v3Api = {
  async rawGet(relativePath: string): Promise<RawGetInspection> {
    const cleanPath = relativePath.startsWith('/') ? relativePath : `/${relativePath}`;
    const t0 = performance.now();
    const res = await fetch(`/api/v3${cleanPath}`, {
      method: 'GET',
      headers: { Accept: 'application/json', 'X-Actor': 'client-os-explorer' },
    });
    const latencyMs = Number((performance.now() - t0).toFixed(1));
    const body = await res.json().catch(() => ({}));
    return {
      path: `/api/v3${cleanPath}`,
      status: res.status,
      latencyMs,
      requestId: res.headers.get('x-request-id'),
      etag: res.headers.get('etag'),
      body,
    };
  },

  listWorkspaces(): Promise<ClientWorkspace[]> {
    return requestV3<ClientWorkspace[]>('/workspaces');
  },

  initWorkspace(params?: { name?: string; region?: ActiveWorkspace['region'] }): Promise<{
    workspace: ClientWorkspace;
    claimToken: string;
  }> {
    return requestV3('/workspaces/init', { method: 'POST', body: params ?? {} });
  },

  createWorkspace(params: { name: string; region: ActiveWorkspace['region'] }): Promise<{
    workspace: ClientWorkspace;
    claimToken: string;
  }> {
    return requestV3('/workspaces', { method: 'POST', body: params });
  },

  updateWorkspace(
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
  ): Promise<ClientWorkspace> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}`, { method: 'PATCH', body: patch });
  },

  claimWorkspace(wsId: string, email: string): Promise<ClientWorkspace> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/claim`, {
      method: 'POST',
      body: { email },
    });
  },

  forkBranch(
    wsId: string,
    params: {
      parentBranchId: string;
      name: string;
      isolation: IsolationRuntime;
      gpuProfile: GpuSliceProfile;
      substrate: StorageSubstrate;
      engines?: DbEngine[];
    }
  ): Promise<{ workspace: ClientWorkspace; branch: ClientWorkspaceBranch }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches`, {
      method: 'POST',
      body: params,
    });
  },

  createSnapshot(
    wsId: string,
    branchId: string,
    label?: string
  ): Promise<{ workspace: ClientWorkspace; branch: ClientWorkspaceBranch; checkpoint: RealBranchCheckpoint }> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/snapshots`,
      { method: 'POST', body: { label } }
    );
  },

  deleteBranch(wsId: string, branchId: string): Promise<{ workspace: ClientWorkspace; deletedId: string }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}`, {
      method: 'DELETE',
    });
  },

  rollbackBranch(
    wsId: string,
    branchId: string,
    checkpointId: string
  ): Promise<{ workspace: ClientWorkspace; branch: ClientWorkspaceBranch; rollbackMs: number }> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/rollback`,
      { method: 'POST', body: { checkpointId } }
    );
  },

  promoteBranch(
    wsId: string,
    branchId: string
  ): Promise<{ workspace: ClientWorkspace; mainBranch: ClientWorkspaceBranch; promoteMs: number }> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/promote`,
      { method: 'POST', body: {} }
    );
  },

  setBranchPower(
    wsId: string,
    branchId: string,
    action: 'hibernate' | 'resume'
  ): Promise<{ workspace: ClientWorkspace; branch: ClientWorkspaceBranch }> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/${action}`,
      { method: 'POST', body: {} }
    );
  },

  execSql(
    wsId: string,
    branchId: string,
    query: string
  ): Promise<{
    workspace: ClientWorkspace;
    branch: ClientWorkspaceBranch;
    result: RealSqlExecutionResult;
    runCostUsd: number;
  }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/sql`, {
      method: 'POST',
      body: { query },
    });
  },

  runPython(
    wsId: string,
    branchId: string,
    code: string
  ): Promise<{
    workspace: ClientWorkspace;
    branch: ClientWorkspaceBranch;
    execution: PythonExecutionResult;
    runCostUsd: number;
  }> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/functions/run`,
      { method: 'POST', body: { code } }
    );
  },

  compileOci(wsId: string, branchId: string, code: string, fnName?: string): Promise<PortableOciBundle> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/oci/compile`,
      { method: 'POST', body: { code, fnName } }
    );
  },

  toggleEcaRule(wsId: string, ruleId: string, enabled: boolean): Promise<ClientWorkspace> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/eca-rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: { enabled },
    });
  },

  async callMcpTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const res = await fetch('/api/v3/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: Date.now(),
        method: 'tools/call',
        params: { name, arguments: args },
      }),
    });
    return (await res.json()) as Record<string, unknown>;
  },

  addAllowlistDomain(wsId: string, domain: string): Promise<ClientWorkspace> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/egress-allowlist`, {
      method: 'POST',
      body: { domain },
    });
  },

  removeAllowlistDomain(wsId: string, domain: string): Promise<ClientWorkspace> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/egress-allowlist/${encodeURIComponent(domain)}`,
      { method: 'DELETE' }
    );
  },

  getAuditLog(wsId: string, limit = 25): Promise<AuditEventRecord[]> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/audit-log?limit=${limit}`);
  },

  getGuardrails(): Promise<{ policy: RuntimeGuardrailPolicy }> {
    return requestV3('/guardrails');
  },

  updateGuardrails(patch: Partial<RuntimeGuardrailPolicy>): Promise<{ policy: RuntimeGuardrailPolicy }> {
    return requestV3('/guardrails', { method: 'PATCH', body: patch });
  },

  getTelemetry(): Promise<LiveTelemetryPayload> {
    return requestV3('/telemetry/pod');
  },

  getMonitor(): Promise<FabricMonitorSnapshot> {
    return requestV3('/monitor');
  },

  updateMonitorConfig(patch: Partial<FabricMonitorConfig>): Promise<FabricMonitorSnapshot> {
    return requestV3('/monitor/config', { method: 'PATCH', body: patch });
  },

  clearMonitorAlerts(): Promise<FabricMonitorSnapshot> {
    return requestV3('/monitor/alerts', { method: 'DELETE' });
  },

  getBilling(wsId: string): Promise<BillingSummaryResponse> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing`);
  },

  createStripeCheckout(wsId: string, amountUsd: number): Promise<{ sessionId: string; checkoutUrl: string }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing/checkout`, {
      method: 'POST',
      body: { amountUsd },
    });
  },

  updateBillingSettings(
    wsId: string,
    patch: {
      billingEmail?: string;
      monthlySpendCapUsd?: number;
      autoReloadEnabled?: boolean;
      autoReloadThresholdUsd?: number;
      autoReloadAmountUsd?: number;
    }
  ): Promise<BillingSummaryResponse> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing`, {
      method: 'PATCH',
      body: patch,
    });
  },

  addPaymentMethod(
    wsId: string,
    params: {
      type: 'card' | 'ach';
      brand: string;
      last4: string;
      expMonth: number;
      expYear: number;
      cardholderName: string;
      setDefault?: boolean;
    }
  ): Promise<BillingSummaryResponse> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing/payment-methods`, {
      method: 'POST',
      body: params,
    });
  },

  setDefaultPaymentMethod(wsId: string, pmId: string): Promise<BillingSummaryResponse> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/billing/payment-methods/${encodeURIComponent(pmId)}/default`,
      { method: 'POST', body: {} }
    );
  },

  removePaymentMethod(wsId: string, pmId: string): Promise<BillingSummaryResponse> {
    return requestV3(
      `/workspaces/${encodeURIComponent(wsId)}/billing/payment-methods/${encodeURIComponent(pmId)}`,
      { method: 'DELETE' }
    );
  },

  subscribePlan(
    wsId: string,
    planTier: ActiveWorkspace['planTier'],
    paymentMethodId?: string
  ): Promise<{ workspace: ClientWorkspace; billing: BillingSummaryResponse; invoice: InvoiceRecord | null }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing/subscribe`, {
      method: 'POST',
      body: { planTier, paymentMethodId },
    });
  },

  topUpCredits(
    wsId: string,
    amountUsd: number,
    paymentMethodId?: string
  ): Promise<{ billing: BillingSummaryResponse; invoice: InvoiceRecord }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing/topup`, {
      method: 'POST',
      body: { amountUsd, paymentMethodId },
    });
  },

  payBalanceOrInvoice(
    wsId: string,
    params?: { invoiceId?: string; paymentMethodId?: string; useCredits?: boolean }
  ): Promise<{ billing: BillingSummaryResponse; paidAmountUsd: number; settledInvoiceIds: string[] }> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/billing/pay`, {
      method: 'POST',
      body: params ?? {},
    });
  },

  // ==================== PROTOCOL MESH & 4TH ABI CLIENT METHODS ====================

  getAgentProtoDialogs(wsId?: string): Promise<Record<string, any>> {
    const q = wsId ? `?workspaceId=${encodeURIComponent(wsId)}` : '';
    return requestV3(`/agentproto/dialogs${q}`);
  },
  openAgentProtoDialog(body: {
    workspaceId: string;
    dialogId?: string;
    parentDialogId?: string;
    parentBranchId?: string;
    transport?: 'moqt-01' | 'agtp-00' | 'http-sse';
    agentId?: string;
    forkNewBranch?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/agentproto/dialogs', { method: 'POST', body });
  },
  handoffAgentProtoDialog(
    dialogId: string,
    body: { targetAgent: string; handoffToken?: string }
  ): Promise<Record<string, any>> {
    return requestV3(`/agentproto/dialogs/${encodeURIComponent(dialogId)}/handoff`, { method: 'POST', body });
  },
  rollbackAgentProtoDialog(dialogId: string, checkpointId?: string): Promise<Record<string, any>> {
    return requestV3(`/agentproto/dialogs/${encodeURIComponent(dialogId)}/rollback`, {
      method: 'POST',
      body: { checkpointId },
    });
  },
  runAgentProtoBenchmark(body?: { regionSizeMB?: number; iterations?: number }): Promise<Record<string, any>> {
    return requestV3('/agentproto/benchmark', { method: 'POST', body: body ?? {} });
  },

  getMultiHopSummary(): Promise<Record<string, any>> {
    return requestV3('/agentproto/multihop');
  },
  createSpeculativeCheckpoint(body: {
    workspaceId: string;
    branchId: string;
    dialogId?: string;
    operationType: 'sql' | 'python';
    payload: string;
  }): Promise<Record<string, any>> {
    return requestV3('/agentproto/checkpoints', { method: 'POST', body });
  },
  resolveSpeculativeCheckpoint(
    checkpointId: string,
    decision: 'approve' | 'deny' | 'approve_with_modifications',
    modifiedPayload?: string
  ): Promise<Record<string, any>> {
    return requestV3(`/agentproto/checkpoints/${encodeURIComponent(checkpointId)}/resolve`, {
      method: 'POST',
      body: { decision, modifiedPayload },
    });
  },
  cancelDialogTree(dialogId: string): Promise<Record<string, any>> {
    return requestV3(`/agentproto/dialogs/${encodeURIComponent(dialogId)}/cancel`, { method: 'POST', body: {} });
  },
  getDialogProvenance(dialogId: string): Promise<Record<string, any>> {
    return requestV3(`/agentproto/dialogs/${encodeURIComponent(dialogId)}/provenance`);
  },
  runCascadeBenchmark(): Promise<Record<string, any>> {
    return requestV3('/agentproto/cascade-benchmark', { method: 'POST', body: {} });
  },

  getDelegations(wsId?: string): Promise<Record<string, any>> {
    const q = wsId ? `?workspaceId=${encodeURIComponent(wsId)}` : '';
    return requestV3(`/agentproto/delegations${q}`);
  },
  mintDelegation(body: {
    workspaceId: string;
    branchId: string;
    subjectAgent: string;
    spendCapUsd: number;
    ttlMinutes: number;
    parentJti?: string;
    riskTier?: 'normal' | 'high';
  }): Promise<Record<string, any>> {
    return requestV3('/agentproto/delegations', { method: 'POST', body });
  },
  authorizeDelegation(body: {
    jwtToken: string;
    workspaceId?: string;
    branchId?: string;
    requestCostUsd: number;
    action?: string;
  }): Promise<Record<string, any>> {
    return requestV3('/agentproto/delegations/authorize', { method: 'POST', body });
  },
  setDelegationRisk(jti: string, riskTier: 'normal' | 'high'): Promise<Record<string, any>> {
    return requestV3(`/agentproto/delegations/${encodeURIComponent(jti)}/risk`, {
      method: 'PATCH',
      body: { riskTier },
    });
  },
  revokeDelegation(jti: string, reason?: string): Promise<Record<string, any>> {
    return requestV3(`/agentproto/delegations/${encodeURIComponent(jti)}/revoke`, {
      method: 'POST',
      body: { reason },
    });
  },
  runDelegationLoadTest(body?: { totalRequests?: number; spendCapUsd?: number; requestCostUsd?: number }): Promise<Record<string, any>> {
    return requestV3('/agentproto/delegations/load-test', { method: 'POST', body: body ?? {} });
  },

  getDawnDiscovery(): Promise<Record<string, any>> {
    return requestV3('/dawn/discovery');
  },
  registerDawnPeer(body: {
    commonName: string;
    role: 'llm-endpoint' | 'activecore-pod' | 'branch-replica' | 'seed-node';
    useRogueCert?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/dawn/peers', { method: 'POST', body });
  },
  runDawnExperiment(trials = 10): Promise<Record<string, any>> {
    return requestV3('/dawn/experiment', { method: 'POST', body: { trials } });
  },

  getAttestationStatus(): Promise<Record<string, any>> {
    return requestV3('/attestation/status');
  },
  signAttestation(reportedRssOverrideBytes?: number): Promise<Record<string, any>> {
    return requestV3('/attestation/sign', {
      method: 'POST',
      body: reportedRssOverrideBytes !== undefined ? { reportedRssOverrideBytes } : {},
    });
  },
  verifyAttestation(jwt: string): Promise<Record<string, any>> {
    return requestV3('/attestation/verify', { method: 'POST', body: { jwt } });
  },
  runAttestationBenchmark(trials = 300): Promise<Record<string, any>> {
    return requestV3('/attestation/benchmark', { method: 'POST', body: { trials } });
  },

  getTransportStatus(): Promise<Record<string, any>> {
    return requestV3('/transport/status');
  },
  encodeBinaryFrame(body: { streamClass?: 'TOOL_CALL' | 'TELEMETRY'; extraBytes?: number }): Promise<Record<string, any>> {
    return requestV3('/transport/encode-frame', { method: 'POST', body });
  },
  runTransportBenchmark(body?: { toolCalls?: number; telemetryBursts?: number; simulatedLoadMbps?: number }): Promise<Record<string, any>> {
    return requestV3('/transport/benchmark', { method: 'POST', body: body ?? {} });
  },

  getMmuStatus(): Promise<Record<string, any>> {
    return requestV3('/mmu/status');
  },
  allocateMmuSegment(body: {
    label: string;
    sizeBytes: number;
    protection?: 'PROT_READ' | 'PROT_NONE' | 'PROT_READ_WRITE';
  }): Promise<Record<string, any>> {
    return requestV3('/mmu/segments', { method: 'POST', body });
  },
  protectMmuSegment(segmentId: string, protection: 'PROT_READ' | 'PROT_NONE' | 'PROT_READ_WRITE'): Promise<Record<string, any>> {
    return requestV3(`/mmu/segments/${encodeURIComponent(segmentId)}/protect`, {
      method: 'PATCH',
      body: { protection },
    });
  },
  testMmuFault(segmentId: string): Promise<Record<string, any>> {
    return requestV3(`/mmu/segments/${encodeURIComponent(segmentId)}/test-fault`, { method: 'POST', body: {} });
  },
  runMmuBenchmark(body?: { pages?: number; iterations?: number }): Promise<Record<string, any>> {
    return requestV3('/mmu/benchmark', { method: 'POST', body: body ?? {} });
  },

  getBranchManifest(wsId: string, branchId: string): Promise<Record<string, any>> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/manifest`);
  },
  verifyBranchManifest(wsId: string, branchId: string, manifest: Record<string, any>): Promise<Record<string, any>> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/manifest/verify`, {
      method: 'POST',
      body: { manifest },
    });
  },
  setBranchRetention(
    wsId: string,
    branchId: string,
    retention_policy: 'persistent' | 'ephemeral_wipe_on_close'
  ): Promise<Record<string, any>> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/retention`, {
      method: 'PATCH',
      body: { retention_policy },
    });
  },
  ephemeralWipeBranch(wsId: string, branchId: string): Promise<Record<string, any>> {
    return requestV3(`/workspaces/${encodeURIComponent(wsId)}/branches/${encodeURIComponent(branchId)}/ephemeral-wipe`, {
      method: 'POST',
      body: {},
    });
  },
  runCacheScrubBenchmark(body?: { bufferBytes?: number; sessionVmaBytes?: number; iterations?: number }): Promise<Record<string, any>> {
    return requestV3('/fabric/cache-scrub-benchmark', { method: 'POST', body: body ?? {} });
  },
  getVmaSupervisor(): Promise<Record<string, any>> {
    return requestV3('/fabric/vma-supervisor');
  },
  verifyDualPath(dialogId: string, checkpointId?: string): Promise<Record<string, any>> {
    return requestV3(`/agentproto/dialogs/${encodeURIComponent(dialogId)}/verify-dual-path`, {
      method: 'POST',
      body: checkpointId ? { checkpointId } : {},
    });
  },
  syncDelegationRevocation(): Promise<Record<string, any>> {
    return requestV3('/agentproto/delegations/revocation-sync', { method: 'POST', body: {} });
  },
  testInferenceIntegrityHeader(body?: { requestId?: string; enclaveMemoryUtilizationPct?: number }): Promise<Record<string, any>> {
    return requestV3('/attestation/inference-header', { method: 'POST', body: body ?? {} });
  },
  getShadowStatus(): Promise<Record<string, any>> {
    return requestV3('/shadow/status');
  },
  toggleShadowVerifier(enabled: boolean): Promise<Record<string, any>> {
    return requestV3('/shadow/toggle', { method: 'POST', body: { enabled } });
  },
  runShadowBenchmark(body?: { benignCount?: number; adversarialCount?: number }): Promise<Record<string, any>> {
    return requestV3('/shadow/benchmark', { method: 'POST', body: body ?? {} });
  },
  getXo11Status(): Promise<Record<string, any>> {
    return requestV3('/xo11/status');
  },
  wrapXo11Envelope(body: { controlInstruction?: string; externalData?: string }): Promise<Record<string, any>> {
    return requestV3('/xo11/wrap', { method: 'POST', body });
  },
  runXo11Benchmark(payloadCount = 1000): Promise<Record<string, any>> {
    return requestV3('/xo11/benchmark', { method: 'POST', body: { payloadCount } });
  },
  getXo12Status(): Promise<Record<string, any>> {
    return requestV3('/xo12/status');
  },
  dispatchXo12Packet(body?: { contextSlot?: number; allocationType?: 'PREALLOCATED_PINNED' | 'DYNAMIC'; simulatedQueueDepth?: number }): Promise<Record<string, any>> {
    return requestV3('/xo12/dispatch', { method: 'POST', body: body ?? {} });
  },
  runXo12Benchmark(iterations = 2000): Promise<Record<string, any>> {
    return requestV3('/xo12/benchmark', { method: 'POST', body: { iterations } });
  },
  explainRooflinePlacement(body: {
    operatorName: string;
    arithmeticIntensityFlopsPerByte: number;
    branchDivergencePct: number;
    payloadBytes?: number;
  }): Promise<Record<string, any>> {
    return requestV3('/fabric/placement-explain', { method: 'POST', body });
  },
  runFabricAudit(body?: {
    incumbentStack?: string;
    observedSmActivePct?: number;
    regionMultiplier?: number;
  }): Promise<Record<string, any>> {
    return requestV3('/fabric/audit', { method: 'POST', body: body ?? {} });
  },

  // Upgrades 10–30 Client APIs
  getGnomLedgerStatus(): Promise<Record<string, any>> {
    return requestV3('/gnomledger/status');
  },
  runGnomLedgerPreFlight(body?: { dialogId?: string; payload?: string; isMutation?: boolean }): Promise<Record<string, any>> {
    return requestV3('/gnomledger/preflight', { method: 'POST', body: body ?? {} });
  },
  runGnomLedgerBenchmark(iterations = 500): Promise<Record<string, any>> {
    return requestV3('/gnomledger/benchmark', { method: 'POST', body: { iterations } });
  },

  getPreforkStatus(): Promise<Record<string, any>> {
    return requestV3('/prefork/status');
  },
  dispatchPreforkTask(body?: { dialogId?: string; diffPayload?: string; simulateUnauthorizedWrite?: boolean }): Promise<Record<string, any>> {
    return requestV3('/prefork/dispatch', { method: 'POST', body: body ?? {} });
  },
  runPreforkBenchmark(iterations = 40): Promise<Record<string, any>> {
    return requestV3('/prefork/benchmark', { method: 'POST', body: { iterations } });
  },
  runTransactionalCowBenchmark(trials = 20): Promise<Record<string, any>> {
    return requestV3('/prefork/transactional-benchmark', { method: 'POST', body: { trials } });
  },
  runHybridCancelBenchmark(nodeCount = 10): Promise<Record<string, any>> {
    return requestV3('/agentproto/hybrid-cancel-benchmark', { method: 'POST', body: { nodeCount } });
  },

  getProvenanceStatus(): Promise<Record<string, any>> {
    return requestV3('/provenance/status');
  },
  runProvenanceBenchmark(signatureCount = 10000): Promise<Record<string, any>> {
    return requestV3('/provenance/benchmark', { method: 'POST', body: { signatureCount } });
  },

  getOutcomesStatus(): Promise<Record<string, any>> {
    return requestV3('/outcomes/status');
  },
  runOutcomesBenchmark(trials = 200): Promise<Record<string, any>> {
    return requestV3('/outcomes/benchmark', { method: 'POST', body: { trials } });
  },

  runDualTrackQuicBenchmark(body?: { toolCalls?: number; telemetryFrames?: number; bandwidthCapMbps?: number }): Promise<Record<string, any>> {
    return requestV3('/transport/dual-track-benchmark', { method: 'POST', body: body ?? {} });
  },
  runDynamicPidBenchmark(body?: { samples?: number; peakRttMs?: number }): Promise<Record<string, any>> {
    return requestV3('/transport/dynamic-pid-benchmark', { method: 'POST', body: body ?? {} });
  },
  runPidDrainBenchmark(body?: { samples?: number; linkCapacityMbps?: number }): Promise<Record<string, any>> {
    return requestV3('/transport/pid-drain-benchmark', { method: 'POST', body: body ?? {} });
  },

  runMpkBenchmark(body?: { pages?: number; iterations?: number }): Promise<Record<string, any>> {
    return requestV3('/mmu/mpk-benchmark', { method: 'POST', body: body ?? {} });
  },
  runKvPinnedBenchmark(body?: { trials?: number; blockSizeBytes?: number; poolSlots?: number }): Promise<Record<string, any>> {
    return requestV3('/mmu/kv-pinned-benchmark', { method: 'POST', body: body ?? {} });
  },
  runMultiTenantMpkBenchmark(body?: { tenantCount?: number; iterations?: number }): Promise<Record<string, any>> {
    return requestV3('/mmu/mpk-tenant-benchmark', { method: 'POST', body: body ?? {} });
  },

  getBiscuitStatus(): Promise<Record<string, any>> {
    return requestV3('/biscuit/status');
  },
  issueBiscuitToken(body?: { subject?: string; workspaceId?: string; branchId?: string; budgetUsd?: number; maxHops?: number; ttlSec?: number }): Promise<Record<string, any>> {
    return requestV3('/biscuit/issue', { method: 'POST', body: body ?? {} });
  },
  attenuateBiscuitToken(body: { parentToken: string; attenuator?: string; budgetUsd?: number; maxHops?: number }): Promise<Record<string, any>> {
    return requestV3('/biscuit/attenuate', { method: 'POST', body });
  },
  verifyBiscuitToken(body: { token: string; workspaceId?: string; branchId?: string; requestedCostUsd?: number; requiredScope?: string }): Promise<Record<string, any>> {
    return requestV3('/biscuit/verify', { method: 'POST', body });
  },
  runBiscuitBenchmark(iterations = 1000): Promise<Record<string, any>> {
    return requestV3('/biscuit/benchmark', { method: 'POST', body: { iterations } });
  },
  runKineticCommitBenchmark(iterations = 120): Promise<Record<string, any>> {
    return requestV3('/biscuit/kinetic-commit-benchmark', { method: 'POST', body: { iterations } });
  },

  getHomeostaticStatus(): Promise<Record<string, any>> {
    return requestV3('/monitor/homeostatic');
  },
  runHomeostaticBenchmark(trials = 600): Promise<Record<string, any>> {
    return requestV3('/monitor/homeostatic/benchmark', { method: 'POST', body: { trials } });
  },

  getTieredSyncStatus(): Promise<Record<string, any>> {
    return requestV3('/dawn/tiered-sync/status');
  },
  runTieredSyncBenchmark(packetLossPct = 20): Promise<Record<string, any>> {
    return requestV3('/dawn/tiered-sync/benchmark', { method: 'POST', body: { packetLossPct } });
  },
  runSequenceBufferBenchmark(operations = 2500): Promise<Record<string, any>> {
    return requestV3('/dawn/tiered-sync/sequence-benchmark', { method: 'POST', body: { operations } });
  },

  getFirewallStatus(): Promise<Record<string, any>> {
    return requestV3('/firewall/status');
  },
  runFirewallAuditBenchmark(ruleCount = 600): Promise<Record<string, any>> {
    return requestV3('/firewall/audit-benchmark', { method: 'POST', body: { ruleCount } });
  },
  runWfpGenCounterBenchmark(ruleCount = 1000): Promise<Record<string, any>> {
    return requestV3('/firewall/wfp-gencounter-benchmark', { method: 'POST', body: { ruleCount } });
  },

  getEpycStatus(): Promise<Record<string, any>> {
    return requestV3('/epyc/status');
  },
  runEpycDensityBenchmark(steps = 40): Promise<Record<string, any>> {
    return requestV3('/epyc/density-benchmark', { method: 'POST', body: { steps } });
  },
  runMemoryWallAudit(body?: {
    observedSmActivePct?: number;
    observedHbmBandwidthUtilPct?: number;
    speculativeAcceptanceRatePct?: number;
  }): Promise<Record<string, any>> {
    return requestV3('/fabric/memory-wall-audit', { method: 'POST', body: body ?? {} });
  },
  getUcxRdmaStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/ucx-rdma/status');
  },
  runUcxRdmaBenchmark(body?: { iterations?: number; payloadBytes?: number }): Promise<Record<string, any>> {
    return requestV3('/fabric/ucx-rdma-benchmark', { method: 'POST', body: body ?? {} });
  },
  getSinglePodLeanStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/single-pod/status');
  },
  runSinglePodLoadTest(body?: {
    requestsAt80PctLoad?: number;
    concurrency?: number;
    sustainedUtilizationPct?: number;
    modelAccuracyMet?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/fabric/single-pod/load-test', { method: 'POST', body: body ?? {} });
  },
  getByomStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/byom/status');
  },
  runByomBenchmark(iterations = 160): Promise<Record<string, any>> {
    return requestV3('/fabric/byom/benchmark', { method: 'POST', body: { iterations } });
  },
  getUserSpaceRingStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/userspace-ring/status');
  },
  runUserSpaceRingBenchmark(iterations = 200): Promise<Record<string, any>> {
    return requestV3('/fabric/userspace-ring/benchmark', { method: 'POST', body: { iterations } });
  },
  getByocFundingStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/byoc-funding/status');
  },
  runByocFundingEvaluation(body?: {
    standardTierClients?: number;
    premiumTierClients?: number;
    monthsElapsed?: number;
    operationalOverheadPctOfRevenue?: number;
    probeRequests?: number;
  }): Promise<Record<string, any>> {
    return requestV3('/fabric/byoc-funding/evaluate', { method: 'POST', body: body ?? {} });
  },
  getTeeAttestationStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/tee-attestation/status');
  },
  runTeeAttestationBenchmark(iterations = 32): Promise<Record<string, any>> {
    return requestV3('/fabric/tee-attestation/benchmark', { method: 'POST', body: { iterations } });
  },
  getBoundedStateStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/bounded-state/status');
  },
  runBoundedStateBenchmark(turns = 100): Promise<Record<string, any>> {
    return requestV3('/fabric/bounded-state/benchmark', { method: 'POST', body: { turns } });
  },
  getAtomicStateStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/atomic-state/status');
  },
  runAtomicStateBenchmark(swaps = 1000): Promise<Record<string, any>> {
    return requestV3('/fabric/atomic-state/benchmark', { method: 'POST', body: { swaps } });
  },
  getPidSyncStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/pid-sync/status');
  },
  runPidSyncBenchmark(cycles = 240): Promise<Record<string, any>> {
    return requestV3('/fabric/pid-sync/benchmark', { method: 'POST', body: { cycles } });
  },
  getDeadBandPollingStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/deadband-polling/status');
  },
  runDeadBandPollingBenchmark(cycles = 300): Promise<Record<string, any>> {
    return requestV3('/fabric/deadband-polling/benchmark', { method: 'POST', body: { cycles } });
  },
  getPccKernelStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/pcc-kernel/status');
  },
  runPccKernelBenchmark(validCount = 120, adversarialCount = 120): Promise<Record<string, any>> {
    return requestV3('/fabric/pcc-kernel/benchmark', {
      method: 'POST',
      body: { validCount, adversarialCount },
    });
  },
  getRcuInvariantsStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/rcu-invariants/status');
  },
  runRcuInvariantsBenchmark(updates = 25, verifications = 250): Promise<Record<string, any>> {
    return requestV3('/fabric/rcu-invariants/benchmark', {
      method: 'POST',
      body: { updates, verifications },
    });
  },
  getCowShearPinStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/cow-shearpin/status');
  },
  runCowShearPinBenchmark(agentCount = 1000): Promise<Record<string, any>> {
    return requestV3('/fabric/cow-shearpin/benchmark', {
      method: 'POST',
      body: { agentCount },
    });
  },
  getPerCoreBitmaskStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/percore-bitmask/status');
  },
  runPerCoreBitmaskBenchmark(concurrentAgents = 1024): Promise<Record<string, any>> {
    return requestV3('/fabric/percore-bitmask/benchmark', {
      method: 'POST',
      body: { concurrentAgents },
    });
  },
  getNumaRcuBitmaskStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/numa-rcu-bitmask/status');
  },
  runNumaRcuBitmaskBenchmark(): Promise<Record<string, any>> {
    return requestV3('/fabric/numa-rcu-bitmask/benchmark', {
      method: 'POST',
      body: {},
    });
  },
  getLandlockEphemeralStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/landlock-ephemeral/status');
  },
  runLandlockEphemeralBenchmark(cycles = 200): Promise<Record<string, any>> {
    return requestV3('/fabric/landlock-ephemeral/benchmark', {
      method: 'POST',
      body: { cycles },
    });
  },
  getPinnedVmaPolicyStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/pinned-vma-policy/status');
  },
  runPinnedVmaPolicyBenchmark(iterations = 400): Promise<Record<string, any>> {
    return requestV3('/fabric/pinned-vma-policy/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getStaticRingCasStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/static-ring-cas/status');
  },
  runStaticRingCasBenchmark(updates = 10000): Promise<Record<string, any>> {
    return requestV3('/fabric/static-ring-cas/benchmark', {
      method: 'POST',
      body: { updates },
    });
  },
  getManifestSealStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/manifest-seal/status');
  },
  runManifestSealBenchmark(trials = 120): Promise<Record<string, any>> {
    return requestV3('/fabric/manifest-seal/benchmark', {
      method: 'POST',
      body: { trials },
    });
  },
  getJcsParityStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/jcs-parity/status');
  },
  runJcsParityBenchmark(iterations = 200): Promise<Record<string, any>> {
    return requestV3('/fabric/jcs-parity/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getStaticSchemaStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/static-schema/status');
  },
  runStaticSchemaBenchmark(iterations = 100000): Promise<Record<string, any>> {
    return requestV3('/fabric/static-schema/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getHomeostaticRssStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/homeostatic-rss/status');
  },
  runHomeostaticRssBenchmark(iterations = 400): Promise<Record<string, any>> {
    return requestV3('/fabric/homeostatic-rss/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getPidCircuitBreakerStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/pid-circuit-breaker/status');
  },
  runPidCircuitBreakerBenchmark(trials = 250, burstSpikeRateMBps = 1024): Promise<Record<string, any>> {
    return requestV3('/fabric/pid-circuit-breaker/benchmark', {
      method: 'POST',
      body: { trials, burstSpikeRateMBps },
    });
  },
  getCostGatingStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/cost-gating/status');
  },
  runCostGatingBenchmark(iterations = 1000): Promise<Record<string, any>> {
    return requestV3('/fabric/cost-gating/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getCowCryptoShredStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/cow-crypto-shred/status');
  },
  runCowCryptoShredBenchmark(iterations = 500, payloadBytes = 262144): Promise<Record<string, any>> {
    return requestV3('/fabric/cow-crypto-shred/benchmark', {
      method: 'POST',
      body: { iterations, payloadBytes },
    });
  },
  getHybridAbiGovernorStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/hybrid-abi-governor/status');
  },
  runHybridAbiGovernorBenchmark(trials = 600, samplingIntervalMs = 100): Promise<Record<string, any>> {
    return requestV3('/fabric/hybrid-abi-governor/benchmark', {
      method: 'POST',
      body: { trials, samplingIntervalMs },
    });
  },
  getThermalHysteresisStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/thermal-hysteresis/status');
  },
  runThermalHysteresisBenchmark(samples = 6000, hysteresisGapC = 3.5): Promise<Record<string, any>> {
    return requestV3('/fabric/thermal-hysteresis/benchmark', {
      method: 'POST',
      body: { samples, hysteresisGapC },
    });
  },
  getFtlCryptoShredStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/ftl-crypto-shred/status');
  },
  runFtlCryptoShredBenchmark(iterations = 25, payloadBytes = 262144): Promise<Record<string, any>> {
    return requestV3('/fabric/ftl-crypto-shred/benchmark', {
      method: 'POST',
      body: { iterations, payloadBytes },
    });
  },
  getAtomicWipeTxStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/atomic-wipe-tx/status');
  },
  runAtomicWipeTxBenchmark(iterations = 250): Promise<Record<string, any>> {
    return requestV3('/fabric/atomic-wipe-tx/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getLockWatchdogStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/lock-watchdog/status');
  },
  runLockWatchdogBenchmark(runs = 1000): Promise<Record<string, any>> {
    return requestV3('/fabric/lock-watchdog/benchmark', {
      method: 'POST',
      body: { runs },
    });
  },
  getXfsCgroupNodeStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/xfs-cgroup-node/status');
  },
  runXfsCgroupNodeBenchmark(cloneCount = 100, concurrency = 10): Promise<Record<string, any>> {
    return requestV3('/fabric/xfs-cgroup-node/benchmark', {
      method: 'POST',
      body: { cloneCount, concurrency },
    });
  },
  getShearPinAdmissionStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/shear-pin-admission/status');
  },
  runShearPinAdmissionBenchmark(iterations = 400): Promise<Record<string, any>> {
    return requestV3('/fabric/shear-pin-admission/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  createClaimableWorkspace(name?: string, region: 'us-east-1' | 'eu-central-1' | 'ap-south-1' = 'us-east-1'): Promise<Record<string, any>> {
    return requestV3('/workspaces/claimable', {
      method: 'POST',
      body: { name, region },
    });
  },
  getDualWedgeStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/dual-wedge/status');
  },
  runDualWedgeBenchmark(activationTrials = 30): Promise<Record<string, any>> {
    return requestV3('/fabric/dual-wedge/benchmark', {
      method: 'POST',
      body: { activationTrials },
    });
  },
  getForklessPidRdbStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/forkless-pid-rdb/status');
  },
  runForklessPidRdbBenchmark(writeBurstMultiplier = 5, recordsPerBurst = 200): Promise<Record<string, any>> {
    return requestV3('/fabric/forkless-pid-rdb/benchmark', {
      method: 'POST',
      body: { writeBurstMultiplier, recordsPerBurst },
    });
  },
  evaluateFalsificationGates(overrides?: Record<string, number | boolean>): Promise<Record<string, any>> {
    return requestV3('/fabric/falsification-gates/evaluate', {
      method: 'POST',
      body: overrides ?? {},
    });
  },
  getXfsAgShardingStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/xfs-ag-sharding/status');
  },
  runXfsAgShardingBenchmark(opsCount = 250, agCount = 8): Promise<Record<string, any>> {
    return requestV3('/fabric/xfs-ag-sharding/benchmark', {
      method: 'POST',
      body: { opsCount, agCount },
    });
  },
  getCowRoGateStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/cow-ro-gate/status');
  },
  runCowRoGateBenchmark(iterations = 150): Promise<Record<string, any>> {
    return requestV3('/fabric/cow-ro-gate/benchmark', {
      method: 'POST',
      body: { iterations },
    });
  },
  getWasmTriggersStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/wasm-triggers/status');
  },
  runWasmTriggersBenchmark(batchIterations = 200_000): Promise<Record<string, any>> {
    return requestV3('/fabric/wasm-triggers/benchmark', {
      method: 'POST',
      body: { batchIterations },
    });
  },
  getStaticPinnedBucketStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/static-pinned-bucket/status');
  },
  runStaticPinnedBucketBenchmark(
    iterations = 200,
    poolSlotLimit = 128,
    concurrentBurstRequests = 1000
  ): Promise<Record<string, any>> {
    return requestV3('/fabric/static-pinned-bucket/benchmark', {
      method: 'POST',
      body: { iterations, poolSlotLimit, concurrentBurstRequests },
    });
  },
  getRooflineSnapshotMgrStatus(): Promise<Record<string, any>> {
    return requestV3('/fabric/roofline-snapshot-mgr/status');
  },
  decideArithmeticIntensity(payload: {
    workloadName: string;
    totalFlops?: number;
    totalBytesMoved?: number;
    arithmeticIntensityOverride?: number;
    intensityThresholdFlopsPerByte?: number;
    datasetSizeMB: number;
    activeLogicalDatasetMB?: number;
  }): Promise<Record<string, any>> {
    return requestV3('/fabric/roofline-snapshot-mgr/decide', {
      method: 'POST',
      body: payload,
    });
  },
  runRooflineSnapshotMgrBenchmark(
    intensityThresholdFlopsPerByte = 12.1,
    snapshots = 40
  ): Promise<Record<string, any>> {
    return requestV3('/fabric/roofline-snapshot-mgr/benchmark', {
      method: 'POST',
      body: { intensityThresholdFlopsPerByte, snapshots },
    });
  },
  getJurisdictionsOverview(): Promise<JurisdictionOverviewResponse> {
    return requestV3('/jurisdictions/overview');
  },
  setPrimaryJurisdiction(
    primaryJurisdiction: JurisdictionCode,
    monitoredJurisdictions?: JurisdictionCode[]
  ): Promise<JurisdictionOverviewResponse> {
    return requestV3('/jurisdictions/active', {
      method: 'POST',
      body: { primaryJurisdiction, monitoredJurisdictions },
    });
  },
  updateJurisdictionWorkerConfig(patch: {
    enabled?: boolean;
    autoApplyUpdates?: boolean;
    autoRemediateWorkspace?: boolean;
    pollIntervalMs?: number;
  }): Promise<JurisdictionOverviewResponse> {
    return requestV3('/jurisdictions/worker/config', {
      method: 'POST',
      body: patch,
    });
  },
  triggerJurisdictionScan(): Promise<{
    scanSummary: {
      trigger: string;
      scannedAt: string;
      cycleNumber: number;
      feedsChecked: number;
      liveVerifiedCount: number;
      updatesAppliedCount: number;
      offlineFallbackCount: number;
    };
    overview: JurisdictionOverviewResponse;
  }> {
    return requestV3('/jurisdictions/worker/scan', {
      method: 'POST',
      body: {},
    });
  },
  evaluateCrossBorderTransfer(payload: {
    source: JurisdictionCode;
    destination: JurisdictionCode;
    dataClassification: 'public' | 'personal-pii' | 'financial-regulated' | 'sovereign-classified';
    hasStandardContractualClauses: boolean;
    hasPrimaryLocalCopy: boolean;
  }): Promise<CrossBorderTransferResponse> {
    return requestV3('/jurisdictions/evaluate-transfer', {
      method: 'POST',
      body: payload,
    });
  },
  evaluateVulnSla(payload: {
    jurisdiction: JurisdictionCode;
    severity: 'critical' | 'high' | 'medium' | 'low';
    activelyExploited: boolean;
    workingExploitAvailable: boolean;
    internetFacing: boolean;
  }): Promise<VulnerabilitySlaResponse> {
    return requestV3('/jurisdictions/evaluate-vuln-sla', {
      method: 'POST',
      body: payload,
    });
  },
  getDesktopPackageManifest(): Promise<DesktopPackageManifestResponse> {
    return requestV3('/packaging/desktop-manifest');
  },
  getQuicUdpStatus(): Promise<QuicUdpTransportStatusResponse> {
    return requestV3('/transport/quic-udp');
  },
  runQuicUdpProbe(packets = 40): Promise<{
    probe: QuicUdpProbeResponse;
    status: QuicUdpTransportStatusResponse;
  }> {
    return requestV3('/transport/quic-udp/probe', {
      method: 'POST',
      body: { packets },
    });
  },
  getSwitchboardOverview(params?: {
    cpuUtilPct?: number;
    migUtilPct?: number;
    byocSharePct?: number;
  }): Promise<Record<string, any>> {
    const qs = new URLSearchParams();
    if (params?.cpuUtilPct !== undefined) qs.set('cpuUtilPct', String(params.cpuUtilPct));
    if (params?.migUtilPct !== undefined) qs.set('migUtilPct', String(params.migUtilPct));
    if (params?.byocSharePct !== undefined) qs.set('byocSharePct', String(params.byocSharePct));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestV3(`/switchboard/overview${suffix}`);
  },
  updateSwitchboardMode(patch: {
    mode?: 'local_sovereign' | 'cloud_burst' | 'hybrid_split';
    vaultFrozen?: boolean;
    writeFenceArmed?: boolean;
    maxAllowanceUsdc?: number;
    primaryNetwork?: 'base' | 'solana' | 'polygon' | 'algorand';
  }): Promise<Record<string, any>> {
    return requestV3('/switchboard/mode', { method: 'PATCH', body: patch });
  },
  evaluateBucketBProposal(payload: {
    proposalId?: string;
    amountUsdc: number;
    lineageIntact?: boolean;
    schemaValid?: boolean;
    verifierPassed?: boolean;
    driftScore?: number;
    hardwareKeyApproved?: boolean;
    egressRequested?: boolean;
    rawPayload?: Record<string, unknown>;
  }): Promise<Record<string, any>> {
    return requestV3('/switchboard/bucket-b/evaluate', { method: 'POST', body: payload });
  },
  evaluateSovereignArbitrage(payload: {
    workload: string;
    supplyTier: string;
    sensitivity: string;
    egressGbPerGpuHr?: number;
    ontarioOffPeakUlo?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/switchboard/arbitrage/evaluate', { method: 'POST', body: payload });
  },
  getX402ChallengePreview(priceUsdc = 0.05): Promise<Record<string, any>> {
    return requestV3(`/x402/challenge?preview=true&priceUsdc=${encodeURIComponent(String(priceUsdc))}`);
  },
  settleX402Payment(payload: {
    route?: string;
    network: 'base' | 'solana' | 'polygon' | 'algorand';
    payer?: string;
    amountUsdc: number;
    nonce?: string;
    hardwareKeyApproved?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/x402/settle', { method: 'POST', body: payload });
  },
  runSmartBridgeCompletion(payload: {
    model: string;
    prompt: string;
    hardwareKeyApproved?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/smartbridge/chat/completions', { method: 'POST', body: payload });
  },
  getIsmProfiles(): Promise<Record<string, any>> {
    return requestV3('/compliance/ism-profiles');
  },
  getIsmLiveAudit(): Promise<Record<string, any>> {
    return requestV3('/compliance/ism-live-audit');
  },
  verifyAuditLogChain(): Promise<Record<string, any>> {
    return requestV3('/compliance/ism-audit/verify-log-chain');
  },
  getBundledYe1Cert(): Promise<Record<string, any>> {
    return requestV3('/compliance/pki/ye1');
  },
  inspectPkiCertificate(certificate: string, label = 'custom-cert'): Promise<Record<string, any>> {
    return requestV3('/compliance/pki/inspect', { method: 'POST', body: { certificate, label } });
  },
  assessAiTaskRisk(payload: {
    taskSummary: string;
    dataSensitivity: string;
    authorityScope: string;
    autonomyLevel: string;
    consequenceSeverity: string;
  }): Promise<Record<string, any>> {
    return requestV3('/ai-security/assess-risk', { method: 'POST', body: payload });
  },
  scanPromptInjection(content: string, sourceTag = 'external-proposal'): Promise<Record<string, any>> {
    return requestV3('/ai-security/scan-injection', { method: 'POST', body: { content, sourceTag } });
  },
  verifyAiOutputEvidence(payload: {
    claimText: string;
    citedSourceUrlOrDoc: string;
    groundingVerified: boolean;
    applicabilityVerified: boolean;
    completenessVerified: boolean;
    highImpactUse: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/ai-security/verify-evidence', { method: 'POST', body: payload });
  },
  listShadowAiTools(): Promise<{ tools: Record<string, any>[] }> {
    return requestV3('/ai-security/shadow-tools');
  },
  registerShadowAiTool(payload: {
    name: string;
    category: string;
    approved: boolean;
    oauthScopes?: string[];
    trainingOptOutVerified?: boolean;
  }): Promise<Record<string, any>> {
    return requestV3('/ai-security/shadow-tools', { method: 'POST', body: payload });
  },
  revokeShadowAiTool(toolId: string): Promise<Record<string, any>> {
    return requestV3(`/ai-security/shadow-tools/${encodeURIComponent(toolId)}/revoke`, {
      method: 'POST',
      body: {},
    });
  },
  getWindowsNetworkPosture(): Promise<Record<string, any>> {
    return requestV3('/network/windows-posture');
  },
  updateWindowsNetworkPosture(patch: Record<string, unknown>): Promise<Record<string, any>> {
    return requestV3('/network/windows-posture', { method: 'PATCH', body: patch });
  },
};

export type JurisdictionCode = 'CA' | 'US' | 'EU' | 'ASIA' | 'AU' | 'RU';

export interface JurisdictionControlItem {
  id: string;
  framework: string;
  title: string;
  category: 'privacy' | 'ai-governance' | 'cryptography' | 'vulnerability-sla' | 'supply-chain' | 'residency';
  enforcedAutomatically: boolean;
  requirement: string;
}

export interface JurisdictionProfileItem {
  code: JurisdictionCode;
  name: string;
  regionGroup: string;
  isDefaultHome: boolean;
  primaryResidencyRegion: string;
  breachNotificationSlaHours: number;
  breachSlaSummary: string;
  pqcMigrationDeadlineYear: number;
  cryptoProfile: string;
  aiGovernanceSummary: string;
  baselineRevision: string;
  baselineEffectiveDate: string;
  liveRevision: string;
  autoAppliedUpdatesCount: number;
  lastVerifiedAt: string | null;
  frameworks: string[];
  controls: JurisdictionControlItem[];
}

export interface FeedCheckItem {
  feedId: string;
  jurisdiction: JurisdictionCode;
  authority: string;
  label: string;
  url: string;
  checkedAt: string;
  status: 'LIVE_VERIFIED' | 'UPDATED_AUTO_APPLIED' | 'CACHED_OFFLINE_FALLBACK' | 'PENDING';
  httpStatus: number | null;
  latencyMs: number | null;
  etag: string | null;
  lastModified: string | null;
  contentSha256: string | null;
  detectedTitle: string | null;
  note: string;
}

export interface JurisdictionUpdateEventItem {
  id: string;
  jurisdiction: JurisdictionCode;
  eventType: string;
  summary: string;
  revision: string;
  receiptSha256: string;
  createdAt: string;
}

export interface DesktopArtifactItem {
  id: string;
  fileName: string;
  relativePath: string;
  kind: string;
  description: string;
  sizeBytes: number;
  sha256: string;
  downloadUrl: string;
}

export interface DiscoveredPolicyRuleItem {
  ruleId: string;
  jurisdiction: JurisdictionCode;
  feedId: string;
  authority: string;
  title: string;
  category: 'kev-advisory' | 'regulatory-revision' | 'privacy-guidance';
  severity: 'critical' | 'high' | 'info';
  revisionTag: string;
  autoEnforced: boolean;
  summary: string;
  discoveredAt: string;
  lastSeenAt: string;
}

export interface AutopilotStatusItem {
  zeroMaintenanceActive: boolean;
  activeWorkspaceRegion: string;
  activeWorkspaceJurisdiction: JurisdictionCode;
  autoEnforcedJurisdictions: JurisdictionCode[];
  autoDiscoveredRulesCount: number;
  cacheLookupUs: number;
  cacheHit: boolean;
  statusHeadline: string;
}

export type DesktopOsPlatform = 'windows' | 'macos' | 'linux';

export interface DesktopDownloadTargetItem {
  id: string;
  os: DesktopOsPlatform;
  osLabel: string;
  arch: 'x64' | 'arm64' | 'universal';
  archLabel: string;
  format: string;
  title: string;
  subtitle: string;
  fileName: string;
  mimeType: string;
  availableOnDisk: boolean;
  sizeBytes: number | null;
  sha256: string | null;
  downloadUrl: string;
  buildCommand: string;
  recommended?: boolean;
}

export interface DesktopPackageManifestResponse {
  appName: string;
  version: string;
  generatedAt: string;
  primaryHomeJurisdiction: JurisdictionCode;
  nativeBuildReady: boolean;
  windowsNativeSetupExeUrl: string;
  windowsNativePortableExeUrl: string;
  windowsOneClickExeUrl: string;
  windowsZipBundleUrl: string;
  windowsInstallerTarget: string;
  innoSetupTarget: string;
  buildCommandWindows: string;
  pwaInstallable: boolean;
  ismSupplyChainControls: string[];
  downloadTargets: DesktopDownloadTargetItem[];
  artifacts: DesktopArtifactItem[];
  sbomSummary: {
    specVersion: string;
    componentCount: number;
    productionDependencies: number;
    devDependencies: number;
  };
  cbomSummary: {
    tlsMinimum: string;
    symmetricCipher: string;
    hashAlgorithms: string[];
    pqcRoadmapAlgorithms: string[];
    pqcDeadlineYear: number;
  };
}

export interface JurisdictionOverviewResponse {
  config: {
    enabled: boolean;
    autoApplyUpdates: boolean;
    autoRemediateWorkspace: boolean;
    pollIntervalMs: number;
    primaryJurisdiction: JurisdictionCode;
    monitoredJurisdictions: JurisdictionCode[];
  };
  workerState: {
    running: boolean;
    scanning: boolean;
    lastScanAt: string | null;
    totalScanCycles: number;
    nextPollInSec: number;
  };
  autopilot: AutopilotStatusItem;
  jurisdictions: JurisdictionProfileItem[];
  feedChecks: FeedCheckItem[];
  discoveredRules: DiscoveredPolicyRuleItem[];
  recentEvents: JurisdictionUpdateEventItem[];
  compliance: {
    evaluatedAt: string;
    primaryJurisdiction: JurisdictionCode;
    activeJurisdictions: JurisdictionCode[];
    scorePct: number;
    totalControls: number;
    compliantControls: number;
    autoRemediatedGuardrails: string[];
    results: Array<{
      jurisdiction: JurisdictionCode;
      controlId: string;
      framework: string;
      title: string;
      status: 'COMPLIANT' | 'AUTO_ENFORCED' | 'ACTION_RECOMMENDED';
      detail: string;
    }>;
  };
  desktopPackage: DesktopPackageManifestResponse;
}

export interface CrossBorderTransferResponse {
  source: JurisdictionCode;
  destination: JurisdictionCode;
  dataClassification: 'public' | 'personal-pii' | 'financial-regulated' | 'sovereign-classified';
  decision: 'ALLOWED' | 'CONDITIONAL' | 'BLOCKED';
  legalBasis: string;
  requiredSafeguards: string[];
  applicableFrameworks: string[];
}

export interface VulnerabilitySlaResponse {
  jurisdiction: JurisdictionCode;
  ismControlRef: string;
  temporaryMitigationHours: number;
  permanentRemediationHours: number;
  temporaryDeadlineIso: string;
  permanentDeadlineIso: string;
  rationale: string;
}

export interface QuicUdpProbeResponse {
  executedAt: string;
  transport: 'udp4-kernel-dgram';
  packetsSent: number;
  packetsAcked: number;
  packetLossPct: number;
  crcVerifiedCount: number;
  frameBytes: number;
  p50RttUs: number;
  p99RttUs: number;
  maxRttUs: number;
  throughputMbps: number;
}

export interface QuicUdpTransportStatusResponse {
  protocolStack: string;
  edgeAltSvcHeader: string;
  nodeVersion: string;
  nativeNodeQuicCompiled: boolean;
  udpListening: boolean;
  udpHost: string;
  udpPort: number | null;
  frameSizeBytes: number;
  packetsReceived: number;
  packetsAcked: number;
  crcFailures: number;
  bytesTransferred: number;
  lastProbe: QuicUdpProbeResponse | null;
  architectureNote: string;
}

