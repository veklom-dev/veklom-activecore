import { useEffect, useState, type FormEvent } from 'react';
import {
  GitBranch,
  Play,
  ShieldAlert,
  CreditCard,
  Lock,
  ChevronDown,
  ChevronUp,
  RotateCcw,
  Pause,
  ArrowUpRight,
  Copy,
  Check,
  Plus,
  Trash2,
  Camera,
  Sliders,
  Terminal,
  Database,
  Activity,
  FileCode2,
  Network,
  Globe,
} from 'lucide-react';
import {
  DB_ENGINE_CATALOG,
  GPU_SLICE_CATALOG,
  type DbEngine,
  type GpuSliceProfile,
  type IsolationRuntime,
  type StorageSubstrate,
} from '../../models/activeFabricEngine';
import { CAMERA_PRESETS, type CameraPresetId } from '../../models/spatialTelemetry';
import {
  v3Api,
  type AuditEventRecord,
  type BillingSummaryResponse,
  type ByocTransport,
  type ClientWorkspace,
  type ClientWorkspaceBranch,
  type FabricMonitorConfig,
  type LiveTelemetryPayload,
  type PortableOciBundle,
  type PythonExecutionResult,
  type RealSqlExecutionResult,
  type RuntimeGuardrailPolicy,
} from '../../api/v3Client';
import { BillingClientPanel } from './BillingClientPanel';
import { FabricMonitorPanel } from './FabricMonitorPanel';
import { V3ApiExplorerPanel } from './V3ApiExplorerPanel';
import { AgentProtoPanel } from './AgentProtoPanel';
import { GlobalCompliancePanel } from './GlobalCompliancePanel';
import { SovereignLifecyclePanel } from './SovereignLifecyclePanel';

export type OsAppId =
  | 'branches'
  | 'run'
  | 'agentproto'
  | 'monitor'
  | 'guardrails'
  | 'billing'
  | 'byoc'
  | 'global'
  | 'sovereign';

interface OsTaskbarDockProps {
  workspace: ClientWorkspace;
  activeBranch: ClientWorkspaceBranch;
  billing: BillingSummaryResponse | null;
  telemetry: LiveTelemetryPayload | null;
  policy: RuntimeGuardrailPolicy;
  auditEvents: AuditEventRecord[];
  activeApp: OsAppId | null;
  globalInitialTab?: 'jurisdictions' | 'watchdog' | 'gates' | 'transport' | 'installer';
  dockCollapsed: boolean;
  cameraPreset: CameraPresetId;
  explodedAmount: number;
  lastSqlResult: RealSqlExecutionResult | null;
  lastPythonResult: PythonExecutionResult | null;
  onSelectApp: (app: OsAppId | null) => void;
  onToggleCollapse: () => void;
  onSelectCamera: (preset: CameraPresetId) => void;
  onChangeExploded: (val: number) => void;
  onSelectBranch: (id: string) => void;
  onForkBranch: (params: {
    parentBranchId: string;
    name: string;
    isolation: IsolationRuntime;
    gpuProfile: GpuSliceProfile;
    substrate: StorageSubstrate;
    engines?: DbEngine[];
  }) => Promise<void>;
  onCreateSnapshot: (branchId: string, label?: string) => Promise<void>;
  onDeleteBranch: (branchId: string) => Promise<void>;
  onRollbackCheckpoint: (branchId: string, checkpointId: string) => Promise<void>;
  onPromoteToMain: (branchId: string) => Promise<void>;
  onToggleHibernate: (branchId: string) => Promise<void>;
  onExecuteSql: (query: string) => Promise<void>;
  onRunPython: (code: string) => Promise<{ execution: PythonExecutionResult; runCostUsd: number }>;
  onToggleEcaRule: (ruleId: string) => Promise<void>;
  onUpdatePolicy: (patch: Partial<RuntimeGuardrailPolicy>) => Promise<void>;
  onRefreshMonitor: () => Promise<void>;
  onUpdateMonitorConfig: (patch: Partial<FabricMonitorConfig>) => Promise<void>;
  onClearMonitorAlerts: () => Promise<void>;
  onUpdateWorkspaceSecurity: (patch: {
    strictRegionResidency?: boolean;
    cmkKeyRef?: string;
    byocEnabled?: boolean;
    byocTransport?: ByocTransport;
  }) => Promise<void>;
  onAddAllowlistDomain: (domain: string) => Promise<void>;
  onRemoveAllowlistDomain: (domain: string) => Promise<void>;
  onRefreshAuditLog: () => Promise<void>;
  onBillingUpdated: (summary: BillingSummaryResponse, updatedWorkspace?: ClientWorkspace) => void;
  onWorkspaceSynced: (
    updated: ClientWorkspace,
    focusBranchId?: string,
    sqlRes?: RealSqlExecutionResult,
    pyRes?: PythonExecutionResult
  ) => void;
  onOpenClaimModal: () => void;
}

const OS_APPS: { id: OsAppId; label: string; icon: typeof GitBranch }[] = [
  { id: 'branches', label: 'Branches', icon: GitBranch },
  { id: 'run', label: 'Active Run', icon: Play },
  { id: 'agentproto', label: 'Agent Mesh', icon: Network },
  { id: 'monitor', label: 'Fabric Monitor', icon: Activity },
  { id: 'guardrails', label: 'Guardrails', icon: ShieldAlert },
  { id: 'billing', label: 'Billing', icon: CreditCard },
  { id: 'byoc', label: 'Security & BYOC', icon: Lock },
  { id: 'global', label: 'Compliance', icon: Globe },
  { id: 'sovereign', label: 'Sovereign Hub', icon: FileCode2 },
];

const SQL_PRESETS: { id: string; label: string; sql: string }[] = [
  {
    id: 'select-all',
    label: 'SELECT active_state',
    sql: 'SELECT id, tenant, category, amount_usd, risk_score, status, updated_by FROM active_state ORDER BY rowid DESC LIMIT 20;',
  },
  {
    id: 'insert-high-risk',
    label: 'INSERT High-Risk (Trigger)',
    sql: "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('tx-' || strftime('%s','now'), 'acme-pay', 'card_auth', 18400, 94, 'pending', 'sql-console');",
  },
  {
    id: 'insert-low-risk',
    label: 'INSERT Low-Risk (Auto-Approve)',
    sql: "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('tx-' || strftime('%s','now'), 'acme-pay', 'checkout', 320, 14, 'pending', 'sql-console');",
  },
  {
    id: 'group-analytics',
    label: 'GROUP BY Analytics',
    sql: 'SELECT tenant, status, COUNT(*) AS tx_count, ROUND(SUM(amount_usd), 2) AS total_usd, ROUND(AVG(risk_score), 1) AS avg_risk FROM active_state GROUP BY tenant, status ORDER BY total_usd DESC;',
  },
  {
    id: 'create-custom-table',
    label: 'CREATE TABLE + INSERT',
    sql: "CREATE TABLE IF NOT EXISTS agent_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);\nINSERT INTO agent_notes (note) VALUES ('Verified isolated branch write');\nSELECT * FROM agent_notes ORDER BY id DESC LIMIT 10;",
  },
];

const PYTHON_TEMPLATES: { id: string; label: string; fnName: string; code: string }[] = [
  {
    id: 'branch-query-stats',
    label: 'Branch SQL Analytics',
    fnName: 'analyze_branch_state',
    code: `import statistics
import active

@active.fn(state="branch")
def analyze_branch_state():
    rows = active.sql("SELECT id, tenant, amount_usd, risk_score, status FROM active_state")
    amounts = [r["amount_usd"] for r in rows]
    flagged = [r for r in rows if r["status"] == "flagged"]
    summary = {
        "branch": active.branch_name,
        "total_rows": len(rows),
        "flagged_count": len(flagged),
        "total_volume_usd": round(sum(amounts), 2),
        "avg_amount_usd": round(statistics.mean(amounts), 2) if amounts else 0.0,
    }
    print(f"Analyzed {summary['total_rows']} rows on branch '{active.branch_name}'")
    return summary
`,
  },
  {
    id: 'branch-insert-eca',
    label: 'Insert Row + Trigger ECA',
    fnName: 'score_and_record_order',
    code: `import time
import active

@active.fn(state="branch")
def score_and_record_order():
    tx_id = f"py-{int(time.time() * 1000) % 100000}"
    active.sql(
        "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (tx_id, "python-worker", "risk_signal", 16400.0, 93, "pending", "python-sdk"),
    )
    saved = active.sql("SELECT id, amount_usd, risk_score, status, updated_by FROM active_state WHERE id = ?", (tx_id,))
    print(f"Inserted {tx_id} -> database trigger set status to: {saved[0]['status']}")
    return saved[0]
`,
  },
  {
    id: 'create-feature-table',
    label: 'Create Table & Compute',
    fnName: 'build_metrics_table',
    code: `import active

@active.fn(state="branch")
def build_metrics_table():
    active.sql("""
        CREATE TABLE IF NOT EXISTS risk_buckets (
            bucket TEXT PRIMARY KEY,
            tx_count INTEGER NOT NULL,
            avg_risk REAL NOT NULL
        )
    """)
    active.sql("DELETE FROM risk_buckets")
    rows = active.sql("SELECT risk_score FROM active_state")
    high = [r["risk_score"] for r in rows if r["risk_score"] >= 70]
    low = [r["risk_score"] for r in rows if r["risk_score"] < 70]
    for label, vals in [("high_risk", high), ("normal", low)]:
        avg = round(sum(vals) / len(vals), 2) if vals else 0.0
        active.sql("INSERT INTO risk_buckets (bucket, tx_count, avg_risk) VALUES (?, ?, ?)", (label, len(vals), avg))
    buckets = active.sql("SELECT * FROM risk_buckets ORDER BY bucket")
    print("Rebuilt risk_buckets table:", buckets)
    return {"buckets": buckets, "tables": active.tables()}
`,
  },
];

function formatCellValue(value: unknown): string {
  if (value === null || value === undefined) return 'NULL';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

export function OsTaskbarDock({
  workspace,
  activeBranch,
  billing,
  telemetry,
  policy,
  auditEvents,
  activeApp,
  globalInitialTab = 'jurisdictions',
  dockCollapsed,
  cameraPreset,
  explodedAmount,
  lastSqlResult,
  lastPythonResult,
  onSelectApp,
  onToggleCollapse,
  onSelectCamera,
  onChangeExploded,
  onSelectBranch,
  onForkBranch,
  onCreateSnapshot,
  onDeleteBranch,
  onRollbackCheckpoint,
  onPromoteToMain,
  onToggleHibernate,
  onExecuteSql,
  onRunPython,
  onToggleEcaRule,
  onUpdatePolicy,
  onRefreshMonitor,
  onUpdateMonitorConfig,
  onClearMonitorAlerts,
  onUpdateWorkspaceSecurity,
  onAddAllowlistDomain,
  onRemoveAllowlistDomain,
  onRefreshAuditLog,
  onBillingUpdated,
  onWorkspaceSynced,
  onOpenClaimModal,
}: OsTaskbarDockProps) {
  // Branches state
  const [forkOpen, setForkOpen] = useState(false);
  const [branchName, setBranchName] = useState('feature-branch-01');
  const [isolation, setIsolation] = useState<IsolationRuntime>('firecracker');
  const [gpuProfile, setGpuProfile] = useState<GpuSliceProfile>('auto-cpu-only');
  const [substrate, setSubstrate] = useState<StorageSubstrate>(workspace.storageSubstrate);
  const [selectedEngines, setSelectedEngines] = useState<DbEngine[]>([
    'postgres-18',
    'duckdb',
    'valkey-9.2',
  ]);
  const [branchMsg, setBranchMsg] = useState<string | null>(null);
  const [branchErr, setBranchErr] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Active Run state
  const [runSubTab, setRunSubTab] = useState<'sql' | 'python' | 'eca' | 'mcp' | 'api'>('sql');
  const [sqlText, setSqlText] = useState(SQL_PRESETS[0].sql);
  const [sqlBusy, setSqlBusy] = useState(false);
  const [sqlError, setSqlError] = useState<string | null>(null);

  const [pyTemplateId, setPyTemplateId] = useState(PYTHON_TEMPLATES[0].id);
  const [pyCode, setPyCode] = useState(PYTHON_TEMPLATES[0].code);
  const [pyBusy, setPyBusy] = useState(false);
  const [pyError, setPyError] = useState<string | null>(null);
  const [lastPyCostUsd, setLastPyCostUsd] = useState<number | null>(null);
  const [ociBundle, setOciBundle] = useState<PortableOciBundle | null>(null);
  const [ociView, setOciView] = useState<'dockerfile' | 'k8s'>('dockerfile');

  const [mcpLog, setMcpLog] = useState<string>(
    JSON.stringify(
      {
        endpoint: 'POST /api/v3/mcp (JSON-RPC 2.0)',
        tools: [
          'workspace.get',
          'workspace.branch',
          'workspace.rollback',
          'workspace.exec_active_sql',
          'workspace.run_python',
        ],
      },
      null,
      2
    )
  );
  const [mcpBusy, setMcpBusy] = useState(false);

  // Guardrails editable policy state
  const [draftPolicy, setDraftPolicy] = useState<RuntimeGuardrailPolicy>(policy);
  const [policySaving, setPolicySaving] = useState(false);
  const [policySavedMsg, setPolicySavedMsg] = useState<string | null>(null);

  // Security & BYOC state
  const [newDomain, setNewDomain] = useState('');
  const [domainErr, setDomainErr] = useState<string | null>(null);
  const [cmkEdit, setCmkEdit] = useState(workspace.cmkKeyRef);
  const [secSavedMsg, setSecSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    setDraftPolicy(policy);
  }, [policy]);

  useEffect(() => {
    setCmkEdit(workspace.cmkKeyRef);
  }, [workspace.id, workspace.cmkKeyRef]);

  useEffect(() => {
    if (activeApp === 'byoc') {
      void onRefreshAuditLog();
    }
  }, [activeApp, workspace.id, onRefreshAuditLog]);

  function copyValue(id: string, text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  }

  function toggleEngine(eng: DbEngine) {
    setSelectedEngines((prev) =>
      prev.includes(eng) ? (prev.length > 1 ? prev.filter((e) => e !== eng) : prev) : [...prev, eng]
    );
  }

  async function submitFork(e: FormEvent) {
    e.preventDefault();
    setBranchErr(null);
    setBranchMsg(null);
    const clean = branchName.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-');
    if (!clean || clean.length < 2) {
      setBranchErr('Branch name requires at least 2 characters.');
      return;
    }
    try {
      await onForkBranch({
        parentBranchId: activeBranch.id,
        name: clean,
        isolation,
        gpuProfile,
        substrate,
        engines: selectedEngines,
      });
      setBranchName(`feature-branch-${String(workspace.branches.length + 1).padStart(2, '0')}`);
      setForkOpen(false);
      setBranchMsg(`Cloned "${clean}" from ${activeBranch.name} on disk.`);
    } catch (err) {
      setBranchErr(err instanceof Error ? err.message : 'Failed to create branch.');
    }
  }

  async function handleTakeSnapshot() {
    setBranchErr(null);
    setBranchMsg(null);
    try {
      const label = `Manual snapshot (${new Date().toLocaleTimeString()})`;
      await onCreateSnapshot(activeBranch.id, label);
      setBranchMsg(`Saved binary SQLite snapshot for "${activeBranch.name}".`);
    } catch (err) {
      setBranchErr(err instanceof Error ? err.message : 'Snapshot failed.');
    }
  }

  async function handleRunSql(queryToRun?: string) {
    const q = (queryToRun ?? sqlText).trim();
    if (!q) return;
    setSqlBusy(true);
    setSqlError(null);
    try {
      await onExecuteSql(q);
    } catch (err) {
      setSqlError(err instanceof Error ? err.message : 'SQL execution failed.');
    } finally {
      setSqlBusy(false);
    }
  }

  async function handleRunPythonCode() {
    if (!pyCode.trim()) return;
    setPyBusy(true);
    setPyError(null);
    try {
      const out = await onRunPython(pyCode);
      setLastPyCostUsd(out.runCostUsd);
    } catch (err) {
      setPyError(err instanceof Error ? err.message : 'Python execution failed.');
    } finally {
      setPyBusy(false);
    }
  }

  async function handleCompileOci() {
    setPyError(null);
    try {
      const tpl = PYTHON_TEMPLATES.find((t) => t.id === pyTemplateId);
      const bundle = await v3Api.compileOci(workspace.id, activeBranch.id, pyCode, tpl?.fnName);
      setOciBundle(bundle);
    } catch (err) {
      setPyError(err instanceof Error ? err.message : 'OCI bundle build failed.');
    }
  }

  async function handleInvokeMcpTool(
    tool: 'get' | 'branch' | 'rollback' | 'exec_active_sql' | 'run_python'
  ) {
    setMcpBusy(true);
    const toolName = `workspace.${tool}`;
    const args: Record<string, unknown> = { workspaceId: workspace.id };
    if (tool === 'branch') {
      args.parentBranchId = activeBranch.id;
      args.name = `mcp-${workspace.branches.length + 1}-${Date.now().toString(36).slice(-3)}`;
    } else if (tool === 'rollback') {
      args.branchId = activeBranch.id;
      args.checkpointId = activeBranch.checkpoints[0]?.id;
    } else if (tool === 'exec_active_sql') {
      args.branchId = activeBranch.id;
      args.query = 'SELECT id, tenant, amount_usd, risk_score, status FROM active_state ORDER BY rowid DESC LIMIT 8;';
    } else if (tool === 'run_python') {
      args.branchId = activeBranch.id;
      args.code = pyCode;
    }

    try {
      const rpcResp = await v3Api.callMcpTool(toolName, args);
      const resultObj = rpcResp.result as Record<string, unknown> | undefined;
      if (resultObj?.workspace) {
        const ws = resultObj.workspace as ClientWorkspace;
        const br = resultObj.branch as ClientWorkspaceBranch | undefined;
        const sqlExec =
          tool === 'exec_active_sql' ? (resultObj.execution as RealSqlExecutionResult | undefined) : undefined;
        const pyExec =
          tool === 'run_python' ? (resultObj.execution as PythonExecutionResult | undefined) : undefined;
        onWorkspaceSynced(ws, br?.id, sqlExec, pyExec);
      }
      const compact = resultObj
        ? {
            jsonrpc: '2.0',
            id: rpcResp.id,
            result: {
              ...resultObj,
              workspace: resultObj.workspace ? `[ClientWorkspace ${(resultObj.workspace as ClientWorkspace).id}]` : undefined,
            },
          }
        : rpcResp;
      setMcpLog(JSON.stringify(compact, null, 2));
    } catch (err) {
      setMcpLog(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }, null, 2));
    } finally {
      setMcpBusy(false);
    }
  }

  async function handleSavePolicy(e: FormEvent) {
    e.preventDefault();
    setPolicySaving(true);
    setPolicySavedMsg(null);
    try {
      await onUpdatePolicy(draftPolicy);
      setPolicySavedMsg('Runtime guardrails saved and actively enforced on SQL & Python execution.');
      setTimeout(() => setPolicySavedMsg(null), 3000);
    } finally {
      setPolicySaving(false);
    }
  }

  async function handleAddAllowDomain(e: FormEvent) {
    e.preventDefault();
    setDomainErr(null);
    if (!newDomain.trim()) {
      setDomainErr('Enter a public domain (e.g. api.stripe.com).');
      return;
    }
    try {
      await onAddAllowlistDomain(newDomain.trim());
      setNewDomain('');
    } catch (err) {
      setDomainErr(err instanceof Error ? err.message : 'Invalid domain.');
    }
  }

  const host = telemetry?.host;
  const cliBranchCmd = `npx tsx cli/activecore.ts branch create ${workspace.id} ${branchName}`;
  const previewColumns =
    lastSqlResult && lastSqlResult.columns.length > 0
      ? lastSqlResult.columns
      : activeBranch.previewRows.length > 0
      ? Object.keys(activeBranch.previewRows[0])
      : ['id', 'tenant', 'amount_usd', 'risk_score', 'status', 'updated_by'];
  const previewData =
    lastSqlResult && lastSqlResult.rows.length > 0
      ? lastSqlResult.rows
      : activeBranch.previewRows;

  return (
    <div className="pointer-events-none fixed bottom-3 left-1/2 z-30 flex w-[min(1060px,95vw)] -translate-x-1/2 flex-col items-center">
      {/* Collapse / Expand Handle (Zen 3D Mode) */}
      <button
        type="button"
        onClick={onToggleCollapse}
        aria-expanded={!dockCollapsed}
        className="pointer-events-auto mb-1.5 inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white/95 px-3 py-1 text-[11px] font-medium text-slate-700 shadow-xs hover:bg-slate-50 hover:text-slate-900"
      >
        {dockCollapsed ? (
          <>
            <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
            Show OS Taskbar (H)
          </>
        ) : (
          <>
            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            Hide Controls (H)
          </>
        )}
      </button>

      {!dockCollapsed && (
        <div className="pointer-events-auto w-full space-y-2">
          {/* Active OS App Window */}
          {activeApp && (
            <section
              aria-label={`${OS_APPS.find((a) => a.id === activeApp)?.label} window`}
              className="max-h-[46vh] overflow-y-auto rounded-lg border border-slate-300/95 bg-white/95 shadow-lg"
            >
              {/* App Window Title Strip */}
              <div className="sticky top-0 z-10 flex items-center justify-between border-b border-slate-200 bg-slate-50/95 px-4 py-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <span>{OS_APPS.find((a) => a.id === activeApp)?.label}</span>
                  <span className="font-mono font-normal text-slate-500">
                    · {workspace.name} / {activeBranch.name}
                  </span>
                  {policy.readOnlyMode && (
                    <span className="rounded bg-amber-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-amber-800">
                      READ-ONLY LOCK
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => onSelectApp(null)}
                  className="rounded px-2 py-0.5 text-xs font-medium text-slate-500 hover:bg-slate-200/70 hover:text-slate-900"
                >
                  Minimize
                </button>
              </div>

              {/* 1. BRANCHES APP (Real Isolated SQLite Files + OS CoW Cloning + Binary Snapshots) */}
              {activeApp === 'branches' && (
                <div className="p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {workspace.branches.map((br) => {
                        const sel = br.id === activeBranch.id;
                        return (
                          <button
                            key={br.id}
                            type="button"
                            onClick={() => onSelectBranch(br.id)}
                            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 font-mono text-xs transition-colors ${
                              sel
                                ? 'border-blue-600 bg-blue-50 font-semibold text-blue-800'
                                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                            }`}
                          >
                            <GitBranch className="h-3 w-3" aria-hidden="true" />
                            {br.name}
                            <span className="text-[10px] text-slate-500 tabular-nums">
                              {br.inspection.fileSizeKB.toFixed(1)} KB
                            </span>
                          </button>
                        );
                      })}
                      <button
                        type="button"
                        onClick={() => setForkOpen((v) => !v)}
                        className="inline-flex items-center gap-1 rounded-md bg-blue-600 px-2.5 py-1.5 font-medium text-white hover:bg-blue-700"
                      >
                        <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                        Fork Branch
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handleTakeSnapshot()}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <Camera className="h-3 w-3" aria-hidden="true" />
                        Snapshot
                      </button>
                      <button
                        type="button"
                        onClick={() => void onToggleHibernate(activeBranch.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50"
                      >
                        {activeBranch.status === 'active' ? (
                          <>
                            <Pause className="h-3 w-3" aria-hidden="true" />
                            Hibernate
                          </>
                        ) : (
                          <>
                            <Play className="h-3 w-3" aria-hidden="true" />
                            Resume
                          </>
                        )}
                      </button>
                      {activeBranch.name !== 'main' && (
                        <>
                          <button
                            type="button"
                            onClick={() => void onPromoteToMain(activeBranch.id)}
                            className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1.5 font-medium text-white hover:bg-slate-800"
                          >
                            <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                            Promote to Main
                          </button>
                          <button
                            type="button"
                            aria-label={`Delete branch ${activeBranch.name}`}
                            onClick={() => void onDeleteBranch(activeBranch.id)}
                            className="inline-flex items-center gap-1 rounded-md border border-red-200 bg-white px-2 py-1.5 font-medium text-red-700 hover:bg-red-50"
                          >
                            <Trash2 className="h-3 w-3" aria-hidden="true" />
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => copyValue('cli-branch', cliBranchCmd)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-700 hover:bg-slate-50"
                      >
                        {copiedId === 'cli-branch' ? (
                          <Check className="h-3 w-3 text-emerald-600" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedId === 'cli-branch' ? 'Copied' : 'Copy CLI'}
                      </button>
                    </div>
                  </div>

                  {branchMsg && (
                    <div className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-emerald-800">
                      {branchMsg}
                    </div>
                  )}
                  {branchErr && (
                    <div role="alert" className="rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-red-700">
                      {branchErr}
                    </div>
                  )}

                  {/* Inline Fork Branch Form */}
                  {forkOpen && (
                    <form
                      onSubmit={submitFork}
                      noValidate
                      className="grid grid-cols-1 sm:grid-cols-5 gap-2.5 rounded-md border border-blue-200 bg-blue-50/50 p-3"
                    >
                      <div>
                        <label htmlFor="os-fork-name" className="block text-[11px] font-medium text-slate-700 mb-1">
                          New Branch Name
                        </label>
                        <input
                          id="os-fork-name"
                          type="text"
                          value={branchName}
                          onChange={(e) => setBranchName(e.target.value)}
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                      <div>
                        <label htmlFor="os-fork-iso" className="block text-[11px] font-medium text-slate-700 mb-1">
                          Compute Target
                        </label>
                        <select
                          id="os-fork-iso"
                          value={isolation}
                          onChange={(e) => setIsolation(e.target.value as IsolationRuntime)}
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                        >
                          <option value="firecracker">Isolated Process / MicroVM</option>
                          <option value="kata-vfio">Dedicated GPU Passthrough</option>
                        </select>
                      </div>
                      <div>
                        <label htmlFor="os-fork-gpu" className="block text-[11px] font-medium text-slate-700 mb-1">
                          Accelerator Profile
                        </label>
                        <select
                          id="os-fork-gpu"
                          value={gpuProfile}
                          onChange={(e) => setGpuProfile(e.target.value as GpuSliceProfile)}
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                        >
                          {Object.entries(GPU_SLICE_CATALOG).map(([k, v]) => (
                            <option key={k} value={k}>
                              {v.label} ({v.hourlyRateUsd === 0 ? '$0' : `$${v.hourlyRateUsd.toFixed(2)}/h`})
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label htmlFor="os-fork-sub" className="block text-[11px] font-medium text-slate-700 mb-1">
                          Clone Mode
                        </label>
                        <select
                          id="os-fork-sub"
                          value={substrate}
                          onChange={(e) => setSubstrate(e.target.value as StorageSubstrate)}
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                        >
                          <option value="xfs-reflink-zfs">Local OS Copy-on-Write</option>
                          <option value="neon-pageserver-s3">Remote Archive Snapshot</option>
                        </select>
                      </div>
                      <div className="flex items-end">
                        <button
                          type="submit"
                          className="w-full rounded bg-blue-600 px-3 py-1.5 font-medium text-white hover:bg-blue-700"
                        >
                          Clone Branch
                        </button>
                      </div>
                      <div className="sm:col-span-5 flex flex-wrap items-center gap-1.5 pt-1 border-t border-blue-200/70">
                        <span className="text-[11px] font-medium text-slate-700 mr-1">Engine Labels:</span>
                        {(Object.keys(DB_ENGINE_CATALOG) as DbEngine[]).map((eng) => {
                          const checked = selectedEngines.includes(eng);
                          return (
                            <button
                              key={eng}
                              type="button"
                              aria-pressed={checked}
                              onClick={() => toggleEngine(eng)}
                              className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                                checked
                                  ? 'border-blue-600 bg-blue-600 text-white'
                                  : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-50'
                              }`}
                            >
                              {DB_ENGINE_CATALOG[eng].shortLabel}
                            </button>
                          );
                        })}
                      </div>
                    </form>
                  )}

                  {/* Real On-Disk SQLite Metadata + Real Binary Snapshots */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                    <div className="rounded-md border border-slate-200 bg-slate-50/60 p-3 space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                          <Database className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                          Isolated SQLite Database · <span className="font-mono text-blue-700">{activeBranch.name}</span>
                        </div>
                        <span className="font-mono text-[10px] text-emerald-700">
                          {activeBranch.cowUsed ? 'OS CoW Reflink' : 'Isolated File'}
                        </span>
                      </div>

                      <dl className="grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-[11px]">
                        <dt className="text-slate-500">Database File</dt>
                        <dd className="text-right text-slate-900 truncate">{activeBranch.inspection.dbFileName}</dd>
                        <dt className="text-slate-500">Disk Size</dt>
                        <dd className="text-right text-slate-900 tabular-nums">
                          {activeBranch.inspection.fileSizeKB.toFixed(1)} KB ({activeBranch.inspection.pageCount} ×{' '}
                          {activeBranch.inspection.pageSize} B)
                        </dd>
                        <dt className="text-slate-500">Clone Time</dt>
                        <dd className="text-right text-slate-900 tabular-nums">{activeBranch.provisionMs} ms</dd>
                        <dt className="text-slate-500">SHA-256 Digest</dt>
                        <dd className="text-right text-slate-900 truncate" title={activeBranch.inspection.sha256}>
                          {activeBranch.inspection.sha256.slice(0, 16)}
                        </dd>
                        <dt className="text-slate-500">Status</dt>
                        <dd className="text-right text-slate-900">{activeBranch.status}</dd>
                      </dl>

                      <div className="border-t border-slate-200 pt-2">
                        <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                          Live Tables in Branch ({activeBranch.inspection.tables.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {activeBranch.inspection.tables.map((t) => (
                            <span
                              key={t.name}
                              className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-[10px] text-slate-800 tabular-nums"
                            >
                              {t.name} ({t.rowCount})
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="rounded-md border border-slate-200 bg-slate-50/60 p-3">
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="font-semibold text-slate-900">
                          Binary Point-in-Time Snapshots ({activeBranch.checkpoints.length})
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">Restores exact SQLite file</span>
                      </div>
                      <ul className="space-y-1.5 max-h-40 overflow-y-auto">
                        {activeBranch.checkpoints.map((cp, idx) => {
                          const isLatest = idx === activeBranch.checkpoints.length - 1;
                          return (
                            <li
                              key={cp.id}
                              className="flex items-center justify-between gap-2 rounded border border-slate-200 bg-white px-2.5 py-1.5"
                            >
                              <div className="min-w-0">
                                <div className="font-medium text-slate-900 truncate">
                                  {cp.label}{' '}
                                  {isLatest && <span className="font-mono text-blue-700">LATEST</span>}
                                </div>
                                <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                                  {cp.rowCount} rows · {cp.fileSizeKB.toFixed(1)} KB · {cp.snapshotMs} ms ·{' '}
                                  {cp.sha256.slice(0, 8)}
                                </div>
                              </div>
                              {!isLatest && (
                                <button
                                  type="button"
                                  onClick={() => void onRollbackCheckpoint(activeBranch.id, cp.id)}
                                  className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100"
                                >
                                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                                  Roll Back
                                </button>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  </div>
                </div>
              )}

              {/* 2. ACTIVE RUN APP (Real SQLite SQL, Real Python 3.11 + OCI/K8s, Real SQLite Triggers, Live MCP, Live v3 API) */}
              {activeApp === 'run' && (
                <div className="p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="inline-flex rounded-md border border-slate-300 bg-slate-100 p-0.5 text-[11px]">
                      {(['sql', 'python', 'eca', 'mcp', 'api'] as const).map((tab) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setRunSubTab(tab)}
                          className={`rounded px-2.5 py-1 font-medium ${
                            runSubTab === tab ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                          }`}
                        >
                          {tab === 'sql'
                            ? 'SQL Console'
                            : tab === 'python'
                            ? 'Python 3.11'
                            : tab === 'eca'
                            ? 'SQL Triggers'
                            : tab === 'mcp'
                            ? 'MCP Agent'
                            : 'v3 API & CLI'}
                        </button>
                      ))}
                    </div>

                    <div className="font-mono text-[11px] text-slate-500">
                      Branch DB: <strong className="text-slate-800">{activeBranch.inspection.dbFileName}</strong>
                    </div>
                  </div>

                  {/* SQL CONSOLE (100% Real SQLite Execution) */}
                  {runSubTab === 'sql' && (
                    <div className="space-y-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        {SQL_PRESETS.map((p) => (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() => {
                              setSqlText(p.sql);
                              void handleRunSql(p.sql);
                            }}
                            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:border-blue-500 hover:text-blue-700"
                          >
                            {p.label}
                          </button>
                        ))}
                      </div>

                      <div className="flex gap-2">
                        <label htmlFor="os-sql-input" className="sr-only">
                          SQL Query
                        </label>
                        <textarea
                          id="os-sql-input"
                          rows={2}
                          value={sqlText}
                          onChange={(e) => setSqlText(e.target.value)}
                          className="flex-1 rounded-md border border-slate-300 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 leading-relaxed"
                          placeholder="Run any valid SQLite SQL: SELECT, INSERT, UPDATE, DELETE, CREATE TABLE, JOIN, GROUP BY..."
                        />
                        <button
                          type="button"
                          disabled={sqlBusy}
                          onClick={() => void handleRunSql()}
                          className="inline-flex items-center gap-1.5 self-start rounded-md bg-blue-600 px-3.5 py-2 font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                        >
                          <Play className="h-3.5 w-3.5" aria-hidden="true" />
                          {sqlBusy ? 'Running...' : 'Run SQL'}
                        </button>
                      </div>

                      {sqlError && (
                        <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-3 py-2 font-mono text-[11px] text-red-700">
                          {sqlError}
                        </div>
                      )}

                      {lastSqlResult && (
                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-[11px] text-slate-700 tabular-nums">
                          <span>
                            Measured: <strong className="text-slate-900">{lastSqlResult.durationUs} µs</strong> (
                            {lastSqlResult.durationMs} ms) · Returned:{' '}
                            <strong className="text-slate-900">{lastSqlResult.rows.length}</strong> rows · Affected:{' '}
                            <strong className="text-slate-900">{lastSqlResult.rowsAffected}</strong>
                            {lastSqlResult.truncated && ' (truncated by maxResultRows)'}
                          </span>
                          <span>
                            Tables: <strong className="text-slate-900">{lastSqlResult.branchInspection.tables.length}</strong>{' '}
                            · Size:{' '}
                            <strong className="text-slate-900">{lastSqlResult.branchInspection.fileSizeKB} KB</strong>
                          </span>
                        </div>
                      )}

                      {lastSqlResult && lastSqlResult.ecaEventsFired.length > 0 && (
                        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-[11px] text-emerald-900">
                          {lastSqlResult.ecaEventsFired.map((ev) => (
                            <div key={ev.id}>
                              <strong>Trigger Fired ({ev.ruleName}):</strong> {ev.actionTaken} on row{' '}
                              <code className="font-mono">{ev.rowId}</code>
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="max-h-40 overflow-auto rounded border border-slate-200">
                        <table className="w-full text-left text-[11px]">
                          <thead className="sticky top-0 bg-slate-50 text-slate-600 border-b border-slate-200">
                            <tr>
                              {previewColumns.map((col) => (
                                <th key={col} className="px-2.5 py-1.5 font-mono font-semibold whitespace-nowrap">
                                  {col}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {previewData.length === 0 ? (
                              <tr>
                                <td colSpan={Math.max(1, previewColumns.length)} className="px-2.5 py-3 text-slate-500">
                                  Query succeeded with 0 returned rows.
                                </td>
                              </tr>
                            ) : (
                              previewData.slice(0, 25).map((row, rIdx) => (
                                <tr key={rIdx} className="hover:bg-slate-50/70">
                                  {previewColumns.map((col) => (
                                    <td
                                      key={col}
                                      className="px-2.5 py-1 font-mono text-slate-800 whitespace-nowrap max-w-[220px] truncate"
                                    >
                                      {formatCellValue(row[col])}
                                    </td>
                                  ))}
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* REAL PYTHON 3.11 RUNNER & PORTABLE OCI / K8S BUILDER */}
                  {runSubTab === 'python' && (
                    <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                      <div className="md:col-span-7 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <div className="flex flex-wrap gap-1">
                            {PYTHON_TEMPLATES.map((tpl) => (
                              <button
                                key={tpl.id}
                                type="button"
                                onClick={() => {
                                  setPyTemplateId(tpl.id);
                                  setPyCode(tpl.code);
                                }}
                                className={`rounded border px-2 py-1 text-[11px] font-medium ${
                                  pyTemplateId === tpl.id
                                    ? 'border-blue-600 bg-blue-50 text-blue-800'
                                    : 'border-slate-300 bg-white text-slate-700'
                                }`}
                              >
                                {tpl.label}
                              </button>
                            ))}
                          </div>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={pyBusy}
                              onClick={() => void handleRunPythonCode()}
                              className="inline-flex items-center gap-1 rounded bg-blue-600 px-2.5 py-1 font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                            >
                              <Play className="h-3 w-3" aria-hidden="true" />
                              {pyBusy ? 'Executing...' : 'Run Python 3.11'}
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleCompileOci()}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-800 hover:bg-slate-50"
                            >
                              <FileCode2 className="h-3 w-3" aria-hidden="true" />
                              Build OCI / K8s
                            </button>
                          </div>
                        </div>

                        <label htmlFor="os-python-code" className="sr-only">
                          Python 3.11 Source Code
                        </label>
                        <textarea
                          id="os-python-code"
                          rows={7}
                          value={pyCode}
                          onChange={(e) => setPyCode(e.target.value)}
                          spellCheck={false}
                          className="w-full rounded-md border border-slate-300 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100 leading-relaxed"
                        />

                        {pyError && (
                          <div role="alert" className="rounded border border-red-200 bg-red-50 px-2.5 py-1.5 font-mono text-[11px] text-red-700">
                            {pyError}
                          </div>
                        )}
                      </div>

                      <div className="md:col-span-5 flex flex-col gap-2">
                        {/* Real Python Output Terminal */}
                        <div className="rounded-md border border-slate-200 bg-slate-950 p-3 font-mono text-[10px] text-slate-100 space-y-1.5">
                          <div className="flex items-center justify-between text-slate-400">
                            <span className="inline-flex items-center gap-1 font-semibold text-white">
                              <Terminal className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                              Real Python Output
                            </span>
                            {lastPythonResult && (
                              <span
                                className={
                                  lastPythonResult.exitCode === 0 && !lastPythonResult.timedOut
                                    ? 'text-emerald-400'
                                    : 'text-red-400'
                                }
                              >
                                exit={String(lastPythonResult.exitCode)} · {lastPythonResult.durationMs} ms
                                {lastPythonResult.timedOut ? ' (TIMED OUT)' : ''}
                              </span>
                            )}
                          </div>

                          {lastPythonResult ? (
                            <div className="space-y-1.5 max-h-36 overflow-y-auto">
                              <div className="text-slate-400">
                                {lastPythonResult.pythonVersion} · fn={lastPythonResult.fnName}
                                {lastPyCostUsd !== null && ` · $${lastPyCostUsd.toFixed(6)}`}
                              </div>
                              {lastPythonResult.stdout && (
                                <pre className="whitespace-pre-wrap text-emerald-300">
                                  {lastPythonResult.stdout}
                                </pre>
                              )}
                              {lastPythonResult.returnValue !== null && lastPythonResult.returnValue !== undefined && (
                                <pre className="whitespace-pre-wrap rounded bg-slate-900 p-1.5 text-blue-300">
                                  {JSON.stringify(lastPythonResult.returnValue, null, 2)}
                                </pre>
                              )}
                              {lastPythonResult.stderr && (
                                <pre className="whitespace-pre-wrap text-red-300">{lastPythonResult.stderr}</pre>
                              )}
                            </div>
                          ) : (
                            <p className="text-slate-400 leading-relaxed">
                              Click <strong className="text-white">Run Python 3.11</strong> to execute your code in an
                              isolated <code className="text-emerald-300">python3 -I</code> process connected directly
                              to branch <code className="text-blue-300">{activeBranch.name}</code>.
                            </p>
                          )}
                        </div>

                        {/* Portable Dockerfile / Kubernetes Bundle */}
                        {ociBundle && (
                          <div className="rounded-md border border-slate-200 bg-slate-950 p-2.5 font-mono text-[10px] text-slate-100 space-y-1.5">
                            <div className="flex items-center justify-between">
                              <div className="flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => setOciView('dockerfile')}
                                  className={`rounded px-1.5 py-0.5 ${
                                    ociView === 'dockerfile' ? 'bg-blue-600 text-white' : 'text-slate-400'
                                  }`}
                                >
                                  Dockerfile
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setOciView('k8s')}
                                  className={`rounded px-1.5 py-0.5 ${
                                    ociView === 'k8s' ? 'bg-blue-600 text-white' : 'text-slate-400'
                                  }`}
                                >
                                  deployment.yaml
                                </button>
                              </div>
                              <button
                                type="button"
                                onClick={() =>
                                  copyValue(
                                    'oci-bundle',
                                    ociView === 'dockerfile' ? ociBundle.dockerfile : ociBundle.k8sManifest
                                  )
                                }
                                className="text-blue-400 hover:text-blue-300"
                              >
                                {copiedId === 'oci-bundle' ? 'Copied' : 'Copy'}
                              </button>
                            </div>
                            <div className="text-[9px] text-slate-400 truncate">
                              {ociBundle.imageRef} · sha256:{ociBundle.sourceSha256.slice(0, 14)}
                            </div>
                            <pre className="max-h-24 overflow-y-auto text-emerald-300 leading-relaxed">
                              {ociView === 'dockerfile' ? ociBundle.dockerfile : ociBundle.k8sManifest}
                            </pre>
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* REAL SQLITE ECA TRIGGERS */}
                  {runSubTab === 'eca' && (
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between text-[11px] text-slate-600">
                        <span>
                          These rules install or drop real <code className="font-mono text-slate-800">CREATE TRIGGER</code>{' '}
                          definitions inside every branch SQLite database.
                        </span>
                        <span className="font-mono text-slate-500">
                          Installed triggers: {activeBranch.inspection.triggers.length}
                        </span>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                        {workspace.ecaRules.map((rule) => (
                          <div
                            key={rule.id}
                            className="rounded-md border border-slate-200 bg-slate-50/70 p-3 flex flex-col justify-between gap-2"
                          >
                            <div>
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-semibold text-slate-900">{rule.name}</span>
                                <button
                                  type="button"
                                  role="switch"
                                  aria-checked={rule.enabled}
                                  onClick={() => void onToggleEcaRule(rule.id)}
                                  className={`rounded px-2 py-0.5 text-[10px] font-semibold ${
                                    rule.enabled
                                      ? 'bg-emerald-600 text-white'
                                      : 'border border-slate-300 bg-white text-slate-600'
                                  }`}
                                >
                                  {rule.enabled ? 'Active' : 'Paused'}
                                </button>
                              </div>
                              <div className="mt-1 font-mono text-[10px] text-slate-500">
                                {rule.tableEvent} · {rule.transitionRef}
                              </div>
                              <div className="mt-1 font-mono text-[11px] text-slate-800">IF {rule.conditionSql}</div>
                              <div className="mt-0.5 font-mono text-[11px] text-blue-700">THEN {rule.actionSummary}</div>
                            </div>
                            <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                              Fired {rule.triggerCount} times
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* LIVE MCP JSON-RPC 2.0 SERVER */}
                  {runSubTab === 'mcp' && (
                    <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                      <div className="md:col-span-5 space-y-2">
                        <div className="text-[11px] text-slate-600 leading-snug">
                          Invoke real JSON-RPC 2.0 tools on <code className="font-mono text-slate-900">POST /api/v3/mcp</code>{' '}
                          (compatible with Cursor, Windsurf, Claude Code, and LangGraph):
                        </div>
                        <div className="grid grid-cols-2 gap-1.5">
                          <button
                            type="button"
                            disabled={mcpBusy}
                            onClick={() => void handleInvokeMcpTool('get')}
                            className="rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] font-medium text-slate-800 hover:border-blue-600 hover:text-blue-700"
                          >
                            workspace.get()
                          </button>
                          <button
                            type="button"
                            disabled={mcpBusy}
                            onClick={() => void handleInvokeMcpTool('branch')}
                            className="rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] font-medium text-slate-800 hover:border-blue-600 hover:text-blue-700"
                          >
                            workspace.branch()
                          </button>
                          <button
                            type="button"
                            disabled={mcpBusy}
                            onClick={() => void handleInvokeMcpTool('exec_active_sql')}
                            className="rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] font-medium text-slate-800 hover:border-blue-600 hover:text-blue-700"
                          >
                            exec_active_sql()
                          </button>
                          <button
                            type="button"
                            disabled={mcpBusy}
                            onClick={() => void handleInvokeMcpTool('run_python')}
                            className="rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] font-medium text-slate-800 hover:border-blue-600 hover:text-blue-700"
                          >
                            run_python()
                          </button>
                          <button
                            type="button"
                            disabled={mcpBusy}
                            onClick={() => void handleInvokeMcpTool('rollback')}
                            className="col-span-2 rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] font-medium text-slate-800 hover:border-blue-600 hover:text-blue-700"
                          >
                            workspace.rollback()
                          </button>
                        </div>
                      </div>
                      <div className="md:col-span-7 rounded-md bg-slate-950 p-3 font-mono text-[10px] text-emerald-300">
                        <pre className="max-h-40 overflow-y-auto leading-relaxed">{mcpLog}</pre>
                      </div>
                    </div>
                  )}

                  {/* LIVE v3 API & CLI EXPLORER */}
                  {runSubTab === 'api' && (
                    <V3ApiExplorerPanel workspace={workspace} activeBranchId={activeBranch.id} />
                  )}
                </div>
              )}

              {/* 2B. ACTIVE DATA FABRIC MONITOR (Real RSS >50% RAM & CPU Core Frequency / AVX-512 Downclocking) */}
              {activeApp === 'monitor' && (
                <FabricMonitorPanel
                  monitor={telemetry?.monitor ?? null}
                  onRefresh={onRefreshMonitor}
                  onUpdateConfig={onUpdateMonitorConfig}
                  onClearAlerts={onClearMonitorAlerts}
                />
              )}

              {/* 3. GUARDRAILS & LIVE HOST TELEMETRY APP (100% Real Server Enforcement + Real Linux Metrics) */}
              {activeApp === 'guardrails' && (
                <div className="p-4 grid grid-cols-1 md:grid-cols-12 gap-4 text-xs">
                  <form onSubmit={handleSavePolicy} className="md:col-span-7 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">Enforced Runtime Guardrail Policy</span>
                      <button
                        type="submit"
                        disabled={policySaving}
                        className="rounded bg-blue-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                      >
                        {policySaving ? 'Saving...' : 'Save Guardrails'}
                      </button>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                      <div>
                        <label htmlFor="gr-sql-timeout" className="block text-[11px] text-slate-600 mb-1">
                          SQL Timeout (ms)
                        </label>
                        <input
                          id="gr-sql-timeout"
                          type="number"
                          min={250}
                          max={30000}
                          value={draftPolicy.sqlTimeoutMs}
                          onChange={(e) =>
                            setDraftPolicy((p) => ({ ...p, sqlTimeoutMs: Number(e.target.value) || 3000 }))
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                      <div>
                        <label htmlFor="gr-py-timeout" className="block text-[11px] text-slate-600 mb-1">
                          Python Timeout (ms)
                        </label>
                        <input
                          id="gr-py-timeout"
                          type="number"
                          min={250}
                          max={15000}
                          value={draftPolicy.pythonTimeoutMs}
                          onChange={(e) =>
                            setDraftPolicy((p) => ({ ...p, pythonTimeoutMs: Number(e.target.value) || 4000 }))
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                      <div>
                        <label htmlFor="gr-max-rows" className="block text-[11px] text-slate-600 mb-1">
                          Max SQL Rows
                        </label>
                        <input
                          id="gr-max-rows"
                          type="number"
                          min={10}
                          max={5000}
                          value={draftPolicy.maxResultRows}
                          onChange={(e) =>
                            setDraftPolicy((p) => ({ ...p, maxResultRows: Number(e.target.value) || 500 }))
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                      <div>
                        <label htmlFor="gr-max-out" className="block text-[11px] text-slate-600 mb-1">
                          Max Output (KB)
                        </label>
                        <input
                          id="gr-max-out"
                          type="number"
                          min={8}
                          max={256}
                          value={draftPolicy.maxOutputKB}
                          onChange={(e) =>
                            setDraftPolicy((p) => ({ ...p, maxOutputKB: Number(e.target.value) || 64 }))
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                      <div>
                        <label htmlFor="gr-max-branches" className="block text-[11px] text-slate-600 mb-1">
                          Max Branches / WS
                        </label>
                        <input
                          id="gr-max-branches"
                          type="number"
                          min={2}
                          max={50}
                          value={draftPolicy.maxBranchesPerWorkspace}
                          onChange={(e) =>
                            setDraftPolicy((p) => ({ ...p, maxBranchesPerWorkspace: Number(e.target.value) || 12 }))
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                      <div>
                        <label htmlFor="gr-hibernate" className="block text-[11px] text-slate-600 mb-1">
                          Auto-Hibernate (s)
                        </label>
                        <input
                          id="gr-hibernate"
                          type="number"
                          min={15}
                          max={3600}
                          value={draftPolicy.autoHibernateSec}
                          onChange={(e) =>
                            setDraftPolicy((p) => ({ ...p, autoHibernateSec: Number(e.target.value) || 60 }))
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-3 pt-1">
                      <label className="inline-flex items-center gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={draftPolicy.readOnlyMode}
                          onChange={(e) => setDraftPolicy((p) => ({ ...p, readOnlyMode: e.target.checked }))}
                        />
                        <span className="font-medium text-slate-800">Read-Only Lock (blocks SQL & Python writes)</span>
                      </label>
                      <label className="inline-flex items-center gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={draftPolicy.enforceSpendCap}
                          onChange={(e) => setDraftPolicy((p) => ({ ...p, enforceSpendCap: e.target.checked }))}
                        />
                        <span className="font-medium text-slate-800">Enforce Monthly Spend Cap</span>
                      </label>
                    </div>

                    {policySavedMsg && (
                      <div className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-emerald-800">
                        {policySavedMsg}
                      </div>
                    )}
                  </form>

                  {/* Live SSE Linux Host Telemetry */}
                  <div className="md:col-span-5 rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                        <Activity className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                        Live Host Telemetry (SSE)
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {host ? `${host.platform} · ${host.nodeVersion}` : 'Connecting...'}
                      </span>
                    </div>

                    {host ? (
                      <dl className="grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums">
                        <dt className="text-slate-500">Host CPU ({host.cpuCores} cores)</dt>
                        <dd className="text-right font-semibold text-slate-900">{host.cpuUtilPct.toFixed(1)}%</dd>
                        <dt className="text-slate-500">Load Avg (1m / 5m)</dt>
                        <dd className="text-right text-slate-900">
                          {host.loadAvg1m} / {host.loadAvg5m}
                        </dd>
                        <dt className="text-slate-500">Host RAM</dt>
                        <dd className="text-right text-slate-900">
                          {host.usedMemGB} / {host.totalMemGB} GB ({host.memUtilPct}%)
                        </dd>
                        <dt className="text-slate-500">Server RSS / Heap</dt>
                        <dd className="text-right text-slate-900">
                          {host.processRssMB} MB / {host.processHeapUsedMB} MB
                        </dd>
                        <dt className="text-slate-500">Branch SQLite Disk</dt>
                        <dd className="text-right text-slate-900">{host.branchDiskKB.toFixed(1)} KB</dd>
                        <dt className="text-slate-500">SQL / Python Runs</dt>
                        <dd className="text-right text-slate-900">
                          {host.executions.sqlRuns} / {host.executions.pythonRuns} (err: {host.executions.errors})
                        </dd>
                        <dt className="text-slate-500">Measured p50 / p95</dt>
                        <dd className="text-right text-blue-700">
                          {host.executions.p50LatencyMs !== null ? `${host.executions.p50LatencyMs} ms` : '—'} /{' '}
                          {host.executions.p95LatencyMs !== null ? `${host.executions.p95LatencyMs} ms` : '—'}
                        </dd>
                        <dt className="text-slate-500">Server Uptime</dt>
                        <dd className="text-right text-slate-900">{host.uptimeSec}s</dd>
                      </dl>
                    ) : (
                      <p className="text-slate-500">Waiting for live telemetry stream from /api/v3/telemetry/stream...</p>
                    )}
                  </div>
                </div>
              )}

              {/* 4. CLIENT BILLING & PAYMENTS APP */}
              {activeApp === 'billing' && (
                <BillingClientPanel
                  workspace={workspace}
                  billing={billing}
                  onBillingUpdated={onBillingUpdated}
                />
              )}

              {/* 5. SECURITY, BYOC & LIVE AUDIT LOG APP */}
              {activeApp === 'byoc' && (
                <div className="p-4 grid grid-cols-1 md:grid-cols-12 gap-4 text-xs">
                  <div className="md:col-span-5 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">Workspace Security & BYOC</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={workspace.byocEnabled}
                        onClick={() => void onUpdateWorkspaceSecurity({ byocEnabled: !workspace.byocEnabled })}
                        className={`rounded px-2.5 py-1 text-[11px] font-medium ${
                          workspace.byocEnabled
                            ? 'bg-emerald-600 text-white'
                            : 'border border-slate-300 bg-white text-slate-700'
                        }`}
                      >
                        {workspace.byocEnabled ? 'BYOC Enabled' : 'Enable BYOC'}
                      </button>
                    </div>

                    <div className="grid grid-cols-2 gap-2">
                      <div>
                        <label htmlFor="os-byoc-transport" className="block text-[11px] text-slate-600 mb-1">
                          Private Transport
                        </label>
                        <select
                          id="os-byoc-transport"
                          value={workspace.byocTransport}
                          onChange={(e) =>
                            void onUpdateWorkspaceSecurity({ byocTransport: e.target.value as ByocTransport })
                          }
                          className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                        >
                          <option value="aws-privatelink">AWS PrivateLink</option>
                          <option value="gcp-psc">GCP Private Service Connect</option>
                          <option value="azure-pl">Azure Private Link</option>
                          <option value="byom-metal">Bare-Metal Outbound mTLS</option>
                        </select>
                      </div>
                      <div className="flex items-end">
                        <button
                          type="button"
                          onClick={() =>
                            void onUpdateWorkspaceSecurity({
                              strictRegionResidency: !workspace.strictRegionResidency,
                            })
                          }
                          className={`w-full rounded border px-2 py-1 text-xs font-medium ${
                            workspace.strictRegionResidency
                              ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                              : 'border-slate-300 bg-white text-slate-700'
                          }`}
                        >
                          Region Lock: {workspace.strictRegionResidency ? workspace.region : 'Off'}
                        </button>
                      </div>
                    </div>

                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (cmkEdit.trim().length < 4) return;
                        await onUpdateWorkspaceSecurity({ cmkKeyRef: cmkEdit.trim() });
                        setSecSavedMsg('Customer KMS key reference updated.');
                        setTimeout(() => setSecSavedMsg(null), 2500);
                      }}
                      className="flex gap-1.5"
                    >
                      <label htmlFor="os-cmk-input" className="sr-only">
                        Customer KMS Key Reference
                      </label>
                      <input
                        id="os-cmk-input"
                        type="text"
                        value={cmkEdit}
                        onChange={(e) => setCmkEdit(e.target.value)}
                        className="flex-1 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900"
                        placeholder="arn:aws:kms:..."
                      />
                      <button
                        type="submit"
                        className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                      >
                        Save KMS
                      </button>
                    </form>

                    {secSavedMsg && <div className="text-[11px] text-emerald-700">{secSavedMsg}</div>}

                    {!workspace.claimed && (
                      <button
                        type="button"
                        onClick={onOpenClaimModal}
                        className="w-full rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                      >
                        Claim Workspace ({workspace.ttlHoursRemaining}h TTL remaining)
                      </button>
                    )}
                  </div>

                  {/* Egress Allowlist */}
                  <div className="md:col-span-3 space-y-2">
                    <div className="font-semibold text-slate-900">Egress Allowlist</div>
                    <form onSubmit={handleAddAllowDomain} className="flex gap-1.5">
                      <label htmlFor="os-egress-domain" className="sr-only">
                        Add Allowed Egress Domain
                      </label>
                      <input
                        id="os-egress-domain"
                        type="text"
                        value={newDomain}
                        onChange={(e) => setNewDomain(e.target.value)}
                        placeholder="api.stripe.com"
                        className="min-w-0 flex-1 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900"
                      />
                      <button
                        type="submit"
                        className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                      >
                        Add
                      </button>
                    </form>
                    {domainErr && (
                      <div role="alert" className="text-[11px] text-red-700">
                        {domainErr}
                      </div>
                    )}
                    <ul className="space-y-1 max-h-28 overflow-y-auto">
                      {workspace.egressAllowlist.map((dom) => (
                        <li
                          key={dom}
                          className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[10px] text-slate-800"
                        >
                          <span className="truncate">{dom}</span>
                          <button
                            type="button"
                            aria-label={`Remove ${dom}`}
                            onClick={() => void onRemoveAllowlistDomain(dom)}
                            className="text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="h-3 w-3" aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Real Persisted Audit Log */}
                  <div className="md:col-span-4 rounded-md border border-slate-200 bg-slate-50/70 p-2.5 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">Persisted Audit Log</span>
                      <button
                        type="button"
                        onClick={() => void onRefreshAuditLog()}
                        className="text-[10px] font-medium text-blue-700 hover:underline"
                      >
                        Refresh
                      </button>
                    </div>
                    <ul className="space-y-1 max-h-36 overflow-y-auto font-mono text-[10px]">
                      {auditEvents.length === 0 ? (
                        <li className="text-slate-500">No audit events recorded yet.</li>
                      ) : (
                        auditEvents.slice(0, 15).map((ev) => (
                          <li
                            key={ev.id}
                            className="flex items-center justify-between gap-2 rounded border border-slate-200 bg-white px-2 py-1"
                          >
                            <span className="truncate text-slate-800">{ev.action}</span>
                            <span className="shrink-0 text-slate-400">
                              {new Date(ev.createdAt).toLocaleTimeString()}
                            </span>
                          </li>
                        ))
                      )}
                    </ul>
                  </div>
                </div>
              )}

              {/* AGENT MESH (4th ABI UnifiedBranchManifest + IETF agentproto / DAWN / WIMSE / Binary Transport / MMU Guard) */}
              {activeApp === 'agentproto' && (
                <AgentProtoPanel
                  workspace={workspace}
                  activeBranch={activeBranch}
                  onWorkspaceSynced={(updated, focusBranchId) => onWorkspaceSynced(updated, focusBranchId)}
                />
              )}

              {/* GLOBAL JURISDICTIONS (CA DEFAULT + US, EU, ASIA, AU ASD ISM DEC 2026, RU), AUTONOMOUS WATCHDOG & WINDOWS .EXE INSTALLER */}
              {activeApp === 'global' && (
                <GlobalCompliancePanel initialSubTab={globalInitialTab} />
              )}

              {/* SOVEREIGN HUB & COMPLETE LIFECYCLE (PRIVATE VAULT, x402, POD P&L, OSCAL ISM, ye1.der PKI, AI SECURITY, WINDOWS NET/DoH) */}
              {activeApp === 'sovereign' && (
                <SovereignLifecyclePanel />
              )}
            </section>
          )}

          {/* Windows-Style Minimalist Bottom OS Taskbar */}
          <nav
            aria-label="ActiveCore OS Taskbar"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-300/95 bg-white/95 px-3 py-2 shadow-md"
          >
            {/* Left: OS App Launchers */}
            <div className="flex flex-wrap items-center gap-1">
              {OS_APPS.map((app) => {
                const Icon = app.icon;
                const isOpen = activeApp === app.id;
                return (
                  <button
                    key={app.id}
                    type="button"
                    aria-pressed={isOpen}
                    onClick={() => onSelectApp(isOpen ? null : app.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      isOpen
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{app.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Right: 3D Camera Presets & Exploded Layer Slider */}
            <div className="flex flex-wrap items-center gap-2 border-l border-slate-200 pl-2.5">
              <div className="flex items-center gap-1">
                {(Object.keys(CAMERA_PRESETS) as CameraPresetId[]).map((presetId) => (
                  <button
                    key={presetId}
                    type="button"
                    onClick={() => onSelectCamera(presetId)}
                    className={`rounded px-2 py-1 text-[11px] font-medium transition-colors ${
                      cameraPreset === presetId
                        ? 'bg-blue-50 text-blue-800 border border-blue-200'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    {CAMERA_PRESETS[presetId].label}
                  </button>
                ))}
              </div>

              <div className="hidden sm:flex items-center gap-1.5 pl-1">
                <Sliders className="h-3 w-3 text-slate-400" aria-hidden="true" />
                <label htmlFor="os-explode-slider" className="text-[11px] text-slate-600">
                  Explode
                </label>
                <input
                  id="os-explode-slider"
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={explodedAmount}
                  onChange={(e) => onChangeExploded(Number(e.target.value))}
                  className="w-16 accent-blue-600"
                />
              </div>
            </div>
          </nav>
        </div>
      )}
    </div>
  );
}
