import { useCallback, useEffect, useMemo, useState } from 'react';
import { VeklomActivityCue } from './components/VeklomActivityCue';
import type {
  ActiveWorkspace,
  DbEngine,
  GpuSliceProfile,
  IsolationRuntime,
  StorageSubstrate,
} from './models/activeFabricEngine';
import {
  computeRealSpatialVisualCues,
  type CameraPresetId,
  type SpatialVisualCueState,
} from './models/spatialTelemetry';
import type { ScenePickTarget } from './scene/activeCoreScene';
import { SpatialViewport } from './components/os/SpatialViewport';
import { TopOsBar } from './components/os/TopOsBar';
import { DesktopDownloadModal } from './components/os/DesktopDownloadCatalog';
import { AiModelsModal } from './components/os/AiModelsModal';
import { OsTaskbarDock, type OsAppId } from './components/os/OsTaskbarDock';
import { WorkspaceModal } from './components/os/WorkspaceModal';
import { OfflineIndicator } from './components/os/PWAInstallButton';
import { ActiveCoreLandingView } from './components/ActiveCoreLandingView';
import {
  v3Api,
  type AuditEventRecord,
  type BillingSummaryResponse,
  type ByocTransport,
  type ClientWorkspace,
  type FabricMonitorConfig,
  type LiveTelemetryPayload,
  type PythonExecutionResult,
  type RealSqlExecutionResult,
  type RuntimeGuardrailPolicy,
} from './api/v3Client';

const DEFAULT_POLICY: RuntimeGuardrailPolicy = {
  sqlTimeoutMs: 3000,
  pythonTimeoutMs: 4000,
  maxResultRows: 500,
  maxOutputKB: 64,
  maxBranchesPerWorkspace: 12,
  autoHibernateSec: 60,
  readOnlyMode: false,
  enforceSpendCap: true,
};

export default function App() {
  const [osMode, setOsMode] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    const params = new URLSearchParams(window.location.search);
    if (params.get('os') === '1') return true;
    if (params.get('view') === 'landing') return false;
    return window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
  });
  const [workspaces, setWorkspaces] = useState<ClientWorkspace[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string>('');
  const [activeBranchId, setActiveBranchId] = useState<string>('');
  const [billing, setBilling] = useState<BillingSummaryResponse | null>(null);
  const [policy, setPolicy] = useState<RuntimeGuardrailPolicy>(DEFAULT_POLICY);
  const [telemetry, setTelemetry] = useState<LiveTelemetryPayload | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);

  // Spatial OS Window & Camera State (default app minimized so first paint showcases unobstructed 3D Pod)
  const [activeApp, setActiveApp] = useState<OsAppId | null>(null);
  const [globalInitialTab, setGlobalInitialTab] = useState<'jurisdictions' | 'watchdog' | 'gates' | 'transport' | 'installer'>('jurisdictions');
  const [dockCollapsed, setDockCollapsed] = useState(false);
  const [cameraPreset, setCameraPreset] = useState<CameraPresetId>('overview');
  const [cameraPresetSeq, setCameraPresetSeq] = useState(0);
  const [explodedAmount, setExplodedAmount] = useState(0);

  const [lastSqlResult, setLastSqlResult] = useState<RealSqlExecutionResult | null>(null);
  const [lastPythonResult, setLastPythonResult] = useState<PythonExecutionResult | null>(null);
  const [lastPulseTarget, setLastPulseTarget] =
    useState<SpatialVisualCueState['lastPulseTarget']>('none');
  const [workloadPulseSeq, setWorkloadPulseSeq] = useState(0);
  const [modalMode, setModalMode] = useState<'claim' | 'new-workspace' | null>(null);
  const [showDownloadModal, setShowDownloadModal] = useState(false);
  const [showAiModelsModal, setShowAiModelsModal] = useState(false);

  // Hydrate 100% real server state on mount
  const loadInitialState = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [wsList, guardData, telData] = await Promise.all([
        v3Api.listWorkspaces(),
        v3Api.getGuardrails(),
        v3Api.getTelemetry(),
      ]);
      setWorkspaces(wsList);
      if (wsList.length > 0) {
        setActiveWorkspaceId((prev) => (wsList.some((w) => w.id === prev) ? prev : wsList[0].id));
        setActiveBranchId((prev) => {
          const targetWs = wsList.find((w) => w.id === activeWorkspaceId) ?? wsList[0];
          return targetWs.branches.some((b) => b.id === prev)
            ? prev
            : targetWs.branches[0]?.id ?? 'br-main';
        });
      }
      if (guardData?.policy) setPolicy(guardData.policy);
      if (telData) setTelemetry(telData);
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : 'Unable to connect to the local ActiveCore control plane.'
      );
    } finally {
      setLoading(false);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    if (!osMode) return;
    void loadInitialState();
  }, [osMode]);

  // Subscribe to live Server-Sent Events (/api/v3/telemetry/stream) for real Linux host telemetry
  useEffect(() => {
    if (!osMode) return;
    const es = new EventSource('/api/v3/telemetry/stream');
    const onTelemetry = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as LiveTelemetryPayload;
        setTelemetry(parsed);
        if (parsed.policy) setPolicy(parsed.policy);
      } catch {
        // ignore malformed frames
      }
    };
    es.addEventListener('telemetry', onTelemetry as EventListener);
    return () => {
      es.removeEventListener('telemetry', onTelemetry as EventListener);
      es.close();
    };
  }, [osMode]);

  const activeWorkspace = useMemo(
    () => workspaces.find((w) => w.id === activeWorkspaceId) ?? workspaces[0] ?? null,
    [workspaces, activeWorkspaceId]
  );

  const activeBranch = useMemo(() => {
    if (!activeWorkspace) return null;
    return activeWorkspace.branches.find((b) => b.id === activeBranchId) ?? activeWorkspace.branches[0] ?? null;
  }, [activeWorkspace, activeBranchId]);

  const refreshBilling = useCallback((wsId: string) => {
    v3Api
      .getBilling(wsId)
      .then((summary) => setBilling(summary))
      .catch(() => {});
  }, []);

  const refreshAuditLog = useCallback(async () => {
    if (!activeWorkspace) return;
    try {
      const items = await v3Api.getAuditLog(activeWorkspace.id, 25);
      setAuditEvents(items);
    } catch {
      // keep previous list
    }
  }, [activeWorkspace]);

  useEffect(() => {
    if (activeWorkspace) {
      refreshBilling(activeWorkspace.id);
    }
  }, [activeWorkspace?.id, refreshBilling]);

  const totalRuns =
    (telemetry?.host.executions.sqlRuns ?? 0) + (telemetry?.host.executions.pythonRuns ?? 0);

  const cues = useMemo(
    () =>
      computeRealSpatialVisualCues({
        cpuUtilPct: telemetry?.host.cpuUtilPct ?? 12,
        memUtilPct: telemetry?.host.memUtilPct ?? 30,
        readOnlyMode: policy.readOnlyMode,
        errorCount: telemetry?.host.executions.errors ?? 0,
        totalRuns,
        branchCount: activeWorkspace?.branches.length ?? 1,
        lastPulseTarget,
        rssViolation: telemetry?.monitor?.current.memory.rssViolation ?? false,
        avx512ClockSeverity: telemetry?.monitor?.current.cpuFrequency.severity ?? 'nominal',
      }),
    [
      telemetry?.host.cpuUtilPct,
      telemetry?.host.memUtilPct,
      telemetry?.host.executions.errors,
      telemetry?.monitor?.current.memory.rssViolation,
      telemetry?.monitor?.current.cpuFrequency.severity,
      policy.readOnlyMode,
      totalRuns,
      activeWorkspace?.branches.length,
      lastPulseTarget,
    ]
  );

  const sceneState = useMemo(
    () => ({
      branches: (activeWorkspace?.branches ?? []).map((b) => ({
        id: b.id,
        name: b.name,
        status: b.status,
      })),
      activeBranchId: activeBranch?.id ?? 'br-main',
      cues,
      showNvmlGhost: false,
      byocEnabled: activeWorkspace?.byocEnabled ?? false,
      explodedAmount,
      workloadPulseSeq,
      workloadPulseType: lastPulseTarget,
    }),
    [
      activeWorkspace?.branches,
      activeWorkspace?.byocEnabled,
      activeBranch?.id,
      cues,
      explodedAmount,
      workloadPulseSeq,
      lastPulseTarget,
    ]
  );

  // Keyboard shortcut 'H' toggles Zen 3D hide/show taskbar
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.key === 'h' || e.key === 'H') {
        setDockCollapsed((prev) => !prev);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const replaceWorkspace = useCallback((updated: ClientWorkspace) => {
    setWorkspaces((prev) => {
      const exists = prev.some((w) => w.id === updated.id);
      return exists ? prev.map((w) => (w.id === updated.id ? updated : w)) : [...prev, updated];
    });
  }, []);

  function handleSelectWorkspace(wsId: string) {
    const found = workspaces.find((w) => w.id === wsId);
    if (!found) return;
    setActiveWorkspaceId(found.id);
    setActiveBranchId(found.branches[0]?.id ?? 'br-main');
    setLastSqlResult(null);
    setLastPythonResult(null);
  }

  function handleSelectCamera(preset: CameraPresetId) {
    setCameraPreset(preset);
    setCameraPresetSeq((n) => n + 1);
  }

  function handlePick3DObject(target: ScenePickTarget) {
    setDockCollapsed(false);
    if (target.kind === 'branch') {
      setActiveBranchId(target.branchId);
      setActiveApp('branches');
      handleSelectCamera('layer1');
      return;
    }
    if (target.layerId === 'layer1') {
      setActiveApp('branches');
      handleSelectCamera('layer1');
    } else if (target.layerId === 'layer2') {
      setActiveApp('run');
      handleSelectCamera('layer2');
    } else {
      setActiveApp('monitor');
      handleSelectCamera('layer3');
    }
  }

  async function handleForkBranch(params: {
    parentBranchId: string;
    name: string;
    isolation: IsolationRuntime;
    gpuProfile: GpuSliceProfile;
    substrate: StorageSubstrate;
    engines?: DbEngine[];
  }) {
    if (!activeWorkspace) return;
    const out = await v3Api.forkBranch(activeWorkspace.id, params);
    replaceWorkspace(out.workspace);
    setActiveBranchId(out.branch.id);
    setLastSqlResult(null);
    handleSelectCamera('layer1');
  }

  async function handleCreateSnapshot(branchId: string, label?: string) {
    if (!activeWorkspace) return;
    const out = await v3Api.createSnapshot(activeWorkspace.id, branchId, label);
    replaceWorkspace(out.workspace);
  }

  async function handleDeleteBranch(branchId: string) {
    if (!activeWorkspace) return;
    const out = await v3Api.deleteBranch(activeWorkspace.id, branchId);
    replaceWorkspace(out.workspace);
    if (activeBranchId === branchId) {
      setActiveBranchId(out.workspace.branches[0]?.id ?? 'br-main');
      setLastSqlResult(null);
    }
  }

  async function handleRollbackCheckpoint(branchId: string, checkpointId: string) {
    if (!activeWorkspace) return;
    const out = await v3Api.rollbackBranch(activeWorkspace.id, branchId, checkpointId);
    replaceWorkspace(out.workspace);
    setLastSqlResult(null);
  }

  async function handlePromoteToMain(branchId: string) {
    if (!activeWorkspace) return;
    const out = await v3Api.promoteBranch(activeWorkspace.id, branchId);
    replaceWorkspace(out.workspace);
  }

  async function handleToggleHibernate(branchId: string) {
    if (!activeWorkspace) return;
    const br = activeWorkspace.branches.find((b) => b.id === branchId);
    if (!br) return;
    const action = br.status === 'active' ? 'hibernate' : 'resume';
    const out = await v3Api.setBranchPower(activeWorkspace.id, branchId, action);
    replaceWorkspace(out.workspace);
  }

  async function handleExecuteSql(query: string) {
    if (!activeWorkspace || !activeBranch) return;
    const out = await v3Api.execSql(activeWorkspace.id, activeBranch.id, query);
    replaceWorkspace(out.workspace);
    setLastSqlResult(out.result);
    setLastPulseTarget(out.result.mutated ? 'layer1-avx512' : 'layer1-scalar');
    setWorkloadPulseSeq((n) => n + 1);
    refreshBilling(activeWorkspace.id);
  }

  async function handleRunPython(code: string) {
    if (!activeWorkspace || !activeBranch) {
      throw new Error('No active branch selected.');
    }
    const out = await v3Api.runPython(activeWorkspace.id, activeBranch.id, code);
    replaceWorkspace(out.workspace);
    setLastPythonResult(out.execution);
    setLastPulseTarget('layer3-mig');
    setWorkloadPulseSeq((n) => n + 1);
    refreshBilling(activeWorkspace.id);
    return { execution: out.execution, runCostUsd: out.runCostUsd };
  }

  async function handleToggleEcaRule(ruleId: string) {
    if (!activeWorkspace) return;
    const current = activeWorkspace.ecaRules.find((r) => r.id === ruleId);
    if (!current) return;
    const updated = await v3Api.toggleEcaRule(activeWorkspace.id, ruleId, !current.enabled);
    replaceWorkspace(updated);
  }

  async function handleUpdatePolicy(patch: Partial<RuntimeGuardrailPolicy>) {
    const res = await v3Api.updateGuardrails(patch);
    setPolicy(res.policy);
  }

  async function handleRefreshMonitor() {
    const snap = await v3Api.getMonitor();
    setTelemetry((prev) => (prev ? { ...prev, monitor: snap } : prev));
  }

  async function handleUpdateMonitorConfig(patch: Partial<FabricMonitorConfig>) {
    const snap = await v3Api.updateMonitorConfig(patch);
    setTelemetry((prev) => (prev ? { ...prev, monitor: snap } : prev));
  }

  async function handleClearMonitorAlerts() {
    const snap = await v3Api.clearMonitorAlerts();
    setTelemetry((prev) => (prev ? { ...prev, monitor: snap } : prev));
  }

  async function handleUpdateWorkspaceSecurity(patch: {
    strictRegionResidency?: boolean;
    cmkKeyRef?: string;
    byocEnabled?: boolean;
    byocTransport?: ByocTransport;
  }) {
    if (!activeWorkspace) return;
    const updated = await v3Api.updateWorkspace(activeWorkspace.id, patch);
    replaceWorkspace(updated);
  }

  async function handleAddAllowlistDomain(domain: string) {
    if (!activeWorkspace) return;
    const updated = await v3Api.addAllowlistDomain(activeWorkspace.id, domain);
    replaceWorkspace(updated);
  }

  async function handleRemoveAllowlistDomain(domain: string) {
    if (!activeWorkspace) return;
    const updated = await v3Api.removeAllowlistDomain(activeWorkspace.id, domain);
    replaceWorkspace(updated);
  }

  async function handleClaimWorkspace(email: string) {
    if (!activeWorkspace) return;
    const updated = await v3Api.claimWorkspace(activeWorkspace.id, email);
    replaceWorkspace(updated);
    refreshBilling(updated.id);
  }

  async function handleCreateWorkspace(name: string, region: ActiveWorkspace['region']) {
    const { workspace } = await v3Api.createWorkspace({ name, region });
    replaceWorkspace(workspace);
    setActiveWorkspaceId(workspace.id);
    setActiveBranchId(workspace.branches[0]?.id ?? 'br-main');
    setLastSqlResult(null);
    setLastPythonResult(null);
  }

  async function handleInstantSpawnWorkspace() {
    const { workspace } = await v3Api.initWorkspace({ region: 'ca-central-1' });
    replaceWorkspace(workspace);
    setActiveWorkspaceId(workspace.id);
    setActiveBranchId(workspace.branches[0]?.id ?? 'br-main');
    setLastSqlResult(null);
    setLastPythonResult(null);
    setDockCollapsed(false);
    setActiveApp('branches');
    handleSelectCamera('overview');
  }

  function handleWorkspaceSyncedFromTool(
    updated: ClientWorkspace,
    focusBranchId?: string,
    sqlRes?: RealSqlExecutionResult,
    pyRes?: PythonExecutionResult
  ) {
    replaceWorkspace(updated);
    if (focusBranchId) setActiveBranchId(focusBranchId);
    if (sqlRes) {
      setLastSqlResult(sqlRes);
      setLastPulseTarget('layer1-avx512');
      setWorkloadPulseSeq((n) => n + 1);
    }
    if (pyRes) {
      setLastPythonResult(pyRes);
      setLastPulseTarget('layer3-mig');
      setWorkloadPulseSeq((n) => n + 1);
    }
    refreshBilling(updated.id);
  }

  function handleBillingUpdated(summary: BillingSummaryResponse, updatedWs?: ClientWorkspace) {
    setBilling(summary);
    if (updatedWs) replaceWorkspace(updatedWs);
  }

  if (!osMode) {
    return <ActiveCoreLandingView onLaunchLocalOs={() => setOsMode(true)} />;
  }

  if (loading) {
    return (
      <main className="flex h-screen w-screen items-center justify-center bg-[#e9eff5]">
        <div className="rounded-lg border border-slate-300 bg-white px-6 py-5 text-sm font-medium text-slate-700 shadow-xs">
          <VeklomActivityCue
            kind="system"
            condition="active"
            phase="materializing"
            label="Connecting to ActiveCore control plane"
            size={32}
          />
        </div>
      </main>
    );
  }

  if (loadError || !activeWorkspace || !activeBranch) {
    return (
      <main className="flex h-screen w-screen items-center justify-center bg-[#e9eff5] p-6">
        <div className="max-w-md rounded-lg border border-red-200 bg-white p-6 text-center shadow-sm space-y-3">
          <div className="flex justify-center">
            <VeklomActivityCue
              kind="system"
              condition="failed"
              liveness="disconnected"
              label="Control Plane Unavailable"
              size={32}
            />
          </div>
          <p className="text-xs text-red-700">{loadError || 'No workspaces loaded.'}</p>
          <button
            type="button"
            onClick={() => void loadInitialState()}
            className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
          >
            Retry Connection
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="relative h-screen w-screen overflow-hidden bg-[#e9eff5] select-none">
      {/* Unobstructed 100% Viewport 3D Spatial Hardware OS */}
      <SpatialViewport
        sceneState={sceneState}
        cameraPreset={cameraPreset}
        cameraPresetSeq={cameraPresetSeq}
        branchDiskKB={telemetry?.host.branchDiskKB ?? activeBranch.inspection.fileSizeKB}
        totalRuns={totalRuns}
        cpuUtilPct={telemetry?.host.cpuUtilPct ?? 0}
        rssPct={telemetry?.monitor?.current.memory.rssPctOfPhysicalRam ?? telemetry?.host.memUtilPct ?? 0}
        avx512Downclocking={telemetry?.monitor?.current.cpuFrequency.avx512DownclockingFlagged ?? false}
        onPickObject={handlePick3DObject}
      />

      {/* Minimalist Top OS Bar */}
      <TopOsBar
        workspaces={workspaces}
        activeWorkspace={activeWorkspace}
        activeBranch={activeBranch}
        telemetry={telemetry}
        billing={billing}
        onSelectWorkspace={handleSelectWorkspace}
        onInstantSpawnWorkspace={handleInstantSpawnWorkspace}
        onOpenNewWorkspace={() => setModalMode('new-workspace')}
        onOpenClaimModal={() => setModalMode('claim')}
        onOpenGlobalHub={() => {
          setGlobalInitialTab('jurisdictions');
          setDockCollapsed(false);
          setActiveApp('global');
        }}
        onOpenDesktopDownload={() => setShowDownloadModal(true)}
        onOpenAiModels={() => setShowAiModelsModal(true)}
      />

      {/* Windows-Style Minimalist Bottom OS Taskbar & Client App Windows */}
      <OsTaskbarDock
        workspace={activeWorkspace}
        activeBranch={activeBranch}
        billing={billing}
        telemetry={telemetry}
        policy={policy}
        auditEvents={auditEvents}
        activeApp={activeApp}
        globalInitialTab={globalInitialTab}
        dockCollapsed={dockCollapsed}
        cameraPreset={cameraPreset}
        explodedAmount={explodedAmount}
        lastSqlResult={lastSqlResult}
        lastPythonResult={lastPythonResult}
        onSelectApp={setActiveApp}
        onToggleCollapse={() => setDockCollapsed((v) => !v)}
        onSelectCamera={handleSelectCamera}
        onChangeExploded={setExplodedAmount}
        onSelectBranch={(id) => {
          setActiveBranchId(id);
          setLastSqlResult(null);
        }}
        onForkBranch={handleForkBranch}
        onCreateSnapshot={handleCreateSnapshot}
        onDeleteBranch={handleDeleteBranch}
        onRollbackCheckpoint={handleRollbackCheckpoint}
        onPromoteToMain={handlePromoteToMain}
        onToggleHibernate={handleToggleHibernate}
        onExecuteSql={handleExecuteSql}
        onRunPython={handleRunPython}
        onToggleEcaRule={handleToggleEcaRule}
        onUpdatePolicy={handleUpdatePolicy}
        onRefreshMonitor={handleRefreshMonitor}
        onUpdateMonitorConfig={handleUpdateMonitorConfig}
        onClearMonitorAlerts={handleClearMonitorAlerts}
        onUpdateWorkspaceSecurity={handleUpdateWorkspaceSecurity}
        onAddAllowlistDomain={handleAddAllowlistDomain}
        onRemoveAllowlistDomain={handleRemoveAllowlistDomain}
        onRefreshAuditLog={refreshAuditLog}
        onBillingUpdated={handleBillingUpdated}
        onWorkspaceSynced={handleWorkspaceSyncedFromTool}
        onOpenClaimModal={() => setModalMode('claim')}
      />

      {/* Claim / New Workspace Modal */}
      {modalMode && (
        <WorkspaceModal
          mode={modalMode}
          workspaceName={activeWorkspace.name}
          onClose={() => setModalMode(null)}
          onClaimWorkspace={handleClaimWorkspace}
          onCreateWorkspace={handleCreateWorkspace}
        />
      )}
      {/* Antigravity-Style Multi-OS Desktop Installer Modal */}
      {showDownloadModal && (
        <DesktopDownloadModal onClose={() => setShowDownloadModal(false)} />
      )}
      {showAiModelsModal && (
        <AiModelsModal onClose={() => setShowAiModelsModal(false)} />
      )}
      {/* Offline Mode Indicator (PWA) */}
      <OfflineIndicator />
    </main>
  );
}
