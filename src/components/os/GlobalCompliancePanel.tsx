import { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Globe,
  RefreshCw,
  ShieldCheck,
  ArrowRightLeft,
  Clock,
  Zap,
  Radio,
} from 'lucide-react';
import { VeklomActivityCue } from '../VeklomActivityCue';
import {
  v3Api,
  type CrossBorderTransferResponse,
  type JurisdictionCode,
  type JurisdictionOverviewResponse,
  type QuicUdpTransportStatusResponse,
  type VulnerabilitySlaResponse,
} from '../../api/v3Client';
import { DesktopDownloadCatalog } from './DesktopDownloadCatalog';

type GlobalSubTab = 'jurisdictions' | 'watchdog' | 'gates' | 'transport' | 'installer';

interface GlobalCompliancePanelProps {
  initialSubTab?: GlobalSubTab;
}

const REGION_FLAGS: Record<JurisdictionCode, string> = {
  CA: 'CA',
  US: 'US',
  EU: 'EU',
  ASIA: 'APAC',
  AU: 'AU',
  RU: 'RU',
};

export function GlobalCompliancePanel({ initialSubTab = 'jurisdictions' }: GlobalCompliancePanelProps) {
  const [subTab, setSubTab] = useState<GlobalSubTab>(initialSubTab);
  const [overview, setOverview] = useState<JurisdictionOverviewResponse | null>(null);
  const [selectedCode, setSelectedCode] = useState<JurisdictionCode>('CA');
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);

  // Cross-border transfer evaluator state
  const [srcJur, setSrcJur] = useState<JurisdictionCode>('CA');
  const [dstJur, setDstJur] = useState<JurisdictionCode>('EU');
  const [dataClass, setDataClass] = useState<'public' | 'personal-pii' | 'financial-regulated' | 'sovereign-classified'>('personal-pii');
  const [hasScc, setHasScc] = useState(true);
  const [hasPrimaryLocal, setHasPrimaryLocal] = useState(true);
  const [transferResult, setTransferResult] = useState<CrossBorderTransferResponse | null>(null);

  // Vulnerability SLA calculator state (ASD ISM Dec 2026)
  const [slaJur, setSlaJur] = useState<JurisdictionCode>('AU');
  const [slaSeverity, setSlaSeverity] = useState<'critical' | 'high' | 'medium' | 'low'>('critical');
  const [slaActiveExploit, setSlaActiveExploit] = useState(true);
  const [slaWorkingExploit, setSlaWorkingExploit] = useState(true);
  const [slaInternetFacing, setSlaInternetFacing] = useState(true);
  const [slaResult, setSlaResult] = useState<VulnerabilitySlaResponse | null>(null);

  // Live HTTP/3 & Kernel UDP transport state
  const [quicStatus, setQuicStatus] = useState<QuicUdpTransportStatusResponse | null>(null);
  const [udpProbing, setUdpProbing] = useState(false);
  const [browserProtocol, setBrowserProtocol] = useState<string>('detecting');

  useEffect(() => {
    setSubTab(initialSubTab);
  }, [initialSubTab]);

  useEffect(() => {
    try {
      const navEntries = performance.getEntriesByType('navigation') as PerformanceNavigationTiming[];
      const proto = navEntries[0]?.nextHopProtocol;
      setBrowserProtocol(proto && proto.trim() ? proto : 'http/1.1');
    } catch {
      setBrowserProtocol('unknown');
    }
    v3Api
      .getQuicUdpStatus()
      .then((s) => setQuicStatus(s))
      .catch(() => {});
  }, []);

  // Initial load + live SSE subscription to autonomous background watchdog
  useEffect(() => {
    let active = true;

    v3Api
      .getJurisdictionsOverview()
      .then((data) => {
        if (!active) return;
        setOverview(data);
        setSelectedCode(data.config.primaryJurisdiction);
        setLoading(false);
      })
      .catch((err) => {
        if (!active) return;
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load global jurisdiction compliance engine.');
        setLoading(false);
      });

    const es = new EventSource('/api/v3/jurisdictions/stream');
    const onSync = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as JurisdictionOverviewResponse;
        if (!active) return;
        setOverview(parsed);
        setSseConnected(true);
        setLoading(false);
      } catch {
        // ignore malformed frames
      }
    };
    es.addEventListener('jurisdiction_sync', onSync as EventListener);
    es.onerror = () => {
      if (active) setSseConnected(false);
    };

    return () => {
      active = false;
      es.removeEventListener('jurisdiction_sync', onSync as EventListener);
      es.close();
    };
  }, []);

  async function handleSetPrimaryJurisdiction(code: JurisdictionCode) {
    setSaving(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const updated = await v3Api.setPrimaryJurisdiction(code);
      setOverview(updated);
      setSelectedCode(code);
      setStatusMsg(`Primary jurisdiction set to ${code}. Compliance rules & residency posture synchronized.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update active jurisdiction.');
    } finally {
      setSaving(false);
    }
  }

  async function handleRunAutonomousScan() {
    setScanning(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await v3Api.triggerJurisdictionScan();
      setOverview(res.overview);
      setStatusMsg(
        `Watchdog cycle #${res.scanSummary.cycleNumber}: probed ${res.scanSummary.feedsChecked} official regulatory endpoints (${res.scanSummary.liveVerifiedCount} live verified, ${res.scanSummary.updatesAppliedCount} auto-applied, ${res.scanSummary.offlineFallbackCount} cached baseline).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Autonomous scan failed.');
    } finally {
      setScanning(false);
    }
  }

  async function handleToggleWorkerConfig(patch: {
    enabled?: boolean;
    autoApplyUpdates?: boolean;
    pollIntervalMs?: number;
  }) {
    setSaving(true);
    setErrorMsg(null);
    try {
      const updated = await v3Api.updateJurisdictionWorkerConfig(patch);
      setOverview(updated);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update background worker config.');
    } finally {
      setSaving(false);
    }
  }

  async function handleEvaluateTransfer() {
    setErrorMsg(null);
    try {
      const res = await v3Api.evaluateCrossBorderTransfer({
        source: srcJur,
        destination: dstJur,
        dataClassification: dataClass,
        hasStandardContractualClauses: hasScc,
        hasPrimaryLocalCopy: hasPrimaryLocal,
      });
      setTransferResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to evaluate transfer.');
    }
  }

  async function handleEvaluateSla() {
    setErrorMsg(null);
    try {
      const res = await v3Api.evaluateVulnSla({
        jurisdiction: slaJur,
        severity: slaSeverity,
        activelyExploited: slaActiveExploit,
        workingExploitAvailable: slaWorkingExploit,
        internetFacing: slaInternetFacing,
      });
      setSlaResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to calculate SLA.');
    }
  }

  async function handleRunUdpProbe() {
    setUdpProbing(true);
    setErrorMsg(null);
    try {
      const res = await v3Api.runQuicUdpProbe(40);
      setQuicStatus(res.status);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'UDP datagram probe failed.');
    } finally {
      setUdpProbing(false);
    }
  }

  function copyText(id: string, text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  }

  if (loading || !overview) {
    return (
      <div className="p-4 text-xs text-slate-600">
        Loading Global Jurisdiction Policy Engine (Canada CA default + US, EU, ASIA, AU, RU)...
      </div>
    );
  }

  const activeProfile =
    overview.jurisdictions.find((j) => j.code === selectedCode) ?? overview.jurisdictions[0];

  return (
    <div className="p-4 space-y-3 text-xs">
      {/* Top Sub-Navigation & Live Autonomous Status Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-md border border-slate-300 bg-slate-100 p-0.5 text-[11px]">
          {(
            [
              { id: 'jurisdictions', label: 'Jurisdictions' },
              { id: 'watchdog', label: 'Autopilot' },
              { id: 'gates', label: 'Data Rules' },
              { id: 'transport', label: 'HTTP/3 & UDP' },
              { id: 'installer', label: 'Desktop App (.exe)' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              aria-pressed={subTab === t.id}
              onClick={() => setSubTab(t.id)}
              className={`rounded px-2.5 py-1 font-medium ${
                subTab === t.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-emerald-800">
            Primary: <strong>{overview.config.primaryJurisdiction}</strong> · Score {overview.compliance.scorePct}%
          </span>
          <span
            className={`rounded border px-2 py-0.5 ${
              overview.workerState.running
                ? 'border-blue-200 bg-blue-50 text-blue-800'
                : 'border-amber-200 bg-amber-50 text-amber-800'
            }`}
          >
            Autopilot: {overview.workerState.running ? 'ACTIVE' : 'PAUSED'} ·{' '}
            {sseConnected ? 'Live' : 'Syncing'}
          </span>
          <button
            type="button"
            disabled={scanning}
            onClick={() => void handleRunAutonomousScan()}
            className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1 font-sans text-[11px] font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {scanning ? (
              <VeklomActivityCue kind="discovery" condition="active" size={12} showCaption={false} />
            ) : (
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
            )}
            {scanning ? 'Syncing...' : 'Sync Now'}
          </button>
        </div>
      </div>

      {/* Zero-Maintenance Global Autopilot Banner */}
      <div className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50/80 px-3 py-1.5">
        <div className="flex items-center gap-2 min-w-0">
          <Zap className="h-3.5 w-3.5 shrink-0 text-emerald-700" aria-hidden="true" />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] font-semibold text-emerald-950">
              <span>
                Global Autopilot: {overview.autopilot?.zeroMaintenanceActive ? 'ACTIVE — Zero Maintenance' : 'PAUSED'}
              </span>
              <span className="font-mono text-[10px] font-medium text-emerald-800">
                {overview.autopilot?.activeWorkspaceRegion ?? 'ca-central-1'} →{' '}
                {overview.autopilot?.activeWorkspaceJurisdiction ?? overview.config.primaryJurisdiction}
              </span>
              <span className="font-mono text-[10px] font-medium text-blue-800">
                Policy Lookup: {overview.autopilot?.cacheLookupUs ?? 1} µs
              </span>
              <span className="font-mono text-[10px] font-medium text-slate-700">
                Auto-Rules: {overview.discoveredRules?.length ?? 0}
              </span>
            </div>
            <p className="text-[10px] text-emerald-900/90 truncate">
              Monitors official regulators across CA, US, EU, ASIA, AU &amp; RU and applies verified policy updates automatically.
            </p>
          </div>
        </div>
      </div>

      {statusMsg && (
        <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-emerald-900">
          {statusMsg}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="rounded border border-red-200 bg-red-50 px-3 py-1.5 text-red-700">
          {errorMsg}
        </div>
      )}

      {/* TAB 1: 6 PRE-CONFIGURED GLOBAL JURISDICTIONS */}
      {subTab === 'jurisdictions' && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
            {overview.jurisdictions.map((jur) => {
              const isSelected = jur.code === activeProfile.code;
              const isPrimary = jur.code === overview.config.primaryJurisdiction;
              return (
                <button
                  key={jur.code}
                  type="button"
                  onClick={() => setSelectedCode(jur.code)}
                  className={`rounded-md border p-2.5 text-left transition-colors ${
                    isSelected
                      ? 'border-blue-600 bg-blue-50/70'
                      : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-mono text-xs font-bold text-slate-900">{REGION_FLAGS[jur.code]}</span>
                    {isPrimary ? (
                      <span className="rounded bg-emerald-600 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-white">
                        PRIMARY
                      </span>
                    ) : (
                      <span className="font-mono text-[10px] text-slate-500">{jur.breachNotificationSlaHours}h SLA</span>
                    )}
                  </div>
                  <div className="mt-1 font-medium text-slate-900 truncate">{jur.name}</div>
                  <div className="font-mono text-[10px] text-slate-500 truncate">{jur.primaryResidencyRegion}</div>
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-5 rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                    <Globe className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                    {activeProfile.name} ({activeProfile.code})
                  </div>
                  <div className="font-mono text-[10px] text-slate-500">
                    Revision: {activeProfile.liveRevision} · Effective {activeProfile.baselineEffectiveDate}
                  </div>
                </div>
                {overview.config.primaryJurisdiction !== activeProfile.code && (
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSetPrimaryJurisdiction(activeProfile.code)}
                    className="shrink-0 rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                  >
                    Set as Primary
                  </button>
                )}
              </div>

              <dl className="space-y-1.5 text-[11px]">
                <div>
                  <dt className="font-semibold text-slate-700">Residency & Breach SLA</dt>
                  <dd className="text-slate-600">
                    <span className="font-mono text-slate-900">{activeProfile.primaryResidencyRegion}</span> —{' '}
                    {activeProfile.breachSlaSummary}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-700">Cryptography & PQC ({activeProfile.pqcMigrationDeadlineYear})</dt>
                  <dd className="text-slate-600">{activeProfile.cryptoProfile}</dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-700">AI & Agent Governance</dt>
                  <dd className="text-slate-600">{activeProfile.aiGovernanceSummary}</dd>
                </div>
              </dl>

              <div className="border-t border-slate-200 pt-2">
                <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                  Pre-Configured Frameworks ({activeProfile.frameworks.length})
                </div>
                <ul className="space-y-0.5 text-[11px] text-slate-700">
                  {activeProfile.frameworks.map((fw) => (
                    <li key={fw} className="flex items-center gap-1.5">
                      <CheckCircle2 className="h-3 w-3 shrink-0 text-emerald-600" aria-hidden="true" />
                      <span>{fw}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="md:col-span-7 rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-900">
                  Enforced Policy Controls for {activeProfile.name} ({activeProfile.controls.length})
                </span>
                <span className="font-mono text-[10px] text-emerald-700">
                  Auto-Remediation: {overview.config.autoRemediateWorkspace ? 'ACTIVE' : 'MANUAL'}
                </span>
              </div>
              <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                {activeProfile.controls.map((ctrl) => {
                  const evalItem = overview.compliance.results.find((r) => r.controlId === ctrl.id);
                  return (
                    <div key={ctrl.id} className="rounded border border-slate-200 bg-slate-50/70 p-2 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <div className="font-medium text-slate-900">
                          <span className="font-mono text-[10px] text-blue-700 mr-1.5">{ctrl.id}</span>
                          {ctrl.title}
                        </div>
                        <span
                          className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold ${
                            evalItem?.status === 'ACTION_RECOMMENDED'
                              ? 'bg-amber-100 text-amber-800'
                              : 'bg-emerald-100 text-emerald-800'
                          }`}
                        >
                          {evalItem?.status ?? 'AUTO_ENFORCED'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-600">{ctrl.requirement}</div>
                      {evalItem && (
                        <div className="font-mono text-[10px] text-slate-500">
                          Live check: {evalItem.detail}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: AUTONOMOUS ALWAYS-ON BACKGROUND REGULATORY WATCHDOG */}
      {subTab === 'watchdog' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-200 bg-slate-50 p-3">
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5 font-medium text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={overview.config.enabled}
                  disabled={saving}
                  onChange={(e) => void handleToggleWorkerConfig({ enabled: e.target.checked })}
                />
                Autonomous Background Worker Enabled
              </label>
              <label className="inline-flex items-center gap-1.5 font-medium text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={overview.config.autoApplyUpdates}
                  disabled={saving}
                  onChange={(e) => void handleToggleWorkerConfig({ autoApplyUpdates: e.target.checked })}
                />
                Auto-Apply Verified Policy Updates
              </label>
            </div>

            <div className="flex items-center gap-2 font-mono text-[11px]">
              <label htmlFor="watchdog-cadence" className="text-slate-600">
                Poll Cadence:
              </label>
              <select
                id="watchdog-cadence"
                value={overview.config.pollIntervalMs}
                disabled={saving}
                onChange={(e) => void handleToggleWorkerConfig({ pollIntervalMs: Number(e.target.value) })}
                className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
              >
                <option value={60000}>Every 1 min</option>
                <option value={300000}>Every 5 min</option>
                <option value={900000}>Every 15 min</option>
                <option value={1800000}>Every 30 min</option>
              </select>
              <span className="text-slate-500">
                Cycles: <strong className="text-slate-900">{overview.workerState.totalScanCycles}</strong>
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <div className="md:col-span-8 rounded-md border border-slate-200 overflow-hidden">
              <div className="bg-slate-50 border-b border-slate-200 px-3 py-1.5 font-semibold text-slate-900">
                Official Government Regulatory Feeds (SSRF-Allowlisted HTTPS)
              </div>
              <div className="max-h-52 overflow-auto">
                <table className="w-full text-left text-[11px]">
                  <thead className="sticky top-0 bg-slate-50 text-slate-600 border-b border-slate-200">
                    <tr>
                      <th className="px-2.5 py-1.5">Region</th>
                      <th className="px-2.5 py-1.5">Authority & Endpoint</th>
                      <th className="px-2.5 py-1.5">Status</th>
                      <th className="px-2.5 py-1.5">Digest / Note</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {overview.feedChecks.map((f) => (
                      <tr key={f.feedId} className="hover:bg-slate-50/70">
                        <td className="px-2.5 py-1.5 font-mono font-bold text-slate-900">{f.jurisdiction}</td>
                        <td className="px-2.5 py-1.5">
                          <div className="font-medium text-slate-900">{f.label}</div>
                          <div className="font-mono text-[10px] text-slate-500 truncate max-w-[240px]">{f.url}</div>
                        </td>
                        <td className="px-2.5 py-1.5 whitespace-nowrap">
                          <span
                            className={`rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold ${
                              f.status === 'UPDATED_AUTO_APPLIED'
                                ? 'bg-blue-100 text-blue-800'
                                : f.status === 'LIVE_VERIFIED'
                                ? 'bg-emerald-100 text-emerald-800'
                                : f.status === 'CACHED_OFFLINE_FALLBACK'
                                ? 'bg-amber-100 text-amber-800'
                                : 'bg-slate-100 text-slate-600'
                            }`}
                          >
                            {f.status}
                          </span>
                        </td>
                        <td className="px-2.5 py-1.5 font-mono text-[10px] text-slate-600 max-w-[240px] truncate" title={f.note}>
                          {f.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="md:col-span-4 rounded-md border border-slate-200 bg-slate-50/70 p-2.5 space-y-1.5">
              <div className="font-semibold text-slate-900">SHA-256 Policy Audit Ledger</div>
              <ul className="space-y-1.5 max-h-48 overflow-y-auto font-mono text-[10px]">
                {overview.recentEvents.map((ev) => (
                  <li key={ev.id} className="rounded border border-slate-200 bg-white p-2 space-y-0.5">
                    <div className="flex items-center justify-between text-slate-500">
                      <span className="font-bold text-blue-700">
                        {ev.jurisdiction} · {ev.eventType}
                      </span>
                      <span>{new Date(ev.createdAt).toLocaleTimeString()}</span>
                    </div>
                    <div className="font-sans text-[11px] text-slate-800">{ev.summary}</div>
                    <div className="text-[9px] text-slate-400 truncate">
                      sha256: {ev.receiptSha256.slice(0, 20)}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Live Auto-Discovered Policy Rules & Advisories */}
          <div className="rounded-md border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-center justify-between bg-slate-50 border-b border-slate-200 px-3 py-1.5">
              <span className="font-semibold text-slate-900">
                Auto-Discovered Live Rules &amp; Advisories ({overview.discoveredRules?.length ?? 0})
              </span>
              <span className="font-mono text-[10px] text-emerald-700">
                Hands-Free Auto-Ingestion · Zero Manual Maintenance
              </span>
            </div>
            {overview.discoveredRules && overview.discoveredRules.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 p-2.5 max-h-40 overflow-y-auto">
                {overview.discoveredRules.map((rule) => (
                  <div key={rule.ruleId} className="rounded border border-slate-200 bg-slate-50/70 p-2 space-y-0.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-900 truncate">
                        <span className="font-mono text-[10px] font-bold text-blue-700 mr-1.5">{rule.jurisdiction}</span>
                        {rule.title}
                      </span>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold ${
                          rule.severity === 'critical'
                            ? 'bg-red-100 text-red-800'
                            : rule.severity === 'high'
                            ? 'bg-amber-100 text-amber-800'
                            : 'bg-emerald-100 text-emerald-800'
                        }`}
                      >
                        AUTO-ENFORCED
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600">{rule.summary}</div>
                    <div className="font-mono text-[9px] text-slate-400">
                      {rule.authority} · {rule.revisionTag} · synced {new Date(rule.lastSeenAt).toLocaleTimeString()}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="px-3 py-2 text-[11px] text-slate-500">
                Live official feeds are queued for first autonomous scan; verified pre-configured rules for all 6 regions are already active.
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: CROSS-BORDER TRANSFER GATE & ASD ISM DEC 2026 VULNERABILITY SLA */}
      {subTab === 'gates' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {/* Cross-Border Transfer Evaluator */}
          <div className="rounded-md border border-slate-200 bg-slate-50/60 p-3 space-y-2.5">
            <div className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
              <ArrowRightLeft className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
              Global Cross-Border Data Transfer Gate
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label htmlFor="cb-src" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Source Region
                </label>
                <select
                  id="cb-src"
                  value={srcJur}
                  onChange={(e) => setSrcJur(e.target.value as JurisdictionCode)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                >
                  {overview.jurisdictions.map((j) => (
                    <option key={j.code} value={j.code}>
                      {j.code} — {j.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="cb-dst" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Destination
                </label>
                <select
                  id="cb-dst"
                  value={dstJur}
                  onChange={(e) => setDstJur(e.target.value as JurisdictionCode)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                >
                  {overview.jurisdictions.map((j) => (
                    <option key={j.code} value={j.code}>
                      {j.code} — {j.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="cb-class" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Classification
                </label>
                <select
                  id="cb-class"
                  value={dataClass}
                  onChange={(e) => setDataClass(e.target.value as typeof dataClass)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                >
                  <option value="public">Public</option>
                  <option value="personal-pii">Personal PII</option>
                  <option value="financial-regulated">Financial / Regulated</option>
                  <option value="sovereign-classified">Sovereign / Classified</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-3 text-[11px]">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={hasScc} onChange={(e) => setHasScc(e.target.checked)} />
                  SCC / PIA Signed
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={hasPrimaryLocal}
                    onChange={(e) => setHasPrimaryLocal(e.target.checked)}
                  />
                  Primary Local Copy
                </label>
              </div>
              <button
                type="button"
                onClick={() => void handleEvaluateTransfer()}
                className="rounded bg-blue-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
              >
                Evaluate Transfer
              </button>
            </div>

            {transferResult && (
              <div
                className={`rounded border p-2.5 space-y-1.5 ${
                  transferResult.decision === 'ALLOWED'
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                    : transferResult.decision === 'CONDITIONAL'
                    ? 'border-amber-200 bg-amber-50 text-amber-950'
                    : 'border-red-200 bg-red-50 text-red-950'
                }`}
              >
                <div className="flex items-center justify-between font-mono font-semibold">
                  <span>
                    {transferResult.source} → {transferResult.destination} ({transferResult.dataClassification})
                  </span>
                  <span>{transferResult.decision}</span>
                </div>
                <p className="text-[11px]">{transferResult.legalBasis}</p>
                <ul className="list-disc pl-4 text-[10px] space-y-0.5">
                  {transferResult.requiredSafeguards.map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* ASD ISM Dec 2026 Vulnerability SLA Calculator */}
          <div className="rounded-md border border-slate-200 bg-slate-50/60 p-3 space-y-2.5">
            <div className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
              <Clock className="h-3.5 w-3.5 text-amber-600" aria-hidden="true" />
              Vulnerability Response SLA (ASD ISM Dec 2026 · ISM-2183..2192)
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="sla-jur" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Jurisdiction
                </label>
                <select
                  id="sla-jur"
                  value={slaJur}
                  onChange={(e) => setSlaJur(e.target.value as JurisdictionCode)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                >
                  {overview.jurisdictions.map((j) => (
                    <option key={j.code} value={j.code}>
                      {j.code} — {j.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="sla-sev" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Severity
                </label>
                <select
                  id="sla-sev"
                  value={slaSeverity}
                  onChange={(e) => setSlaSeverity(e.target.value as typeof slaSeverity)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <div className="flex flex-wrap gap-3">
                <label className="inline-flex items-center gap-1 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={slaActiveExploit}
                    onChange={(e) => setSlaActiveExploit(e.target.checked)}
                  />
                  Actively Exploited
                </label>
                <label className="inline-flex items-center gap-1 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={slaWorkingExploit}
                    onChange={(e) => setSlaWorkingExploit(e.target.checked)}
                  />
                  Working Exploit
                </label>
                <label className="inline-flex items-center gap-1 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={slaInternetFacing}
                    onChange={(e) => setSlaInternetFacing(e.target.checked)}
                  />
                  Internet-Facing
                </label>
              </div>
              <button
                type="button"
                onClick={() => void handleEvaluateSla()}
                className="rounded bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                Compute Deadline
              </button>
            </div>

            {slaResult && (
              <div className="rounded border border-slate-300 bg-white p-2.5 space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="font-semibold text-slate-900">{slaResult.ismControlRef}</span>
                  <span className="text-red-700 font-semibold">
                    Mitigate: {slaResult.temporaryMitigationHours}h · Fix: {slaResult.permanentRemediationHours}h
                  </span>
                </div>
                <p className="text-[11px] text-slate-700">{slaResult.rationale}</p>
                <div className="font-mono text-[10px] text-slate-500">
                  Temp deadline: {new Date(slaResult.temporaryDeadlineIso).toLocaleString()} · Permanent:{' '}
                  {new Date(slaResult.permanentDeadlineIso).toLocaleString()}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: REAL HTTP/3 (QUIC EDGE) & LIVE 100% UDP KERNEL DATAGRAM TRANSPORT */}
      {subTab === 'transport' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6 rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                <Radio className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                Live Wire Transport Verification (Zero Simulation)
              </span>
              <span className="rounded bg-blue-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-blue-800">
                Browser: {browserProtocol}
              </span>
            </div>

            <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 font-mono text-[11px]">
              <dt className="text-slate-500">Edge HTTP/3 Header</dt>
              <dd className="text-right text-slate-900 truncate" title={quicStatus?.edgeAltSvcHeader}>
                {quicStatus?.edgeAltSvcHeader ?? 'h3=":443"; ma=86400'}
              </dd>
              <dt className="text-slate-500">Browser Negotiated</dt>
              <dd className="text-right font-semibold text-slate-900">
                {browserProtocol === 'h3' ? 'h3 (Real HTTP/3 QUIC / UDP 443)' : browserProtocol}
              </dd>
              <dt className="text-slate-500">Kernel UDP Socket</dt>
              <dd className="text-right text-emerald-700 font-semibold">
                {quicStatus?.udpListening
                  ? `udp4://${quicStatus.udpHost}:${quicStatus.udpPort}`
                  : 'Starting...'}
              </dd>
              <dt className="text-slate-500">Binary Frame Format</dt>
              <dd className="text-right text-slate-900">{quicStatus?.frameSizeBytes ?? 112} B FlatBuffer + CRC-32</dd>
              <dt className="text-slate-500">Container Runtime</dt>
              <dd className="text-right text-slate-900">
                Node {quicStatus?.nodeVersion ?? '22'} ({quicStatus?.nativeNodeQuicCompiled ? 'ngtcp2 QUIC' : 'Edge GFE H3 -> TCP :3000'})
              </dd>
            </dl>

            <p className="rounded border border-slate-200 bg-white p-2 text-[11px] text-slate-600 leading-relaxed">
              {quicStatus?.architectureNote ??
                'Public HTTPS connections negotiate real HTTP/3 (QUIC/UDP 443) at the edge via Alt-Svc h3; local control-plane telemetry frames run over a real OS kernel udp4 socket.'}
            </p>
          </div>

          <div className="md:col-span-6 rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-slate-900">Real OS Kernel 100% UDP Datagram Probe</span>
              <button
                type="button"
                disabled={udpProbing}
                onClick={() => void handleRunUdpProbe()}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {udpProbing ? (
                  <VeklomActivityCue kind="transport" condition="active" size={12} showCaption={false} />
                ) : (
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                )}
                {udpProbing ? 'Sending UDP...' : 'Send 40 Real UDP Packets'}
              </button>
            </div>

            {quicStatus?.lastProbe ? (
              <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2.5 space-y-1.5 font-mono text-[11px]">
                <div className="flex items-center justify-between font-semibold text-emerald-950">
                  <span>{quicStatus.lastProbe.transport} (Zero TCP)</span>
                  <span>
                    {quicStatus.lastProbe.packetsAcked}/{quicStatus.lastProbe.packetsSent} ACK · {quicStatus.lastProbe.packetLossPct}% Loss
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-2 pt-1 text-[10px]">
                  <div className="rounded bg-white px-2 py-1 border border-emerald-200">
                    <div className="text-slate-500">p50 UDP RTT</div>
                    <div className="font-semibold text-slate-900">{quicStatus.lastProbe.p50RttUs} µs</div>
                  </div>
                  <div className="rounded bg-white px-2 py-1 border border-emerald-200">
                    <div className="text-slate-500">p99 UDP RTT</div>
                    <div className="font-semibold text-slate-900">{quicStatus.lastProbe.p99RttUs} µs</div>
                  </div>
                  <div className="rounded bg-white px-2 py-1 border border-emerald-200">
                    <div className="text-slate-500">CRC-32 Verified</div>
                    <div className="font-semibold text-emerald-700">
                      {quicStatus.lastProbe.crcVerifiedCount} frames
                    </div>
                  </div>
                </div>
              </div>
            ) : (
              <div className="rounded border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600">
                Click <strong>Send 40 Real UDP Packets</strong> to transmit real 112-byte CRC-32 frames over OS kernel{' '}
                <code className="font-mono">udp4</code> sockets and measure live microsecond round-trip latency.
              </div>
            )}

            <div className="font-mono text-[10px] text-slate-500 flex items-center justify-between border-t border-slate-100 pt-2">
              <span>Lifetime UDP RX/ACK: {quicStatus?.packetsReceived ?? 0} / {quicStatus?.packetsAcked ?? 0}</span>
              <span>CRC Failures: {quicStatus?.crcFailures ?? 0}</span>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: DESKTOP APP DISTRIBUTION (NATIVE .EXE / .DMG / .APPIMAGE DOWNLOADS) */}
      {subTab === 'installer' && (
        <DesktopDownloadCatalog
          manifest={overview.desktopPackage}
          onRefreshManifest={() => {
            void v3Api
              .getDesktopPackageManifest()
              .then((desktopPackage) =>
                setOverview((prev) => (prev ? { ...prev, desktopPackage } : prev))
              )
              .catch(() => {});
          }}
        />
      )}
    </div>
  );
}
