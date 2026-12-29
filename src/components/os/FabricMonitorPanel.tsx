import { useEffect, useState, type FormEvent } from 'react';
import { Activity, AlertTriangle, CheckCircle2, Cpu, HardDrive, Play, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { VeklomActivityCue } from '../VeklomActivityCue';
import {
  v3Api,
  type FabricMonitorConfig,
  type FabricMonitorSnapshot,
  type MonitorSeverity,
} from '../../api/v3Client';

interface FabricMonitorPanelProps {
  monitor: FabricMonitorSnapshot | null;
  onRefresh: () => Promise<void>;
  onUpdateConfig: (patch: Partial<FabricMonitorConfig>) => Promise<void>;
  onClearAlerts: () => Promise<void>;
}

const SEVERITY_BADGE: Record<MonitorSeverity, string> = {
  nominal: 'border-emerald-200 bg-emerald-50 text-emerald-800',
  warning: 'border-amber-200 bg-amber-50 text-amber-800',
  critical: 'border-red-200 bg-red-50 text-red-800',
};

const CLOCK_STATE_LABEL: Record<
  FabricMonitorSnapshot['current']['cpuFrequency']['clockState'],
  string
> = {
  L0_NOMINAL: 'L0 Nominal Clock',
  L1_LIGHT_SIMD: 'L1 Light SIMD Dip',
  L2_HEAVY_AVX512_THROTTLE: 'L2 Heavy AVX-512 Downclock',
};

export function FabricMonitorPanel({
  monitor,
  onRefresh,
  onUpdateConfig,
  onClearAlerts,
}: FabricMonitorPanelProps) {
  const [rssCap, setRssCap] = useState(monitor?.config.rssThresholdPct ?? 50);
  const [warnDrop, setWarnDrop] = useState(monitor?.config.downclockWarnPct ?? 8);
  const [critDrop, setCritDrop] = useState(monitor?.config.downclockCriticalPct ?? 15);
  const [baselineOverride, setBaselineOverride] = useState(
    monitor?.config.baselineFreqMHzOverride ? String(monitor.config.baselineFreqMHzOverride) : ''
  );
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [homeostatic, setHomeostatic] = useState<Record<string, any> | null>(null);
  const [homeoBench, setHomeoBench] = useState<Record<string, any> | null>(null);
  const [homeoBusy, setHomeoBusy] = useState(false);

  useEffect(() => {
    v3Api
      .getHomeostaticStatus()
      .then((s) => setHomeostatic(s))
      .catch(() => {});
  }, [monitor?.totalSamples]);

  useEffect(() => {
    if (!monitor) return;
    setRssCap(monitor.config.rssThresholdPct);
    setWarnDrop(monitor.config.downclockWarnPct);
    setCritDrop(monitor.config.downclockCriticalPct);
    setBaselineOverride(
      monitor.config.baselineFreqMHzOverride ? String(monitor.config.baselineFreqMHzOverride) : ''
    );
  }, [
    monitor?.config.rssThresholdPct,
    monitor?.config.downclockWarnPct,
    monitor?.config.downclockCriticalPct,
    monitor?.config.baselineFreqMHzOverride,
  ]);

  if (!monitor) {
    return (
      <div className="p-4 text-xs text-slate-600">
        Collecting live host RSS and CPU core frequency telemetry from /api/v3/monitor...
      </div>
    );
  }

  const { current, history, alerts } = monitor;
  const mem = current.memory;
  const cpu = current.cpuFrequency;

  async function handleSaveConfig(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSavedMsg(null);
    try {
      const parsedBaseline = baselineOverride.trim() ? Number(baselineOverride.trim()) : null;
      await onUpdateConfig({
        rssThresholdPct: rssCap,
        downclockWarnPct: warnDrop,
        downclockCriticalPct: critDrop,
        baselineFreqMHzOverride:
          parsedBaseline !== null && Number.isFinite(parsedBaseline) && parsedBaseline > 0
            ? parsedBaseline
            : null,
      });
      setSavedMsg('Monitor thresholds updated.');
      setTimeout(() => setSavedMsg(null), 2500);
    } finally {
      setSaving(false);
    }
  }

  async function handleManualRefresh() {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  }

  // Build clean SVG sparkline polylines from real rolling history
  const chartW = 280;
  const chartH = 54;
  const pts = history.length > 0 ? history : [];
  const freqMax = Math.max(cpu.baselineFreqMHz, ...pts.map((p) => p.avgFreqMHz), 1000);
  const freqMin = Math.max(0, freqMax * 0.65);

  const rssPolyline = pts
    .map((p, idx) => {
      const x = pts.length === 1 ? chartW / 2 : (idx / (pts.length - 1)) * chartW;
      const y = chartH - (Math.min(100, p.rssPctOfPhysicalRam) / 100) * (chartH - 6) - 3;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  const freqPolyline = pts
    .map((p, idx) => {
      const x = pts.length === 1 ? chartW / 2 : (idx / (pts.length - 1)) * chartW;
      const norm = Math.max(0, Math.min(1, (p.avgFreqMHz - freqMin) / Math.max(1, freqMax - freqMin)));
      const y = chartH - norm * (chartH - 6) - 3;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  const thresholdLineY = chartH - (Math.min(100, mem.rssThresholdPct) / 100) * (chartH - 6) - 3;

  return (
    <div className="p-4 space-y-3 text-xs">
      {/* Top Status & Active Flags Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-50/80 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${SEVERITY_BADGE[current.overallStatus]}`}
          >
            {current.overallStatus === 'nominal' ? (
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {current.overallStatus}
          </span>
          <span className="font-mono text-[11px] text-slate-700">
            Node <strong className="text-slate-900">{current.nodeName}</strong> · Source:{' '}
            <strong className="text-slate-900">{cpu.freqSource}</strong> · Samples:{' '}
            <strong className="tabular-nums text-slate-900">{monitor.totalSamples}</strong>
          </span>
          {current.activeFlags.map((flag) => (
            <span
              key={flag}
              className="rounded border border-red-300 bg-red-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-800"
            >
              FLAG: {flag}
            </span>
          ))}
        </div>

        <button
          type="button"
          onClick={() => void handleManualRefresh()}
          disabled={refreshing}
          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          {refreshing ? (
            <VeklomActivityCue kind="transport" condition="active" size={12} showCaption={false} />
          ) : (
            <RefreshCw className="h-3 w-3" aria-hidden="true" />
          )}
          Sample Now
        </button>
      </div>

      {/* Main 3-Column Monitoring Grid */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
        {/* Column 1: Resident Set Size (RSS) vs Physical RAM (>50% Flag) */}
        <div className="md:col-span-4 rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
              <HardDrive className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
              Memory RSS Guard
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${SEVERITY_BADGE[mem.severity]}`}
            >
              {mem.rssViolation ? `BREACH >${mem.rssThresholdPct}%` : `OK <=${mem.rssThresholdPct}%`}
            </span>
          </div>

          <div className="flex items-baseline justify-between font-mono tabular-nums">
            <div>
              <span className="text-lg font-semibold text-slate-900">{mem.rssPctOfPhysicalRam.toFixed(2)}%</span>
              <span className="ml-1.5 text-[11px] text-slate-500">of {mem.physicalRamGB} GB RAM</span>
            </div>
            <span className="text-[11px] font-medium text-slate-700">{mem.rssMB.toFixed(1)} MB RSS</span>
          </div>

          {/* RSS Progress Bar with 50% Physical RAM Cap Marker */}
          <div className="relative h-3.5 w-full rounded bg-slate-100 border border-slate-200 overflow-hidden">
            <div
              className={`h-full transition-all ${
                mem.rssViolation
                  ? 'bg-red-600'
                  : mem.severity === 'warning'
                  ? 'bg-amber-500'
                  : 'bg-emerald-600'
              }`}
              style={{ width: `${Math.min(100, Math.max(1.5, mem.rssPctOfPhysicalRam))}%` }}
            />
            <div
              title={`RSS Alert Threshold (${mem.rssThresholdPct}% of physical RAM)`}
              className="absolute top-0 bottom-0 w-0.5 bg-slate-900"
              style={{ left: `${Math.min(98, Math.max(2, mem.rssThresholdPct))}%` }}
            />
          </div>
          <div className="flex justify-between font-mono text-[10px] text-slate-500 tabular-nums">
            <span>0%</span>
            <span className="font-semibold text-slate-700">Cap: {mem.rssThresholdPct}%</span>
            <span>Heap: {mem.heapUsedMB} MB</span>
          </div>

          <p
            className={`rounded border px-2 py-1.5 text-[11px] leading-snug ${SEVERITY_BADGE[mem.severity]}`}
          >
            {mem.statusMessage}
          </p>

          {/* Live History Sparkline */}
          <div className="border-t border-slate-100 pt-2 space-y-1">
            <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
              <span className="inline-flex items-center gap-1">
                <Activity className="h-3 w-3 text-blue-600" aria-hidden="true" />
                Live Trend ({pts.length} samples)
              </span>
              <span className="flex items-center gap-2">
                <span className="text-emerald-700">RSS %</span>
                <span className="text-blue-700">MHz</span>
              </span>
            </div>
            <svg
              viewBox={`0 0 ${chartW} ${chartH}`}
              className="h-14 w-full rounded border border-slate-200 bg-slate-50"
              role="img"
              aria-label="Live RSS percentage and average CPU frequency sparkline"
            >
              <line
                x1={0}
                y1={thresholdLineY}
                x2={chartW}
                y2={thresholdLineY}
                stroke="#dc2626"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              {pts.length > 1 && (
                <>
                  <polyline fill="none" stroke="#2563eb" strokeWidth="1.6" points={freqPolyline} />
                  <polyline fill="none" stroke="#059669" strokeWidth="1.6" points={rssPolyline} />
                </>
              )}
            </svg>
          </div>
        </div>

        {/* Column 2: CPU Core Frequency & AVX-512 Downclocking Detector */}
        <div className="md:col-span-5 rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
              <Cpu className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
              CPU Core Frequency & AVX-512 Guard
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${SEVERITY_BADGE[cpu.severity]}`}
            >
              {CLOCK_STATE_LABEL[cpu.clockState]}
            </span>
          </div>

          <div className="grid grid-cols-3 gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] tabular-nums">
            <div>
              <div className="text-[10px] text-slate-500">Baseline</div>
              <div className="font-semibold text-slate-900">{cpu.baselineFreqMHz} MHz</div>
            </div>
            <div>
              <div className="text-[10px] text-slate-500">Avg / Min</div>
              <div className="font-semibold text-blue-700">
                {cpu.avgFreqMHz} / {cpu.minCoreFreqMHz}
              </div>
            </div>
            <div>
              <div className="text-[10px] text-slate-500">Max Drop</div>
              <div
                className={`font-semibold ${
                  cpu.avx512DownclockingFlagged ? 'text-red-700' : 'text-emerald-700'
                }`}
              >
                -{cpu.frequencyDropPct.toFixed(1)}%
              </div>
            </div>
          </div>

          {/* Per-Core Live Frequency Bars */}
          <div className="space-y-1 max-h-28 overflow-y-auto pr-1">
            {cpu.cores.map((core) => {
              const pctOfBase = Math.max(
                8,
                Math.min(100, (core.freqMHz / Math.max(1, core.baselineMHz)) * 100)
              );
              return (
                <div key={core.coreId} className="flex items-center gap-2 font-mono text-[10px] tabular-nums">
                  <span className="w-12 shrink-0 text-slate-600">Core {core.coreId}</span>
                  <div className="flex-1 h-2.5 rounded bg-slate-100 border border-slate-200 overflow-hidden">
                    <div
                      className={`h-full ${
                        core.dropPct >= monitor.config.downclockCriticalPct
                          ? 'bg-red-600'
                          : core.downclocked
                          ? 'bg-amber-500'
                          : 'bg-blue-600'
                      }`}
                      style={{ width: `${pctOfBase}%` }}
                    />
                  </div>
                  <span className="w-24 shrink-0 text-right text-slate-800">
                    {core.freqMHz} MHz {core.dropPct > 0 ? `(-${core.dropPct}%)` : ''}
                  </span>
                </div>
              );
            })}
          </div>

          <p className={`rounded border px-2 py-1.5 text-[11px] leading-snug ${SEVERITY_BADGE[cpu.severity]}`}>
            {cpu.statusMessage}
          </p>

          {/* Detected Real AVX-512 Hardware ISA Flags */}
          <div className="border-t border-slate-100 pt-1.5">
            <div className="text-[10px] font-semibold text-slate-500 mb-1">
              Detected Host AVX-512 ISA Flags ({cpu.avx512Flags.length})
            </div>
            {cpu.avx512Flags.length > 0 ? (
              <div className="flex flex-wrap gap-1">
                {cpu.avx512Flags.map((flag) => (
                  <span
                    key={flag}
                    className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                  >
                    {flag}
                  </span>
                ))}
              </div>
            ) : (
              <div className="text-[10px] text-slate-500">No AVX-512 flags advertised in /proc/cpuinfo.</div>
            )}
          </div>
        </div>

        {/* Column 3: Configurable Thresholds + Alert History */}
        <div className="md:col-span-3 flex flex-col gap-2.5">
          <form
            onSubmit={handleSaveConfig}
            className="rounded-md border border-slate-200 bg-slate-50/70 p-2.5 space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900">Alert Thresholds</span>
              <button
                type="submit"
                disabled={saving}
                className="rounded bg-blue-600 px-2 py-0.5 text-[10px] font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {saving ? 'Saving...' : 'Save'}
              </button>
            </div>

            <div className="grid grid-cols-2 gap-1.5">
              <div>
                <label htmlFor="mon-rss-cap" className="block text-[10px] text-slate-600 mb-0.5">
                  RSS Cap (%)
                </label>
                <input
                  id="mon-rss-cap"
                  type="number"
                  min={5}
                  max={95}
                  step={1}
                  value={rssCap}
                  onChange={(e) => setRssCap(Number(e.target.value) || 50)}
                  className="w-full rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px] text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="mon-base-mhz" className="block text-[10px] text-slate-600 mb-0.5">
                  Base MHz (opt)
                </label>
                <input
                  id="mon-base-mhz"
                  type="number"
                  min={500}
                  max={8000}
                  placeholder="Auto"
                  value={baselineOverride}
                  onChange={(e) => setBaselineOverride(e.target.value)}
                  className="w-full rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px] text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="mon-warn-drop" className="block text-[10px] text-slate-600 mb-0.5">
                  L1 Warn Drop %
                </label>
                <input
                  id="mon-warn-drop"
                  type="number"
                  min={2}
                  max={40}
                  step={1}
                  value={warnDrop}
                  onChange={(e) => setWarnDrop(Number(e.target.value) || 8)}
                  className="w-full rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px] text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="mon-crit-drop" className="block text-[10px] text-slate-600 mb-0.5">
                  L2 Crit Drop %
                </label>
                <input
                  id="mon-crit-drop"
                  type="number"
                  min={3}
                  max={60}
                  step={1}
                  value={critDrop}
                  onChange={(e) => setCritDrop(Number(e.target.value) || 15)}
                  className="w-full rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px] text-slate-900"
                />
              </div>
            </div>

            {savedMsg && <div className="text-[10px] font-medium text-emerald-700">{savedMsg}</div>}
          </form>

          <div className="flex-1 rounded-md border border-slate-200 bg-slate-50/70 p-2.5 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900">Flagged Alerts ({alerts.length})</span>
              {alerts.length > 0 && (
                <button
                  type="button"
                  onClick={() => void onClearAlerts()}
                  className="inline-flex items-center gap-0.5 text-[10px] text-slate-500 hover:text-red-700"
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                  Clear
                </button>
              )}
            </div>
            <ul className="space-y-1 max-h-28 overflow-y-auto">
              {alerts.length === 0 ? (
                <li className="text-[10px] text-slate-500">
                  No RSS (&gt;{mem.rssThresholdPct}%) or AVX-512 downclocking violations recorded.
                </li>
              ) : (
                alerts.slice(0, 10).map((al) => (
                  <li
                    key={al.id}
                    className={`rounded border px-2 py-1 text-[10px] ${SEVERITY_BADGE[al.severity]}`}
                  >
                    <div className="flex items-center justify-between font-mono font-semibold">
                      <span>{al.code}</span>
                      <span>{new Date(al.timestamp).toLocaleTimeString()}</span>
                    </div>
                    <div className="mt-0.5 leading-tight">{al.message}</div>
                  </li>
                ))
              )}
            </ul>
          </div>
        </div>
      </div>

      {/* Compact In-Situ Homeostatic Plane & Lock-Free Telemetry Ring Strip */}
      <div className="rounded-md border border-slate-200 bg-white px-3 py-2.5 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
              <ShieldCheck className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
              In-Situ Homeostatic Admission & Lock-Free Ring
            </span>
            {homeostatic && (
              <span className="font-mono text-[10px] text-slate-600 tabular-nums">
                Ring Seq: <strong className="text-slate-900">{homeostatic.ring?.sequence ?? 0}</strong> · THP:{' '}
                <strong className={homeostatic.thpMode === 'always' ? 'text-amber-700' : 'text-emerald-700'}>
                  {homeostatic.thpMode ?? 'unknown'}
                </strong>{' '}
                · Admission:{' '}
                <strong className={homeostatic.admission?.admitted ? 'text-emerald-700' : 'text-red-700'}>
                  {homeostatic.admission?.admitted ? 'OPEN' : 'SHEDDING'}
                </strong>
              </span>
            )}
          </div>
          <button
            type="button"
            disabled={homeoBusy}
            onClick={async () => {
              setHomeoBusy(true);
              try {
                const res = await v3Api.runHomeostaticBenchmark(600);
                setHomeoBench(res.benchmark ?? res);
                if (res.homeostatic) setHomeostatic(res.homeostatic);
              } finally {
                setHomeoBusy(false);
              }
            }}
            className="inline-flex items-center gap-1 rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Play className="h-3 w-3" aria-hidden="true" />
            {homeoBusy ? 'Running 600 Trials...' : 'Run 600-Trial In-Situ Bench'}
          </button>
        </div>

        {homeoBench && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-emerald-200 bg-emerald-50/70 px-2.5 py-1.5 font-mono text-[10px] tabular-nums text-slate-800">
            <div>
              In-Situ Shared-Mem P99: <strong>{homeoBench.inSituP99Us} µs</strong> vs TCP Microservice P99:{' '}
              <strong>{homeoBench.microserviceP99Us} µs</strong> ({homeoBench.speedupRatio}x faster) · Guard Overhead:{' '}
              <strong>{homeoBench.homeostaticGuardOverheadUs} µs</strong>
            </div>
            <span className="rounded border border-emerald-300 bg-white px-1.5 py-0.5 font-semibold text-emerald-800">
              {homeoBench.decision}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
