import { Cpu, Download, Globe, Plus, Zap } from 'lucide-react';
import type {
  BillingSummaryResponse,
  ClientWorkspace,
  ClientWorkspaceBranch,
  LiveTelemetryPayload,
} from '../../api/v3Client';

interface TopOsBarProps {
  workspaces: ClientWorkspace[];
  activeWorkspace: ClientWorkspace;
  activeBranch: ClientWorkspaceBranch;
  telemetry: LiveTelemetryPayload | null;
  billing: BillingSummaryResponse | null;
  onSelectWorkspace: (id: string) => void;
  onInstantSpawnWorkspace: () => void;
  onOpenNewWorkspace: () => void;
  onOpenClaimModal: () => void;
  onOpenGlobalHub: () => void;
  onOpenDesktopDownload: () => void;
  onOpenAiModels: () => void;
}

export function TopOsBar({
  workspaces,
  activeWorkspace,
  activeBranch,
  telemetry,
  billing,
  onSelectWorkspace,
  onInstantSpawnWorkspace,
  onOpenNewWorkspace,
  onOpenClaimModal,
  onOpenGlobalHub,
  onOpenDesktopDownload,
  onOpenAiModels,
}: TopOsBarProps) {
  const host = telemetry?.host;
  const mon = telemetry?.monitor?.current;
  const readOnly = telemetry?.policy.readOnlyMode ?? false;
  const lastMs = host?.executions.lastLatencyMs;
  const isElectronDesktop =
    typeof window !== 'undefined' &&
    Boolean((window as unknown as { veklomDesktop?: { isDesktopApp?: boolean } }).veklomDesktop?.isDesktopApp);

  return (
    <header className="pointer-events-auto fixed top-3 left-3 right-3 z-20 flex items-center justify-between gap-2 rounded-lg border border-slate-300/90 bg-white/95 px-3 py-1.5 shadow-xs">
      {/* Left: Brand & Workspace Switcher */}
      <div className="flex items-center gap-2 min-w-0">
        <div className="flex items-center gap-2 shrink-0">
          <img
            src="/veklom-master-mark.svg"
            alt="VEKLOM ActiveCore"
            className="h-7 w-7 shrink-0"
          />
          <div className="flex flex-col leading-none">
            <span className="font-display text-sm font-bold tracking-[0.06em] text-[#0B4F6C]">
              VEKLOM <span className="font-semibold tracking-tight text-slate-900">ActiveCore</span>
            </span>
            <span className="hidden md:inline text-[9px] font-medium tracking-[0.08em] uppercase text-[#06B6D4]">
              Intelligence. Engineered. Verified.
            </span>
          </div>
        </div>

        <span className="hidden sm:inline text-slate-300" aria-hidden="true">
          /
        </span>

        <div className="flex items-center gap-1.5">
          <label htmlFor="os-workspace-select" className="sr-only">
            Active Workspace
          </label>
          <select
            id="os-workspace-select"
            value={activeWorkspace.id}
            onChange={(e) => onSelectWorkspace(e.target.value)}
            className="rounded-md border border-slate-300 bg-slate-50 px-2 py-1 text-xs font-medium text-slate-900 focus:border-blue-600 focus:outline-none max-w-[190px]"
          >
            {workspaces.map((ws) => (
              <option key={ws.id} value={ws.id}>
                {ws.name} ({ws.region})
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={onInstantSpawnWorkspace}
            title="Create an instant claimable workspace"
            className="inline-flex h-7 items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2 text-[11px] font-medium text-blue-800 hover:bg-blue-100 whitespace-nowrap"
          >
            <Zap className="h-3 w-3" aria-hidden="true" />
            <span>Quick Init</span>
          </button>
          <button
            type="button"
            onClick={onOpenNewWorkspace}
            title="Create Workspace"
            aria-label="Create Workspace"
            className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-100"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <span className="hidden xl:inline font-mono text-xs text-slate-500 whitespace-nowrap">
          branch: <strong className="font-medium text-slate-900">{activeBranch.name}</strong>
        </span>
      </div>

      {/* Right: Live Host Telemetry, Compliance & Workspace Claim */}
      <div className="flex items-center gap-2.5 text-xs shrink-0">
        <div className="hidden lg:flex items-center gap-2.5 border-r border-slate-200 pr-2.5 font-mono text-[11px] tabular-nums text-slate-700 whitespace-nowrap">
          <span>
            Mode{' '}
            <strong className={readOnly ? 'text-amber-700' : 'text-emerald-700'}>
              {readOnly ? 'Read-Only' : 'Live'}
            </strong>
          </span>
          <span>
            RSS{' '}
            <strong
              className={
                mon?.memory.rssViolation
                  ? 'text-red-700'
                  : mon?.memory.severity === 'warning'
                  ? 'text-amber-700'
                  : 'text-emerald-700'
              }
            >
              {mon ? `${mon.memory.rssPctOfPhysicalRam.toFixed(1)}%` : '—'}
            </strong>
          </span>
          <span className="hidden 2xl:inline">
            Clock{' '}
            <strong
              className={
                mon?.cpuFrequency.avx512DownclockingFlagged
                  ? mon.cpuFrequency.severity === 'critical'
                    ? 'text-red-700'
                    : 'text-amber-700'
                  : 'text-slate-900'
              }
            >
              {mon ? `${mon.cpuFrequency.avgFreqMHz} MHz` : '—'}
            </strong>
          </span>
          <span>
            CPU <strong className="text-slate-900">{host ? `${host.cpuUtilPct.toFixed(1)}%` : '—'}</strong>
          </span>
          <span className="hidden 2xl:inline">
            Last Run{' '}
            <strong className="text-blue-700">{lastMs !== null && lastMs !== undefined ? `${lastMs} ms` : '—'}</strong>
          </span>
          <span>
            Credits{' '}
            <strong className="text-emerald-700">
              ${(billing?.account.creditBalanceUsd ?? 0).toFixed(2)}
            </strong>
          </span>
        </div>

        <div className="flex items-center gap-1.5 whitespace-nowrap">
          <button
            type="button"
            onClick={onOpenAiModels}
            title="AI Models & Bring Your Own Keys (Ollama Local + OpenAI-Compatible Free Tiers)"
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-blue-200 bg-blue-50 px-2.5 text-[11px] font-semibold text-blue-800 hover:bg-blue-100"
          >
            <Cpu className="h-3 w-3 text-blue-600" aria-hidden="true" />
            <span>AI Models</span>
          </button>

          {!isElectronDesktop && (
            <button
              type="button"
              onClick={onOpenDesktopDownload}
              title="Download Veklom ActiveCore Native Desktop App (.exe / .dmg / .AppImage)"
              className="inline-flex h-7 items-center gap-1.5 rounded-md bg-slate-900 px-2.5 text-[11px] font-medium text-white hover:bg-slate-800"
            >
              <Download className="h-3 w-3 text-blue-300" aria-hidden="true" />
              <span>Download .exe</span>
            </button>
          )}

          <button
            type="button"
            onClick={onOpenGlobalHub}
            title="Global Compliance & Regional Autopilot"
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 hover:text-slate-900"
          >
            <Globe className="h-3 w-3 text-emerald-600" aria-hidden="true" />
            <span>Compliance</span>
          </button>

          {isElectronDesktop ? (
            <span
              title="Running locally on 127.0.0.1 — your workspace never expires"
              className="inline-flex h-7 items-center rounded-md border border-emerald-200 bg-emerald-50 px-2.5 text-[11px] font-semibold text-emerald-800"
            >
              Local Sovereign
            </span>
          ) : activeWorkspace.claimed ? (
            <span className="font-mono text-xs text-slate-600 truncate max-w-[140px]">
              {activeWorkspace.claimedEmail}
            </span>
          ) : (
            <button
              type="button"
              onClick={onOpenClaimModal}
              className="rounded-md bg-blue-600 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
            >
              Claim ({activeWorkspace.ttlHoursRemaining}h)
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
