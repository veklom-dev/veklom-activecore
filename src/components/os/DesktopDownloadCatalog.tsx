import { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  Copy,
  Download,
  HardDriveDownload,
  Laptop,
  Monitor,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import {
  v3Api,
  type DesktopDownloadTargetItem,
  type DesktopOsPlatform,
  type DesktopPackageManifestResponse,
} from '../../api/v3Client';
import { usePWAInstall } from '../../hooks/usePWAInstall';

export function detectClientOsPlatform(): DesktopOsPlatform {
  if (typeof navigator === 'undefined') return 'windows';
  const hint = `${navigator.userAgent} ${navigator.platform || ''}`.toLowerCase();
  if (hint.includes('mac') || hint.includes('darwin')) return 'macos';
  if (hint.includes('linux') && !hint.includes('android')) return 'linux';
  return 'windows';
}

function formatBytesMb(bytes: number | null): string {
  if (!bytes || bytes <= 0) return 'Build on target OS';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

const OS_TABS: { id: DesktopOsPlatform; label: string; subtitle: string }[] = [
  { id: 'windows', label: 'Windows', subtitle: 'Windows 10 / 11 (.exe)' },
  { id: 'macos', label: 'macOS', subtitle: 'Apple Silicon & Intel (.dmg)' },
  { id: 'linux', label: 'Linux', subtitle: 'x86_64 & ARM64 (.AppImage / .deb)' },
];

interface DesktopDownloadCatalogProps {
  manifest: DesktopPackageManifestResponse | null;
  onRefreshManifest?: () => void;
}

export function DesktopDownloadCatalog({
  manifest,
  onRefreshManifest,
}: DesktopDownloadCatalogProps) {
  const [selectedOs, setSelectedOs] = useState<DesktopOsPlatform>(() => detectClientOsPlatform());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const { canNativeInstall, isInstalled, isIOS, install } = usePWAInstall();

  const isElectronDesktop =
    typeof window !== 'undefined' &&
    Boolean((window as unknown as { veklomDesktop?: { isDesktopApp?: boolean } }).veklomDesktop?.isDesktopApp);

  const copyValue = (key: string, val: string) => {
    void navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const targetsForOs = useMemo<DesktopDownloadTargetItem[]>(() => {
    const all = manifest?.downloadTargets ?? [];
    return all.filter((t) => t.os === selectedOs);
  }, [manifest, selectedOs]);

  const primaryTarget = useMemo(() => {
    return (
      targetsForOs.find((t) => t.recommended && t.availableOnDisk) ||
      targetsForOs.find((t) => t.availableOnDisk) ||
      targetsForOs.find((t) => t.recommended) ||
      targetsForOs[0] ||
      null
    );
  }, [targetsForOs]);

  if (!manifest) {
    return (
      <div className="rounded-md border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600">
        Loading native OS installer catalog...
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Header + Antigravity-style OS Selector Tabs */}
      <div className="rounded-lg border border-slate-200 bg-gradient-to-br from-slate-50 via-white to-blue-50/40 p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3 max-w-xl">
            <img
              src="/veklom-activecore-logo.webp"
              alt="VEKLOM ActiveCore — The Stateful Agent Cloud"
              className="hidden sm:block h-14 w-24 shrink-0 rounded-md object-cover border border-slate-800 bg-slate-950 shadow-xs"
            />
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                  <HardDriveDownload className="h-4 w-4 text-blue-600" aria-hidden="true" />
                  Download Veklom ActiveCore v{manifest.version}
                </span>
              {isElectronDesktop ? (
                <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                  Running Native Desktop App
                </span>
              ) : isInstalled ? (
                <span className="rounded-full bg-blue-100 px-2 py-0.5 text-[10px] font-semibold text-blue-800">
                  PWA Installed
                </span>
              ) : null}
              {manifest.nativeBuildReady && (
                <span className="rounded-full bg-emerald-50 border border-emerald-200 px-2 py-0.5 text-[10px] font-medium text-emerald-700">
                  Native Windows .exe Ready
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600">
              Native OS installer bundling the Electron shell, local Express/SQLite CoW engine, Sovereign Switchboard,
              OSCAL ISM baselines, PKI inspector, and Spatial 3D Hardware OS directly on your system.
            </p>
            </div>
          </div>

          {onRefreshManifest && (
            <button
              type="button"
              onClick={onRefreshManifest}
              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
            >
              Refresh Binaries
            </button>
          )}
        </div>

        {/* OS Switcher Pills (Windows / macOS / Linux) */}
        <div className="grid grid-cols-3 gap-2">
          {OS_TABS.map((osTab) => {
            const active = selectedOs === osTab.id;
            const readyCount = (manifest.downloadTargets ?? []).filter(
              (t) => t.os === osTab.id && t.availableOnDisk
            ).length;
            return (
              <button
                key={osTab.id}
                type="button"
                onClick={() => setSelectedOs(osTab.id)}
                className={`rounded-md border px-3 py-2 text-left transition ${
                  active
                    ? 'border-slate-900 bg-slate-900 text-white shadow-xs'
                    : 'border-slate-200 bg-white text-slate-800 hover:bg-slate-50'
                }`}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
                    {osTab.id === 'windows' ? (
                      <Monitor className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : osTab.id === 'macos' ? (
                      <Laptop className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    {osTab.label}
                  </span>
                  {readyCount > 0 && (
                    <span
                      className={`rounded px-1.5 py-0.5 text-[9px] font-semibold ${
                        active ? 'bg-emerald-500/20 text-emerald-200' : 'bg-emerald-100 text-emerald-800'
                      }`}
                    >
                      {readyCount} Ready
                    </span>
                  )}
                </div>
                <div className={`text-[10px] mt-0.5 truncate ${active ? 'text-slate-300' : 'text-slate-500'}`}>
                  {osTab.subtitle}
                </div>
              </button>
            );
          })}
        </div>

        {/* Primary Highlighted Native Download Action */}
        {primaryTarget && (
          <div className="rounded-md border border-slate-300 bg-white p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5 min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-slate-900">{primaryTarget.title}</span>
                <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                  {primaryTarget.archLabel}
                </span>
                {primaryTarget.availableOnDisk && (
                  <span className="rounded bg-emerald-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-800">
                    {formatBytesMb(primaryTarget.sizeBytes)}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-600">{primaryTarget.subtitle}</p>
              {primaryTarget.sha256 && (
                <div className="font-mono text-[10px] text-slate-500 truncate">
                  SHA-256: {primaryTarget.sha256}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {primaryTarget.availableOnDisk ? (
                <a
                  href={primaryTarget.downloadUrl}
                  download={primaryTarget.fileName}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-blue-700"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Download {primaryTarget.format}
                </a>
              ) : (
                <button
                  type="button"
                  onClick={() => copyValue(`build-${primaryTarget.id}`, primaryTarget.buildCommand)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
                >
                  {copiedKey === `build-${primaryTarget.id}` ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {copiedKey === `build-${primaryTarget.id}` ? 'Copied Build Cmd' : `Copy ${primaryTarget.osLabel} Build Cmd`}
                </button>
              )}

              {canNativeInstall && (
                <button
                  type="button"
                  onClick={() => void install()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                  Install PWA Shell
                </button>
              )}
              {isIOS && <span className="text-[11px] text-slate-600">Safari iOS: Share → Add to Home Screen</span>}
            </div>
          </div>
        )}

        {/* Architecture & Installer Variant List for Selected OS */}
        <div className="rounded-md border border-slate-200 bg-white divide-y divide-slate-100">
          {targetsForOs.map((target) => (
            <div key={target.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] font-semibold text-slate-900">{target.fileName}</span>
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-700">
                    {target.format} · {target.arch.toUpperCase()}
                  </span>
                </div>
                <div className="font-mono text-[10px] text-slate-500">
                  {target.availableOnDisk
                    ? `${formatBytesMb(target.sizeBytes)} · sha256: ${target.sha256?.slice(0, 24)}...`
                    : `Not compiled on this host — run: ${target.buildCommand}`}
                </div>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                {target.sha256 && (
                  <button
                    type="button"
                    onClick={() => copyValue(`sha-${target.id}`, target.sha256!)}
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[10px] font-medium text-slate-700 hover:bg-slate-100"
                  >
                    {copiedKey === `sha-${target.id}` ? (
                      <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                    SHA-256
                  </button>
                )}

                {target.availableOnDisk ? (
                  <a
                    href={target.downloadUrl}
                    download={target.fileName}
                    className="inline-flex items-center gap-1 rounded bg-slate-900 px-2.5 py-1 text-[10px] font-semibold text-white hover:bg-slate-800"
                  >
                    <Download className="h-3 w-3" aria-hidden="true" />
                    Download
                  </a>
                ) : (
                  <button
                    type="button"
                    onClick={() => copyValue(`cmd-${target.id}`, target.buildCommand)}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[10px] font-medium text-slate-700 hover:bg-slate-100"
                  >
                    {copiedKey === `cmd-${target.id}` ? (
                      <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                    Build Cmd
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Supply-Chain Verification & Alternative Installers Drawer */}
      <details className="rounded-md border border-slate-200 bg-white">
        <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2 text-[11px] font-medium text-slate-700 hover:bg-slate-50">
          <span>
            Enterprise Supply-Chain Verification, SBOM / CBOM &amp; Script Installers (v{manifest.version})
          </span>
          <ChevronDown className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
        </summary>
        <div className="border-t border-slate-200 p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className="font-mono text-slate-600">
              SBOM: {manifest.sbomSummary.specVersion} ({manifest.sbomSummary.componentCount} pkgs) · CBOM:{' '}
              {manifest.cbomSummary.tlsMinimum} / PQC {manifest.cbomSummary.pqcDeadlineYear}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <a
                href={manifest.windowsOneClickExeUrl}
                download="Install-Veklom-ActiveCore-EXE.cmd"
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100"
              >
                <Download className="h-3 w-3" aria-hidden="true" />
                1-Click Bootstrap (.cmd)
              </a>
              <a
                href={manifest.windowsZipBundleUrl}
                download={`Veklom-ActiveCore-Win64-EXE-Installer-${manifest.version}.zip`}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100"
              >
                <Download className="h-3 w-3" aria-hidden="true" />
                Enterprise Scripts &amp; BOM (.zip)
              </a>
              <button
                type="button"
                onClick={() => copyValue('win-build-cmd', manifest.buildCommandWindows)}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100"
              >
                {copiedKey === 'win-build-cmd' ? (
                  <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )}
                {copiedKey === 'win-build-cmd' ? 'Copied Build Cmd' : 'Copy Win .exe Build Script'}
              </button>
            </div>
          </div>

          <div className="max-h-48 overflow-auto divide-y divide-slate-100 rounded border border-slate-200">
            {manifest.artifacts.map((art) => (
              <div key={art.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                <div className="min-w-0">
                  <div className="font-mono text-[11px] font-medium text-slate-900 truncate">{art.fileName}</div>
                  <div className="font-mono text-[9px] text-slate-400">
                    {(art.sizeBytes / 1024).toFixed(1)} KB · sha256: {art.sha256.slice(0, 24)}
                  </div>
                </div>
                <a
                  href={art.downloadUrl}
                  download={art.fileName}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-100"
                >
                  <Download className="h-3 w-3" aria-hidden="true" />
                  Get
                </a>
              </div>
            ))}
          </div>
        </div>
      </details>
    </div>
  );
}

interface DesktopDownloadModalProps {
  onClose: () => void;
}

export function DesktopDownloadModal({ onClose }: DesktopDownloadModalProps) {
  const [manifest, setManifest] = useState<DesktopPackageManifestResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadManifest = () => {
    setError(null);
    v3Api
      .getDesktopPackageManifest()
      .then((res) => setManifest(res))
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load desktop installer manifest.'));
  };

  useEffect(() => {
    loadManifest();
  }, []);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="Download Veklom ActiveCore Desktop Application"
    >
      <div className="w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-xl border border-slate-300 bg-white p-5 shadow-2xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Veklom ActiveCore Desktop Installer
            </h2>
            <p className="text-xs text-slate-600">
              Choose your operating system to download the native standalone desktop package onto your computer.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close download modal"
            className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {error && (
          <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">{error}</div>
        )}

        <DesktopDownloadCatalog manifest={manifest} onRefreshManifest={loadManifest} />
      </div>
    </div>
  );
}
