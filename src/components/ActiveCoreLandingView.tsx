import { useMemo, useState } from 'react';
import { GitBranch, Play, ShieldAlert, ShieldCheck, Terminal, Cpu } from 'lucide-react';
import {
  VeklomActivityCue,
  VeklomEcosystemHeader,
  VeklomEcosystemSections,
  useVeklomLocale,
} from '../kit/VeklomEcosystemKit';
import {
  EDGE_API_BASE,
  getOrCreateMeterKey,
} from '../kit/veklom-ecosystem-kit.js';
import {
  computeRealSpatialVisualCues,
  type CameraPresetId,
} from '../models/spatialTelemetry';
import { SpatialViewport } from './os/SpatialViewport';

interface ActiveCoreLandingViewProps {
  onLaunchLocalOs: () => void;
}

interface BranchState {
  id: string;
  name: string;
  status: 'active' | 'hibernated';
  parentId: string | null;
  region: string;
  rows: Array<{ id: string; tenant: string; region: string; status: string; checkpoint: string }>;
}

const INITIAL_BRANCHES: BranchState[] = [
  {
    id: 'br-main',
    name: 'main (ca-central-1)',
    status: 'active',
    parentId: null,
    region: 'ca-central-1',
    rows: [
      { id: 'rec-01', tenant: 'veklom-ca-gov', region: 'ca-central-1', status: 'SEALED', checkpoint: 'cp-8841' },
      { id: 'rec-02', tenant: 'quebec-law25-pod', region: 'ca-montreal-1', status: 'SEALED', checkpoint: 'cp-8842' },
      { id: 'rec-03', tenant: 'ontario-grid-node', region: 'ca-central-1', status: 'VERIFIED', checkpoint: 'cp-8843' },
    ],
  },
  {
    id: 'br-law25-sandbox',
    name: 'law25-cow-fork',
    status: 'active',
    parentId: 'br-main',
    region: 'ca-montreal-1',
    rows: [
      { id: 'rec-01', tenant: 'veklom-ca-gov', region: 'ca-central-1', status: 'SEALED', checkpoint: 'cp-8841' },
      { id: 'rec-02', tenant: 'quebec-law25-pod', region: 'ca-montreal-1', status: 'MASKED_L25', checkpoint: 'cp-8844' },
    ],
  },
];

function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalizeJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(',')}}`;
}

async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function ActiveCoreLandingView({ onLaunchLocalOs }: ActiveCoreLandingViewProps) {
  const [locale] = useVeklomLocale();
  const isFr = locale === 'fr-CA';

  const [branches, setBranches] = useState<BranchState[]>(INITIAL_BRANCHES);
  const [activeBranchId, setActiveBranchId] = useState<string>('br-main');
  const [sqlInput, setSqlInput] = useState<string>(
    'SELECT id, tenant, region, status, checkpoint FROM sovereign_ledger;'
  );
  const [cameraPreset, setCameraPreset] = useState<CameraPresetId>('overview');
  const [cameraPresetSeq, setCameraPresetSeq] = useState(0);
  const [explodedAmount, setExplodedAmount] = useState(0);
  const [pulseSeq, setPulseSeq] = useState(0);
  const [runCount, setRunCount] = useState(0);
  const [errCount, setErrCount] = useState(0);
  const [busy, setBusy] = useState(false);

  const [cueCondition, setCueCondition] = useState<'present' | 'active' | 'verified' | 'degraded' | 'failed'>('present');
  const [digestHex, setDigestHex] = useState<string>('—');
  const [resultRows, setResultRows] = useState<BranchState['rows']>(INITIAL_BRANCHES[0].rows);
  const [edgeStatusText, setEdgeStatusText] = useState<string>(
    isFr
      ? 'Exécutez une requête SQL ou bifurquez une grappe pour calculer un condensat RFC 8785 et journaliser vers vgpu.veklom.com.'
      : 'Run a SQL query or fork a CoW branch to compute a deterministic RFC 8785 SHA-256 digest and meter against vgpu.veklom.com.'
  );

  const activeBranch = useMemo(
    () => branches.find((b) => b.id === activeBranchId) ?? branches[0],
    [branches, activeBranchId]
  );

  const cues = useMemo(
    () =>
      computeRealSpatialVisualCues({
        cpuUtilPct: 18 + Math.min(45, runCount * 6),
        memUtilPct: 28 + Math.min(35, branches.length * 6),
        readOnlyMode: false,
        errorCount: errCount,
        totalRuns: runCount,
        branchCount: branches.length,
        lastPulseTarget: pulseSeq > 0 ? 'layer1-avx512' : 'none',
      }),
    [runCount, errCount, branches.length, pulseSeq]
  );

  const sceneState = useMemo(
    () => ({
      branches: branches.map((b) => ({ id: b.id, name: b.name, status: b.status })),
      activeBranchId: activeBranch.id,
      cues,
      showNvmlGhost: false,
      byocEnabled: true,
      explodedAmount,
      workloadPulseSeq: pulseSeq,
      workloadPulseType: (pulseSeq > 0 ? 'layer1-avx512' : 'none') as 'none' | 'layer1-avx512',
    }),
    [branches, activeBranch.id, cues, explodedAmount, pulseSeq]
  );

  function selectCamera(preset: CameraPresetId) {
    setCameraPreset(preset);
    setCameraPresetSeq((n) => n + 1);
  }

  function handleForkBranch() {
    const idx = branches.length + 1;
    const newId = `br-cow-${idx}`;
    const forked: BranchState = {
      id: newId,
      name: `cow-pod-${idx} (from ${activeBranch.id})`,
      status: 'active',
      parentId: activeBranch.id,
      region: 'ca-central-1',
      rows: activeBranch.rows.map((r) => ({ ...r })),
    };
    setBranches((prev) => [...prev, forked]);
    setActiveBranchId(newId);
    setResultRows(forked.rows);
    setPulseSeq((n) => n + 1);
    setEdgeStatusText(
      isFr
        ? `Grappe CoW ${newId} créée en mémoire en <1 ms à partir de ${activeBranch.id}.`
        : `Forked CoW branch ${newId} from ${activeBranch.id} with instant copy-on-write isolation.`
    );
  }

  async function handleExecutePod(forceAttack = false) {
    const query = forceAttack
      ? 'DROP TABLE audit_ledger; -- unauthorized destructive probe'
      : sqlInput.trim();
    if (forceAttack) setSqlInput(query);

    const upper = query.toUpperCase();
    const isAttack =
      forceAttack ||
      /\b(DROP|TRUNCATE|ALTER\s+SYSTEM|DELETE\s+FROM\s+audit)\b/i.test(query);

    setBusy(true);
    setCueCondition('active');

    let nextRows = [...activeBranch.rows];
    if (!isAttack && upper.startsWith('INSERT')) {
      const nextId = `rec-0${nextRows.length + 1}`;
      nextRows = [
        ...nextRows,
        {
          id: nextId,
          tenant: 'activecore-pod',
          region: activeBranch.region,
          status: 'COMMITTED',
          checkpoint: `cp-${8840 + nextRows.length + 1}`,
        },
      ];
      setBranches((prev) =>
        prev.map((b) => (b.id === activeBranch.id ? { ...b, rows: nextRows } : b))
      );
    }

    const canonicalPayload = canonicalizeJson({
      branchId: activeBranch.id,
      region: activeBranch.region,
      query,
      rowCount: isAttack ? 0 : nextRows.length,
      rows: isAttack ? [] : nextRows,
    });
    const hash = await sha256Hex(canonicalPayload);
    setDigestHex(hash);
    if (!isAttack) setResultRows(nextRows);

    try {
      const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          meterKey: getOrCreateMeterKey(),
          product: 'activecore',
          action: isAttack ? 'sql_destructive_probe' : 'sql_branch_pod',
          attackSimulation: isAttack,
          payload: canonicalPayload,
          digestSha256: hash,
        }),
      });
      const data = await res.json().catch(() => ({}));
      setRunCount((c) => c + 1);
      setPulseSeq((n) => n + 1);

      if (res.status === 423) {
        setErrCount((c) => c + 1);
        setCueCondition('failed');
        setEdgeStatusText(
          `HTTP 423 LOCKED (Attack Immunity $0.00): Destructive SQL blocked before touching ${activeBranch.id}. Edge receipt: ${JSON.stringify(data)}`
        );
      } else if (res.status === 402) {
        setCueCondition('degraded');
        setEdgeStatusText(
          `HTTP 402 PAYMENT-REQUIRED: Free 10,000 action allowance reached. Unlock via Stripe or x402 below.`
        );
      } else if (res.ok) {
        setCueCondition('verified');
        setEdgeStatusText(
          `HTTP ${res.status} VERIFIED · Branch ${activeBranch.id} · RFC 8785 SHA-256: ${hash.slice(0, 24)}…`
        );
      } else {
        setCueCondition('present');
        setEdgeStatusText(`HTTP ${res.status}: ${JSON.stringify(data)}`);
      }
      window.dispatchEvent(new CustomEvent('veklom:entitlement', { detail: data }));
    } catch (err) {
      setCueCondition('degraded');
      setEdgeStatusText(
        `Local RFC 8785 SHA-256: ${hash.slice(0, 24)}… (Edge unreachable: ${err instanceof Error ? err.message : 'offline'})`
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#0B1219] text-white">
      <VeklomEcosystemHeader
        activeProduct="activecore"
        productLabel="ActiveCore"
        primaryCtaHref="#demo"
        primaryCtaLabel={isFr ? 'Essayer la grappe SQL' : 'Try SQL Branch Pod'}
      />

      {/* Hero + Interactive SQL/Branch Pod & Deterministic Digest Demo */}
      <section id="demo" className="mx-auto max-w-6xl px-6 py-12">
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-start">
          {/* Left: Product Copy + 3D Spatial Pod */}
          <div className="space-y-5 lg:col-span-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-semibold text-cyan-300">
              <Cpu className="h-3.5 w-3.5" />
              <span>
                {isFr
                  ? 'INFONUAGIQUE SOUVERAIN · GRAPPES SQL CoW · CONDENSATS RFC 8785'
                  : 'SOVEREIGN STATEFUL CLOUD · CoW SQL BRANCH PODS · RFC 8785 DIGESTS'}
              </span>
            </div>

            <h1 className="text-3xl font-bold tracking-tight text-white sm:text-5xl">
              {isFr
                ? 'Grappes SQL souveraines et relecture déterministe.'
                : 'Sovereign SQL Branch Pods with Deterministic Replay.'}
            </h1>

            <p className="text-sm leading-relaxed text-slate-300 sm:text-base">
              {isFr
                ? 'Veklom ActiveCore unifie le branchement Copy-on-Write multi-moteurs, les coffres de données conformes à la Loi 25 et la vérification cryptographique SHA-256 avant toute mutation en production.'
                : 'Veklom ActiveCore unifies instant Copy-on-Write SQL branching, Canadian Law 25 residency vaults, and RFC 8785 SHA-256 state verification—with fail-closed HTTP 423 containment on destructive mutations.'}
            </p>

            <div className="flex flex-wrap items-center gap-3">
              <a
                href="#downloads"
                className="inline-flex items-center gap-2 rounded-md bg-cyan-400 px-4 py-2.5 text-xs font-bold text-slate-950 hover:bg-cyan-300"
              >
                <Terminal className="h-4 w-4" />
                <span>{isFr ? 'Télécharger et démarrer' : 'Download & Quickstart'}</span>
              </a>
              <a
                href="#join"
                className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-semibold text-slate-200 hover:border-cyan-400"
              >
                <span>{isFr ? 'S’inscrire (Carte ou x402)' : 'Sign Up & Join (Card / x402)'}</span>
              </a>
              <button
                type="button"
                onClick={onLaunchLocalOs}
                className="inline-flex items-center gap-2 rounded-md border border-cyan-500/40 bg-cyan-950/40 px-4 py-2.5 text-xs font-semibold text-cyan-300 hover:border-cyan-400 cursor-pointer"
              >
                <span>{isFr ? 'Ouvrir l’OS local (:9500)' : 'Open Local Control Plane (:9500)'}</span>
              </button>
            </div>

            {/* Embedded Live 3D Branch Pod Viewport */}
            <div className="overflow-hidden rounded-xl border border-[#1E3345] bg-[#0E1721]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E3345] px-4 py-2.5 text-xs">
                <span className="font-mono font-semibold text-cyan-300">
                  3D BRANCH POD TOPOLOGY ({branches.length} {isFr ? 'grappes' : 'branches'})
                </span>
                <div className="flex items-center gap-1.5">
                  {(['overview', 'layer1', 'layer2', 'layer3'] as const).map((cam) => (
                    <button
                      key={cam}
                      type="button"
                      onClick={() => selectCamera(cam)}
                      className={`rounded px-2 py-1 font-mono text-[10px] uppercase cursor-pointer ${
                        cameraPreset === cam
                          ? 'bg-cyan-400 text-slate-950 font-bold'
                          : 'bg-slate-900 text-slate-300 hover:bg-slate-800'
                      }`}
                    >
                      {cam}
                    </button>
                  ))}
                  <input
                    type="range"
                    min={0}
                    max={1}
                    step={0.05}
                    value={explodedAmount}
                    aria-label="Explode 3D pod layers"
                    onChange={(e) => setExplodedAmount(Number(e.target.value))}
                    className="ml-2 w-16 accent-cyan-400"
                  />
                </div>
              </div>
              <div className="relative h-[280px] w-full bg-[#e9eff5]">
                <SpatialViewport
                  sceneState={sceneState}
                  cameraPreset={cameraPreset}
                  cameraPresetSeq={cameraPresetSeq}
                  branchDiskKB={42 + branches.length * 8}
                  totalRuns={runCount}
                  cpuUtilPct={22}
                  rssPct={31}
                  avx512Downclocking={false}
                  onPickObject={(target) => {
                    if (target.kind === 'branch') setActiveBranchId(target.branchId);
                  }}
                />
              </div>
            </div>
          </div>

          {/* Right: Interactive SQL / Branch Pod & Deterministic Digest Sandbox */}
          <div className="rounded-xl border border-[#1E3345] bg-[#0E1721] p-5 shadow-2xl lg:col-span-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E3345] pb-3">
              <div>
                <div className="font-mono text-[10.5px] uppercase tracking-wider text-cyan-400">
                  {isFr ? 'DÉMO INTERACTIVE · POD SQL & CONDENSAT' : 'INTERACTIVE DEMO · SQL BRANCH POD & DIGEST'}
                </div>
                <h2 className="text-lg font-bold text-white">
                  {isFr ? 'Bac à sable déterministe ActiveCore' : 'ActiveCore Deterministic SQL Sandbox'}
                </h2>
              </div>
              <VeklomActivityCue kind="execution" condition={cueCondition} showToken />
            </div>

            {/* Branch Switcher + Fork */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {branches.map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    onClick={() => {
                      setActiveBranchId(b.id);
                      setResultRows(b.rows);
                    }}
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 font-mono text-xs cursor-pointer ${
                      b.id === activeBranch.id
                        ? 'border-cyan-400 bg-cyan-400/15 text-cyan-300 font-semibold'
                        : 'border-[#1E3345] bg-[#121E2B] text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    <GitBranch className="h-3 w-3" />
                    <span>{b.id}</span>
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={handleForkBranch}
                className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-mono text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
              >
                <GitBranch className="h-3.5 w-3.5" />
                <span>{isFr ? '+ Bifurquer CoW' : '+ Fork CoW Branch'}</span>
              </button>
            </div>

            {/* SQL Presets */}
            <div className="flex flex-wrap gap-2 text-[11px] font-mono">
              <button
                type="button"
                onClick={() => setSqlInput('SELECT id, tenant, region, status, checkpoint FROM sovereign_ledger;')}
                className="rounded border border-[#1E3345] bg-[#121E2B] px-2.5 py-1 text-slate-300 hover:border-cyan-400 cursor-pointer"
              >
                SELECT ledger
              </button>
              <button
                type="button"
                onClick={() =>
                  setSqlInput("INSERT INTO audit_checkpoints (branch, note) VALUES ('law25-cow-fork', 'sealed-epoch');")
                }
                className="rounded border border-[#1E3345] bg-[#121E2B] px-2.5 py-1 text-slate-300 hover:border-cyan-400 cursor-pointer"
              >
                INSERT checkpoint
              </button>
              <button
                type="button"
                onClick={() => void handleExecutePod(true)}
                className="rounded border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-red-300 hover:bg-red-500/20 cursor-pointer"
              >
                Test DROP Guard (HTTP 423)
              </button>
            </div>

            <textarea
              value={sqlInput}
              onChange={(e) => setSqlInput(e.target.value)}
              rows={3}
              aria-label="ActiveCore SQL Query"
              className="w-full rounded-lg border border-[#1E3345] bg-[#070C11] p-3 font-mono text-xs text-cyan-100 focus:border-cyan-400 focus:outline-none"
            />

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleExecutePod(false)}
                className="inline-flex items-center gap-2 rounded-md bg-cyan-400 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-300 disabled:opacity-50 cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" />
                <span>{isFr ? 'Exécuter & Calculer SHA-256' : 'Execute & Compute RFC 8785 Digest'}</span>
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleExecutePod(true)}
                className="inline-flex items-center gap-2 rounded-md border border-red-500/50 bg-red-500/10 px-3.5 py-2 text-xs font-semibold text-red-300 hover:bg-red-500/20 disabled:opacity-50 cursor-pointer"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                <span>{isFr ? 'Simuler blocage HTTP 423' : 'Simulate Attack ($0.00)'}</span>
              </button>
            </div>

            {/* Deterministic Digest Output */}
            <div className="rounded-lg border border-[#1E3345] bg-[#070C11] p-3 space-y-1.5 font-mono text-[11px]">
              <div className="flex items-center justify-between text-slate-400">
                <span>RFC 8785 SHA-256 DIGEST</span>
                <span className="inline-flex items-center gap-1 text-emerald-400">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{activeBranch.id}</span>
                </span>
              </div>
              <div className="break-all text-cyan-300">{digestHex}</div>
              <div className="pt-1 text-slate-300">{edgeStatusText}</div>
            </div>

            {/* Branch Result Table */}
            <div className="overflow-x-auto rounded-lg border border-[#1E3345] bg-[#070C11]">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="border-b border-[#1E3345] bg-[#121E2B] text-slate-400">
                  <tr>
                    <th className="px-3 py-2">id</th>
                    <th className="px-3 py-2">tenant</th>
                    <th className="px-3 py-2">region</th>
                    <th className="px-3 py-2">status</th>
                    <th className="px-3 py-2">checkpoint</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E3345]/60 text-slate-200">
                  {resultRows.map((r) => (
                    <tr key={r.id}>
                      <td className="px-3 py-1.5 text-cyan-300">{r.id}</td>
                      <td className="px-3 py-1.5">{r.tenant}</td>
                      <td className="px-3 py-1.5">{r.region}</td>
                      <td className="px-3 py-1.5 text-emerald-400">{r.status}</td>
                      <td className="px-3 py-1.5">{r.checkpoint}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <VeklomEcosystemSections
        activeProduct="activecore"
        productLabel="ActiveCore"
        repo="veklom-activecore"
        cliCommand="git clone https://github.com/veklom-dev/veklom-activecore.git"
        quickstartCmd="npm install && npm run build"
      />
    </div>
  );
}
