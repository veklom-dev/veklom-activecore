import { useCallback, useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  FileKey2,
  GitBranch,
  KeyRound,
  Lock,
  Network,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  v3Api,
  type ClientWorkspace,
  type ClientWorkspaceBranch,
} from '../../api/v3Client';

interface AgentProtoPanelProps {
  workspace: ClientWorkspace;
  activeBranch: ClientWorkspaceBranch;
  onWorkspaceSynced: (updated: ClientWorkspace, focusBranchId?: string) => void;
}

type MeshTabId =
  | 'abi'
  | 'dialogs'
  | 'delegation'
  | 'dawn'
  | 'attestation'
  | 'transport'
  | 'mmu';

const MESH_TABS: { id: MeshTabId; label: string; icon: typeof Network }[] = [
  { id: 'abi', label: 'Branch ABI & Wipe', icon: FileKey2 },
  { id: 'dialogs', label: 'Dialog & Multi-Hop', icon: GitBranch },
  { id: 'delegation', label: 'Delegation', icon: KeyRound },
  { id: 'dawn', label: 'VPC Discovery', icon: Radio },
  { id: 'attestation', label: 'Attestation', icon: ShieldCheck },
  { id: 'transport', label: 'Binary Transport', icon: Zap },
  { id: 'mmu', label: 'MMU Guard', icon: Lock },
];

function decisionBadge(decision?: string): string {
  if (decision === 'KEEP') return 'border-emerald-200 bg-emerald-50 text-emerald-800';
  if (decision === 'KILL') return 'border-red-200 bg-red-50 text-red-800';
  return 'border-amber-200 bg-amber-50 text-amber-800';
}

export function AgentProtoPanel({
  workspace,
  activeBranch,
  onWorkspaceSynced,
}: AgentProtoPanelProps) {
  const [tab, setTab] = useState<MeshTabId>('abi');
  const [busy, setBusy] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Tab 1: Branch ABI, Ephemeral Wipe, Cache Scrub & Roofline/Audit
  const [manifestData, setManifestData] = useState<Record<string, any> | null>(null);
  const [lastErasureReceipt, setLastErasureReceipt] = useState<Record<string, any> | null>(null);
  const [scrubBench, setScrubBench] = useState<Record<string, any> | null>(null);
  const [placementOp, setPlacementOp] = useState('eca_fraud_filter');
  const [placementAi, setPlacementAi] = useState(2.4);
  const [placementDiv, setPlacementDiv] = useState(8);
  const [placementResult, setPlacementResult] = useState<Record<string, any> | null>(null);
  const [auditStack, setAuditStack] = useState('neon-modal-eu-pinned');
  const [auditResult, setAuditResult] = useState<Record<string, any> | null>(null);

  // Tab 2: Dialog & Multi-Hop
  const [dialogSummary, setDialogSummary] = useState<Record<string, any> | null>(null);
  const [multiHopSummary, setMultiHopSummary] = useState<Record<string, any> | null>(null);
  const [dlgTransport, setDlgTransport] = useState<'moqt-01' | 'agtp-00' | 'http-sse'>('moqt-01');
  const [dlgAgent, setDlgAgent] = useState('planner-agent');
  const [dlgParentId, setDlgParentId] = useState('');
  const [specSql, setSpecSql] = useState(
    "INSERT INTO active_state (id, tenant, category, amount_usd, risk_score, status, updated_by) VALUES ('tx-spec-1', 'acme-pay', 'checkout', 640, 22, 'pending', 'spec-agent');"
  );
  const [cowBench, setCowBench] = useState<Record<string, any> | null>(null);
  const [cascadeBench, setCascadeBench] = useState<Record<string, any> | null>(null);
  const [provenanceView, setProvenanceView] = useState<Record<string, any> | null>(null);

  // Tab 3: Delegation
  const [delegationSummary, setDelegationSummary] = useState<Record<string, any> | null>(null);
  const [delAgent, setDelAgent] = useState('sub-agent-01');
  const [delCap, setDelCap] = useState(2.0);
  const [delTtl, setDelTtl] = useState(60);
  const [lastAuthz, setLastAuthz] = useState<Record<string, any> | null>(null);
  const [delLoadTest, setDelLoadTest] = useState<Record<string, any> | null>(null);

  // Tab 4: DAWN VPC Discovery
  const [dawnSummary, setDawnSummary] = useState<Record<string, any> | null>(null);
  const [peerCn, setPeerCn] = useState('vllm-worker-01.vpc.internal');
  const [peerRole, setPeerRole] = useState<'llm-endpoint' | 'activecore-pod' | 'branch-replica' | 'seed-node'>('llm-endpoint');
  const [peerRogue, setPeerRogue] = useState(false);
  const [lastPeerHandshake, setLastPeerHandshake] = useState<Record<string, any> | null>(null);
  const [dawnExp, setDawnExp] = useState<Record<string, any> | null>(null);

  // Tab 5: WIMSE/RATS Attestation
  const [attestStatus, setAttestStatus] = useState<Record<string, any> | null>(null);
  const [latestAttest, setLatestAttest] = useState<Record<string, any> | null>(null);
  const [attestVerify, setAttestVerify] = useState<Record<string, any> | null>(null);
  const [attestBench, setAttestBench] = useState<Record<string, any> | null>(null);

  // Tab 6: Binary Transport
  const [transportStatus, setTransportStatus] = useState<Record<string, any> | null>(null);
  const [lastFrame, setLastFrame] = useState<Record<string, any> | null>(null);
  const [transportBench, setTransportBench] = useState<Record<string, any> | null>(null);

  // Tab 7: MMU Guard
  const [mmuStatus, setMmuStatus] = useState<Record<string, any> | null>(null);
  const [segLabel, setSegLabel] = useState('agent-state-page');
  const [segSize, setSegSize] = useState(16384);
  const [lastFaultResult, setLastFaultResult] = useState<Record<string, any> | null>(null);
  const [mmuBench, setMmuBench] = useState<Record<string, any> | null>(null);

  // Extended Hardware, Protocol & Validation Suite State (Tabs 1-7)
  const [gnomBench, setGnomBench] = useState<Record<string, any> | null>(null);
  const [xo11Bench, setXo11Bench] = useState<Record<string, any> | null>(null);
  const [xo12Bench, setXo12Bench] = useState<Record<string, any> | null>(null);
  const [epycBench, setEpycBench] = useState<Record<string, any> | null>(null);
  const [memWallAudit, setMemWallAudit] = useState<Record<string, any> | null>(null);
  const [ucxBench, setUcxBench] = useState<Record<string, any> | null>(null);
  const [singlePodBench, setSinglePodBench] = useState<Record<string, any> | null>(null);
  const [byomBench, setByomBench] = useState<Record<string, any> | null>(null);
  const [userSpaceRingBench, setUserSpaceRingBench] = useState<Record<string, any> | null>(null);
  const [byocFundingEval, setByocFundingEval] = useState<Record<string, any> | null>(null);
  const [boundedStateBench, setBoundedStateBench] = useState<Record<string, any> | null>(null);
  const [atomicStateBench, setAtomicStateBench] = useState<Record<string, any> | null>(null);
  const [pidSyncBench, setPidSyncBench] = useState<Record<string, any> | null>(null);
  const [deadBandPollingBench, setDeadBandPollingBench] = useState<Record<string, any> | null>(null);
  const [pccKernelBench, setPccKernelBench] = useState<Record<string, any> | null>(null);
  const [rcuInvBench, setRcuInvBench] = useState<Record<string, any> | null>(null);

  const [preforkBench, setPreforkBench] = useState<Record<string, any> | null>(null);
  const [txCowBench, setTxCowBench] = useState<Record<string, any> | null>(null);
  const [hybridCancelBench, setHybridCancelBench] = useState<Record<string, any> | null>(null);
  const [outcomesBench, setOutcomesBench] = useState<Record<string, any> | null>(null);

  const [biscuitToken, setBiscuitToken] = useState<Record<string, any> | null>(null);
  const [biscuitBench, setBiscuitBench] = useState<Record<string, any> | null>(null);
  const [kineticBench, setKineticBench] = useState<Record<string, any> | null>(null);
  const [revocationSync, setRevocationSync] = useState<Record<string, any> | null>(null);

  const [tieredSyncBench, setTieredSyncBench] = useState<Record<string, any> | null>(null);
  const [seqBufBench, setSeqBufBench] = useState<Record<string, any> | null>(null);
  const [firewallBench, setFirewallBench] = useState<Record<string, any> | null>(null);
  const [wfpGenBench, setWfpGenBench] = useState<Record<string, any> | null>(null);

  const [enclaveHeaderRes, setEnclaveHeaderRes] = useState<Record<string, any> | null>(null);
  const [merkleDagBench, setMerkleDagBench] = useState<Record<string, any> | null>(null);
  const [teeBench, setTeeBench] = useState<Record<string, any> | null>(null);

  const [dualTrackBench, setDualTrackBench] = useState<Record<string, any> | null>(null);
  const [dynPidBench, setDynPidBench] = useState<Record<string, any> | null>(null);
  const [pidDrainBench, setPidDrainBench] = useState<Record<string, any> | null>(null);

  const [mpkBench, setMpkBench] = useState<Record<string, any> | null>(null);
  const [kvPinnedBench, setKvPinnedBench] = useState<Record<string, any> | null>(null);
  const [mpkTenantBench, setMpkTenantBench] = useState<Record<string, any> | null>(null);
  const [shadowBench, setShadowBench] = useState<Record<string, any> | null>(null);

  // Upgrades 44–61 Consumer Hardware, Governance, Crypto-Shred & Watchdog Suite State
  const [cowShearBench, setCowShearBench] = useState<Record<string, any> | null>(null);
  const [perCoreBitmaskBench, setPerCoreBitmaskBench] = useState<Record<string, any> | null>(null);
  const [numaRcuBench, setNumaRcuBench] = useState<Record<string, any> | null>(null);
  const [landlockBench, setLandlockBench] = useState<Record<string, any> | null>(null);
  const [pinnedVmaBench, setPinnedVmaBench] = useState<Record<string, any> | null>(null);
  const [staticRingBench, setStaticRingBench] = useState<Record<string, any> | null>(null);
  const [manifestSealBench, setManifestSealBench] = useState<Record<string, any> | null>(null);
  const [jcsParityBench, setJcsParityBench] = useState<Record<string, any> | null>(null);
  const [staticSchemaBench, setStaticSchemaBench] = useState<Record<string, any> | null>(null);
  const [homeostaticRssBench, setHomeostaticRssBench] = useState<Record<string, any> | null>(null);
  const [pidBreakerBench, setPidBreakerBench] = useState<Record<string, any> | null>(null);
  const [costGatingBench, setCostGatingBench] = useState<Record<string, any> | null>(null);
  const [cowCryptoShredBench, setCowCryptoShredBench] = useState<Record<string, any> | null>(null);
  const [hybridAbiBench, setHybridAbiBench] = useState<Record<string, any> | null>(null);
  const [thermalHysteresisBench, setThermalHysteresisBench] = useState<Record<string, any> | null>(null);
  const [ftlCryptoShredBench, setFtlCryptoShredBench] = useState<Record<string, any> | null>(null);
  const [atomicWipeTxBench, setAtomicWipeTxBench] = useState<Record<string, any> | null>(null);
  const [lockWatchdogBench, setLockWatchdogBench] = useState<Record<string, any> | null>(null);
  const [xfsCgroupBench, setXfsCgroupBench] = useState<Record<string, any> | null>(null);
  const [shearPinBench, setShearPinBench] = useState<Record<string, any> | null>(null);
  const [dualWedgeBench, setDualWedgeBench] = useState<Record<string, any> | null>(null);
  const [forklessPidBench, setForklessPidBench] = useState<Record<string, any> | null>(null);
  const [xfsAgBench, setXfsAgBench] = useState<Record<string, any> | null>(null);
  const [cowRoGateBench, setCowRoGateBench] = useState<Record<string, any> | null>(null);
  const [wasmTriggerBench, setWasmTriggerBench] = useState<Record<string, any> | null>(null);
  const [staticPinnedBench, setStaticPinnedBench] = useState<Record<string, any> | null>(null);
  const [rooflineSnapBench, setRooflineSnapBench] = useState<Record<string, any> | null>(null);
  const [rooflineThreshold, setRooflineThreshold] = useState<number>(12.1);
  const [rooflineFlops, setRooflineFlops] = useState<number>(25_000_000);
  const [rooflineBytes, setRooflineBytes] = useState<number>(1_048_576);
  const [rooflineDatasetMB, setRooflineDatasetMB] = useState<number>(512);
  const [rooflineCustomDecision, setRooflineCustomDecision] = useState<Record<string, any> | null>(null);
  const [protoLang, setProtoLang] = useState<'cpp17' | 'go'>('cpp17');

  function copyText(id: string, text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  }

  const runAction = useCallback(async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    setErrorMsg(null);
    try {
      await fn();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }, []);

  const refreshActiveTab = useCallback(async () => {
    setErrorMsg(null);
    try {
      if (tab === 'abi') {
        const [m, a] = await Promise.all([
          v3Api.getBranchManifest(workspace.id, activeBranch.id),
          v3Api.runFabricAudit({ incumbentStack: auditStack }),
        ]);
        setManifestData(m);
        setAuditResult(a);
      } else if (tab === 'dialogs') {
        const [d, mh] = await Promise.all([
          v3Api.getAgentProtoDialogs(workspace.id),
          v3Api.getMultiHopSummary(),
        ]);
        setDialogSummary(d);
        setMultiHopSummary(mh);
      } else if (tab === 'delegation') {
        setDelegationSummary(await v3Api.getDelegations(workspace.id));
      } else if (tab === 'dawn') {
        setDawnSummary(await v3Api.getDawnDiscovery());
      } else if (tab === 'attestation') {
        setAttestStatus(await v3Api.getAttestationStatus());
      } else if (tab === 'transport') {
        setTransportStatus(await v3Api.getTransportStatus());
      } else if (tab === 'mmu') {
        setMmuStatus(await v3Api.getMmuStatus());
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }, [tab, workspace.id, activeBranch.id, auditStack]);

  useEffect(() => {
    void refreshActiveTab();
  }, [refreshActiveTab]);

  return (
    <div className="p-4 space-y-3 text-xs">
      {/* Top Tab Bar + Refresh */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="tablist"
          aria-label="Agent Mesh Protocol Suites"
          className="inline-flex flex-wrap rounded-md border border-slate-300 bg-slate-100 p-0.5 text-[11px]"
        >
          {MESH_TABS.map((t) => {
            const Icon = t.icon;
            const selected = tab === t.id;
            return (
              <button
                key={t.id}
                role="tab"
                type="button"
                aria-selected={selected}
                onClick={() => {
                  setTab(t.id);
                  setInfoMsg(null);
                  setErrorMsg(null);
                }}
                className={`inline-flex items-center gap-1 rounded px-2 py-1 font-medium transition-colors ${
                  selected ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3 w-3" aria-hidden="true" />
                {t.label}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={() => void refreshActiveTab()}
          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="h-3 w-3" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {infoMsg && (
        <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-[11px] text-emerald-900">
          {infoMsg}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="rounded border border-red-200 bg-red-50 px-3 py-1.5 text-[11px] text-red-700">
          {errorMsg}
        </div>
      )}

      {/* ==================== TAB 1: BRANCH ABI & EPHEMERAL WIPE (4TH ABI + XO-10 + ROOFLINE + AUDIT) ==================== */}
      {tab === 'abi' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          {/* Left: Signed UnifiedBranchManifest & Zero-Residue Ephemeral Wipe */}
          <div className="md:col-span-7 space-y-2.5">
            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">
                  UnifiedBranchManifest (ABI v1) · <span className="font-mono text-blue-700">{activeBranch.name}</span>
                </span>
                {manifestData && (
                  <span
                    className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      manifestData.verified
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                        : 'border-red-200 bg-red-50 text-red-800'
                    }`}
                  >
                    <CheckCircle2 className="h-3 w-3" />
                    {manifestData.verified ? 'Ed25519 Verified' : 'Invalid'}
                  </span>
                )}
              </div>

              {manifestData?.manifest && (
                <dl className="grid grid-cols-2 gap-x-3 gap-y-1 rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px]">
                  <dt className="text-slate-500">db_lsn_or_zfs_snap</dt>
                  <dd className="text-right text-slate-900 truncate">{manifestData.manifest.db_lsn_or_zfs_snap}</dd>
                  <dt className="text-slate-500">valkey_checkpoint</dt>
                  <dd className="text-right text-slate-900 truncate">{manifestData.manifest.valkey_checkpoint}</dd>
                  <dt className="text-slate-500">deltafs_layer</dt>
                  <dd className="text-right text-slate-900 truncate">{manifestData.manifest.deltafs_layer}</dd>
                  <dt className="text-slate-500">dialog_id / parent</dt>
                  <dd className="text-right text-slate-900 truncate">
                    {manifestData.manifest.dialog_id ?? 'unbound'} / {manifestData.manifest.parent_dialog_id ?? 'root'}
                  </dd>
                  <dt className="text-slate-500">capability_token_hash</dt>
                  <dd className="text-right text-slate-900 truncate">
                    {manifestData.manifest.capability_token_hash
                      ? `${manifestData.manifest.capability_token_hash.slice(0, 16)}...`
                      : 'none'}
                  </dd>
                  <dt className="text-slate-500">retention_policy</dt>
                  <dd className="text-right font-semibold text-blue-700">{manifestData.manifest.retention_policy}</dd>
                  <dt className="text-slate-500">checkpoint_diff_digest</dt>
                  <dd className="text-right text-slate-900 truncate">
                    {manifestData.manifest.checkpoint_diff_digest
                      ? `${manifestData.manifest.checkpoint_diff_digest.slice(0, 16)}...`
                      : 'no pending diff'}
                  </dd>
                  <dt className="text-slate-500">sensitivity_tier / shred_key</dt>
                  <dd className="text-right text-slate-900 truncate">
                    {manifestData.manifest.governance_summary?.sensitivityTier} ·{' '}
                    {manifestData.manifest.governance_summary?.cryptoShredKeyId ?? 'none'}
                  </dd>
                  <dt className="text-slate-500">manifest_sha256</dt>
                  <dd className="text-right text-slate-900 truncate">{manifestData.manifest.manifest_sha256.slice(0, 20)}...</dd>
                </dl>
              )}

              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('retention', async () => {
                      const next =
                        manifestData?.manifest?.retention_policy === 'ephemeral_wipe_on_close'
                          ? 'persistent'
                          : 'ephemeral_wipe_on_close';
                      const res = await v3Api.setBranchRetention(workspace.id, activeBranch.id, next);
                      setManifestData((prev) => ({ ...(prev ?? {}), ...res }));
                      setInfoMsg(`Branch retention_policy updated to "${next}" and re-signed.`);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  Toggle Ephemeral Policy
                </button>

                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('ephemeral-wipe', async () => {
                      // If currently on protected main branch, fork a real disposable ephemeral branch & wipe it cleanly
                      let targetId = activeBranch.id;
                      if (activeBranch.name === 'main') {
                        const forked = await v3Api.forkBranch(workspace.id, {
                          parentBranchId: activeBranch.id,
                          name: `ephem-wipe-${Date.now().toString(36).slice(-4)}`,
                          isolation: 'firecracker',
                          gpuProfile: 'auto-cpu-only',
                          substrate: workspace.storageSubstrate,
                        });
                        targetId = forked.branch.id;
                        await v3Api.setBranchRetention(workspace.id, targetId, 'ephemeral_wipe_on_close');
                      }
                      const wiped = await v3Api.ephemeralWipeBranch(workspace.id, targetId);
                      setLastErasureReceipt(wiped.receipt);
                      if (wiped.workspace) onWorkspaceSynced(wiped.workspace, wiped.workspace.branches[0]?.id);
                      setInfoMsg(
                        `Zero-residue wipe verified: ${wiped.receipt.bytes_overwritten_zero} B zeroed, crypto-shred=${wiped.receipt.crypto_shred_verified}, clflush=${wiped.receipt.cache_flush_scrub_us} us.`
                      );
                    })
                  }
                  className="inline-flex items-center gap-1 rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                >
                  <Trash2 className="h-3 w-3" />
                  {activeBranch.name === 'main' ? 'Fork & Ephemeral Wipe (XO-10)' : 'Execute Ephemeral Wipe (XO-10)'}
                </button>

                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('scrub-bench', async () => {
                      const res = await v3Api.runCacheScrubBenchmark({ bufferBytes: 1024 * 1024, iterations: 25 });
                      setScrubBench(res);
                    })
                  }
                  className="inline-flex items-center gap-1 rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                >
                  <Play className="h-3 w-3" />
                  {busy === 'scrub-bench' ? 'Scrubbing...' : 'Run x86 Cache Scrub (<5ms)'}
                </button>
              </div>

              {lastErasureReceipt && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] text-emerald-950 space-y-0.5">
                  <div className="font-semibold">
                    Signed Erasure Receipt {lastErasureReceipt.receipt_id} · verified_unlinked=
                    {String(lastErasureReceipt.verified_unlinked)}
                  </div>
                  <div>
                    Zeroed: {lastErasureReceipt.bytes_overwritten_zero} B · Key Shred:{' '}
                    {lastErasureReceipt.crypto_shred_key_id ?? 'n/a'} ({String(lastErasureReceipt.crypto_shred_verified)}) ·
                    x86 Scrub: {lastErasureReceipt.cache_flush_scrub_us} us
                  </div>
                  <div className="truncate text-emerald-800">Sig: {lastErasureReceipt.signature?.slice(0, 40)}...</div>
                </div>
              )}

              {scrubBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-900">
                      Native C x86 clflush + Volatile Scrub ({Math.round(scrubBench.bufferBytes / 1024)} KB)
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(scrubBench.decision)}`}>
                      {scrubBench.decision}
                    </span>
                  </div>
                  <div className="text-slate-700 tabular-nums">
                    p50: <strong>{scrubBench.p50Ms} ms</strong> · p95: <strong>{scrubBench.p95Ms} ms</strong> · p99:{' '}
                    <strong>{scrubBench.p99Ms} ms</strong> · Policy Anti-Spoof:{' '}
                    <strong>{scrubBench.policyEnforcementPct}%</strong> ({scrubBench.policyTestsPassed}/{scrubBench.policyTestsRun})
                  </div>
                </div>
              )}
            </div>

            {/* Pre-Flight Cache, Non-Executable Envelope & 64B Binary Pool */}
            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="font-semibold text-slate-900">Pre-Flight Cache, Data Envelopes & 64B Binary Pool</div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('gnom-bench', async () => {
                      const r = await v3Api.runGnomLedgerBenchmark(500);
                      setGnomBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'gnom-bench' ? 'Testing...' : 'GnomLedger Pre-Flight'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('xo11-bench', async () => {
                      const r = await v3Api.runXo11Benchmark(1000);
                      setXo11Bench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'xo11-bench' ? 'Testing...' : 'Non-Exec Data Envelope'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('xo12-bench', async () => {
                      const r = await v3Api.runXo12Benchmark(2000);
                      setXo12Bench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'xo12-bench' ? 'Testing...' : '64B Binary Pool'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('manifest-seal', async () => {
                      const r = await v3Api.runManifestSealBenchmark(120);
                      setManifestSealBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-blue-300 bg-blue-50 px-2 py-1 text-[11px] font-medium text-blue-900 hover:bg-blue-100"
                >
                  {busy === 'manifest-seal' ? 'Sealing...' : 'Manifest Governance Seal'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('jcs-parity', async () => {
                      const r = await v3Api.runJcsParityBenchmark(200);
                      setJcsParityBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'jcs-parity' ? 'Verifying...' : 'RFC 8785 JCS Parity'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('static-schema', async () => {
                      const r = await v3Api.runStaticSchemaBenchmark(100000);
                      setStaticSchemaBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'static-schema' ? 'Compiling...' : 'Static 1KB Schema Codec'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('cow-crypto-shred', async () => {
                      const r = await v3Api.runCowCryptoShredBenchmark(500, 262144);
                      setCowCryptoShredBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
                >
                  {busy === 'cow-crypto-shred' ? 'Shredding...' : 'CoW Crypto-Shred (mlock)'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('ftl-crypto-shred', async () => {
                      const r = await v3Api.runFtlCryptoShredBenchmark(25, 262144);
                      setFtlCryptoShredBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
                >
                  {busy === 'ftl-crypto-shred' ? 'Shredding...' : 'SSD FTL Key-Shred Wipe'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('atomic-wipe-tx', async () => {
                      const r = await v3Api.runAtomicWipeTxBenchmark(250);
                      setAtomicWipeTxBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-indigo-300 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-900 hover:bg-indigo-100"
                >
                  {busy === 'atomic-wipe-tx' ? 'Pinning 4KB...' : '4KB Atomic Wipe Tx'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('hybrid-abi', async () => {
                      const r = await v3Api.runHybridAbiGovernorBenchmark(600, 100);
                      setHybridAbiBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'hybrid-abi' ? 'Governing...' : 'Hybrid ABI Governor'}
                </button>
              </div>
              {gnomBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Pre-Flight Cache: P99 <strong>{gnomBench.cachedPreFlightP99Us} us</strong> vs Uncached{' '}
                    <strong>{gnomBench.uncachedP99Us} us</strong> · Hit <strong>{gnomBench.cacheHitRatePct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(gnomBench.decision)}`}>
                    {gnomBench.decision}
                  </span>
                </div>
              )}
              {xo11Bench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Non-Exec Envelope: Injections Blocked <strong>{xo11Bench.injectionsBlocked}/{xo11Bench.payloadsTested}</strong> ·
                    P99 <strong>{xo11Bench.p99WrapUs} us</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(xo11Bench.decision)}`}>
                    {xo11Bench.decision}
                  </span>
                </div>
              )}
              {xo12Bench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    64B Pool: Binary P99 <strong>{xo12Bench.binaryP99Us} us</strong> vs JSON{' '}
                    <strong>{xo12Bench.jsonP99Us} us</strong> ({xo12Bench.speedupRatio}x)
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(xo12Bench.decision)}`}>
                    {xo12Bench.decision}
                  </span>
                </div>
              )}
              {manifestSealBench && (
                <div className="rounded border border-blue-200 bg-blue-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Manifest Governance Seal (v{manifestSealBench.schemaVersion} · {manifestSealBench.fixedOffsetFrameBytes}B):
                    Bypass <strong>{manifestSealBench.bypassRatePct}%</strong> · Tamper Blocked{' '}
                    <strong>{manifestSealBench.adversarialTamperRejected}/{manifestSealBench.adversarialTamperTrials}</strong> · P95{' '}
                    <strong>{manifestSealBench.verifyP95Us} us</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(manifestSealBench.decision)}`}>
                    {manifestSealBench.decision}
                  </span>
                </div>
              )}
              {jcsParityBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    RFC 8785 JCS Parity ({jcsParityBench.vectorsMatched}/{jcsParityBench.vectorsTested}): Consistency{' '}
                    <strong>{jcsParityBench.crossLanguageConsistencyPct}%</strong> · P95{' '}
                    <strong>{jcsParityBench.jcsSerializeP95Us} us</strong> · Depth-50/1MB Cap OK
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(jcsParityBench.decision)}`}>
                    {jcsParityBench.decision}
                  </span>
                </div>
              )}
              {staticSchemaBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Static 1KB Schema Codec ({staticSchemaBench.iterations.toLocaleString()} ops): Mean{' '}
                    <strong>{staticSchemaBench.staticMeanUs} us</strong> ({staticSchemaBench.speedupFactor}x vs JSON) · ELF Δ{' '}
                    <strong>+{staticSchemaBench.binarySizeIncreasePct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(staticSchemaBench.decision)}`}>
                    {staticSchemaBench.decision}
                  </span>
                </div>
              )}
              {cowCryptoShredBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    CoW Crypto-Shred (mlock={String(cowCryptoShredBench.mlockPinned)}): Key Discard P50{' '}
                    <strong>{cowCryptoShredBench.keyDiscardP50Us} us</strong> ({cowCryptoShredBench.erasureSpeedupFactor}x) ·
                    Forensic Plaintext <strong>{cowCryptoShredBench.forensicPlaintextPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(cowCryptoShredBench.decision)}`}>
                    {cowCryptoShredBench.decision}
                  </span>
                </div>
              )}
              {ftlCryptoShredBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    SSD FTL Key-Shred (AES-256-GCM): Key Zeroize P95{' '}
                    <strong>{ftlCryptoShredBench.cryptoShredKeyZeroizeP95Ms} ms</strong> (&lt;0.1ms) · I/O Saved{' '}
                    <strong>-{ftlCryptoShredBench.ioOverheadReductionPct}%</strong> · Recovered{' '}
                    <strong>{ftlCryptoShredBench.postShredRecoveredBytes} B</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(ftlCryptoShredBench.decision)}`}>
                    {ftlCryptoShredBench.decision}
                  </span>
                </div>
              )}
              {atomicWipeTxBench && (
                <div className="rounded border border-indigo-200 bg-indigo-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    4KB Atomic Wipe Tx ({atomicWipeTxBench.pinnedPageSizeBytes}B pinned): Worst-Case{' '}
                    <strong>{atomicWipeTxBench.worstCaseLatencyUs} us</strong> (&lt;150 us) · Stale Manifests{' '}
                    <strong>{atomicWipeTxBench.staleManifestRatePct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(atomicWipeTxBench.decision)}`}>
                    {atomicWipeTxBench.decision}
                  </span>
                </div>
              )}
              {hybridAbiBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Hybrid ABI Governor ({hybridAbiBench.samplingIntervalMs}ms floor): Hash-Chain P99{' '}
                    <strong>{hybridAbiBench.inSituHashChainP99Us} us</strong> · Var{' '}
                    <strong>{hybridAbiBench.throughputVariancePct}%</strong> · Provenance Breaches{' '}
                    <strong>{hybridAbiBench.provenanceBreaches}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(hybridAbiBench.decision)}`}>
                    {hybridAbiBench.decision}
                  </span>
                </div>
              )}
            </div>
          </div>

          {/* Right: Roofline Placement Router + True-SM & Multiplier Audit */}
          <div className="md:col-span-5 space-y-2.5">
            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="font-semibold text-slate-900">Layer-3 Roofline Placement Gate (12.1 FLOP/B)</div>
              <div className="grid grid-cols-3 gap-1.5">
                <div>
                  <label htmlFor="rf-op" className="block text-[10px] text-slate-500">Operator</label>
                  <input
                    id="rf-op"
                    value={placementOp}
                    onChange={(e) => setPlacementOp(e.target.value)}
                    className="w-full rounded border border-slate-300 px-1.5 py-1 font-mono text-[10px]"
                  />
                </div>
                <div>
                  <label htmlFor="rf-ai" className="block text-[10px] text-slate-500">FLOP/B</label>
                  <input
                    id="rf-ai"
                    type="number"
                    step="0.5"
                    value={placementAi}
                    onChange={(e) => setPlacementAi(Number(e.target.value))}
                    className="w-full rounded border border-slate-300 px-1.5 py-1 font-mono text-[10px]"
                  />
                </div>
                <div>
                  <label htmlFor="rf-div" className="block text-[10px] text-slate-500">Diverg. %</label>
                  <input
                    id="rf-div"
                    type="number"
                    value={placementDiv}
                    onChange={(e) => setPlacementDiv(Number(e.target.value))}
                    className="w-full rounded border border-slate-300 px-1.5 py-1 font-mono text-[10px]"
                  />
                </div>
              </div>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('placement', async () => {
                    setPlacementResult(
                      await v3Api.explainRooflinePlacement({
                        operatorName: placementOp,
                        arithmeticIntensityFlopsPerByte: placementAi,
                        branchDivergencePct: placementDiv,
                      })
                    );
                  })
                }
                className="w-full rounded border border-slate-300 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100"
              >
                Explain Placement (Live Host RSS & AVX-512)
              </button>
              {placementResult?.decision && (
                <div className="rounded border border-blue-200 bg-blue-50/60 p-2 font-mono text-[10px] space-y-0.5 text-slate-800">
                  <div className="font-semibold text-blue-900">
                    {placementResult.decision.targetPlane} · {placementResult.decision.avx512GateState}
                  </div>
                  <div className="text-blue-800">
                    RSS Gate: <strong>{placementResult.decision.homeostaticTier ?? 'TIER_0_NOMINAL'}</strong> · Shed:{' '}
                    <strong>{placementResult.decision.shedLoadFlag ?? 'NONE'}</strong> · Buf Scale:{' '}
                    <strong>{placementResult.decision.bufferScaleFactor ?? 1}x</strong>
                  </div>
                  <div>{placementResult.decision.compilerStack}</div>
                  <div className="text-slate-600">{placementResult.decision.rationale}</div>
                </div>
              )}
            </div>

            <div className="rounded-md border border-slate-200 bg-slate-50/80 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">Host GPU Probe & TCO Audit</span>
                <select
                  aria-label="Incumbent Stack"
                  value={auditStack}
                  onChange={(e) => setAuditStack(e.target.value)}
                  className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[10px]"
                >
                  <option value="neon-modal-eu-pinned">Neon + Modal (EU 1.75x)</option>
                  <option value="neon-e2b-modal-eu">Neon + E2B + Modal (EU)</option>
                  <option value="neon-modal-unpinned">Neon + Modal (Unpinned)</option>
                  <option value="lakebase-baseten-4h100">Lakebase + Baseten (4x H100)</option>
                  <option value="neon-runpod-4h100">Neon + Runpod (4x H100)</option>
                </select>
              </div>
              {auditResult && (
                <div className="space-y-1 font-mono text-[10px] tabular-nums">
                  <div className="rounded border border-slate-200 bg-white px-2 py-1 text-slate-700">
                    Host Probe: <strong>{auditResult.hardwareProbe?.deploymentProfile}</strong> · GPUs:{' '}
                    <strong>{auditResult.hardwareProbe?.gpuCount ?? 0}</strong> · Live RSS:{' '}
                    <strong>{auditResult.hostMemoryRssPct}%</strong>
                  </div>
                  <div className="grid grid-cols-3 gap-1.5 text-center">
                    <div className="rounded border border-slate-200 bg-white p-1.5">
                      <div className="text-[9px] text-slate-500">Incumbent/mo</div>
                      <div className="font-semibold text-slate-900">
                        ${auditResult.audit?.incumbentMonthlyUsd?.total?.toLocaleString()}
                      </div>
                    </div>
                    <div className="rounded border border-slate-200 bg-white p-1.5">
                      <div className="text-[9px] text-slate-500">ActiveCore/mo</div>
                      <div className="font-semibold text-blue-700">
                        ${auditResult.audit?.activeFabricMonthlyUsd?.total?.toLocaleString()}
                      </div>
                    </div>
                    <div className="rounded border border-emerald-200 bg-emerald-50 p-1.5">
                      <div className="text-[9px] text-emerald-700">Savings</div>
                      <div className="font-semibold text-emerald-800">{auditResult.audit?.savingsPct}%</div>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Silicon Density, Memory-Wall, UCX/RoCEv2 Bridge & Single-Pod Lean Validation */}
            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="font-semibold text-slate-900">Hardware Density, Memory-Wall & Single-Pod Validation</div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('epyc-bench', async () => {
                      const r = await v3Api.runEpycDensityBenchmark(40);
                      setEpycBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'epyc-bench' ? 'Running...' : 'EPYC NUMA + Valkey'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('mem-wall', async () => {
                      setMemWallAudit(await v3Api.runMemoryWallAudit());
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'mem-wall' ? 'Auditing...' : 'HBM3 Memory-Wall'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('ucx-bench', async () => {
                      const r = await v3Api.runUcxRdmaBenchmark({ iterations: 50, payloadBytes: 4096 });
                      setUcxBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'ucx-bench' ? 'Bridging...' : 'UCX/RoCEv2 RDMA'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('single-pod', async () => {
                      const r = await v3Api.runSinglePodLoadTest({ requestsAt80PctLoad: 60, concurrency: 8 });
                      setSinglePodBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded bg-blue-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                >
                  {busy === 'single-pod' ? 'Load Testing...' : 'Single-Pod Load Test'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('byom-bench', async () => {
                      const r = await v3Api.runByomBenchmark(160);
                      setByomBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'byom-bench' ? 'Auditing...' : 'BYOM Bare-Metal Audit'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('userspace-ring', async () => {
                      const r = await v3Api.runUserSpaceRingBenchmark(200);
                      setUserSpaceRingBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded bg-slate-900 px-2 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                >
                  {busy === 'userspace-ring' ? 'Pinning...' : 'Pinned Ring (0 Sysctl)'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('byoc-funding', async () => {
                      const r = await v3Api.runByocFundingEvaluation({
                        standardTierClients: 12,
                        premiumTierClients: 4,
                        monthsElapsed: 7,
                      });
                      setByocFundingEval(r.evaluation ?? r);
                    })
                  }
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
                >
                  {busy === 'byoc-funding' ? 'Evaluating...' : 'BYOC Tiered Pod Gate'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('bounded-state', async () => {
                      const r = await v3Api.runBoundedStateBenchmark(100);
                      setBoundedStateBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-blue-300 bg-blue-50 px-2 py-1 text-[11px] font-medium text-blue-900 hover:bg-blue-100"
                >
                  {busy === 'bounded-state' ? 'Syncing 100T...' : 'Bounded-State Fabric'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('atomic-state', async () => {
                      const r = await v3Api.runAtomicStateBenchmark(1000);
                      setAtomicStateBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-indigo-300 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-900 hover:bg-indigo-100"
                >
                  {busy === 'atomic-state' ? 'Swapping 1k...' : 'Double-Buffered Atomic'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('pid-sync', async () => {
                      const r = await v3Api.runPidSyncBenchmark(240);
                      setPidSyncBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-teal-300 bg-teal-50 px-2 py-1 text-[11px] font-medium text-teal-900 hover:bg-teal-100"
                >
                  {busy === 'pid-sync' ? 'Tuning PID...' : 'PID 60us Deadband Sync'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('deadband-poll', async () => {
                      const r = await v3Api.runDeadBandPollingBenchmark(300);
                      setDeadBandPollingBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-cyan-300 bg-cyan-50 px-2 py-1 text-[11px] font-medium text-cyan-900 hover:bg-cyan-100"
                >
                  {busy === 'deadband-poll' ? 'Polling 90%...' : 'Dead-Band Polling (90%)'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('homeostatic-rss', async () => {
                      const r = await v3Api.runHomeostaticRssBenchmark(400);
                      setHomeostaticRssBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-blue-300 bg-blue-50 px-2 py-1 text-[11px] font-medium text-blue-900 hover:bg-blue-100"
                >
                  {busy === 'homeostatic-rss' ? 'Gating RSS...' : 'Homeostatic RSS Gate'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('pid-breaker', async () => {
                      const r = await v3Api.runPidCircuitBreakerBenchmark(250, 1024);
                      setPidBreakerBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-rose-300 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-900 hover:bg-rose-100"
                >
                  {busy === 'pid-breaker' ? 'Tripping...' : '90% RSS Circuit Breaker'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('cost-gating', async () => {
                      const r = await v3Api.runCostGatingBenchmark(1000);
                      setCostGatingBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
                >
                  {busy === 'cost-gating' ? 'Auditing...' : 'Defensive Cost-Gating'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('thermal-hyst', async () => {
                      const r = await v3Api.runThermalHysteresisBenchmark(6000, 3.5);
                      setThermalHysteresisBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-amber-300 bg-amber-50 px-2 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                >
                  {busy === 'thermal-hyst' ? 'Stabilizing...' : 'Thermal Hysteresis Gov'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('lock-watchdog', async () => {
                      const r = await v3Api.runLockWatchdogBenchmark(1000);
                      setLockWatchdogBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                >
                  {busy === 'lock-watchdog' ? 'Auditing...' : '50us Lock Watchdog'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('xfs-cgroup', async () => {
                      const r = await v3Api.runXfsCgroupNodeBenchmark(100, 10);
                      setXfsCgroupBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-emerald-700 bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                >
                  {busy === 'xfs-cgroup' ? 'Cloning 100x...' : 'XFS Reflink + cgroups v2'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('shear-pin', async () => {
                      const r = await v3Api.runShearPinAdmissionBenchmark(400);
                      setShearPinBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-indigo-700 bg-indigo-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-indigo-700"
                >
                  {busy === 'shear-pin' ? 'Checking Fuse...' : 'Shear Pin Biscuit + Fuse'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('dual-wedge', async () => {
                      const r = await v3Api.runDualWedgeBenchmark(30);
                      setDualWedgeBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-sky-700 bg-sky-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-sky-700"
                >
                  {busy === 'dual-wedge' ? 'Auditing...' : 'Dual Wedge PLG + Audit'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('forkless-pid', async () => {
                      const r = await v3Api.runForklessPidRdbBenchmark(5, 200);
                      setForklessPidBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-teal-700 bg-teal-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-teal-700"
                >
                  {busy === 'forkless-pid' ? 'Testing 5x Load...' : 'Forkless RDB + PID Gate'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('xfs-ag', async () => {
                      const r = await v3Api.runXfsAgShardingBenchmark(250, 8);
                      setXfsAgBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-violet-700 bg-violet-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-violet-700"
                >
                  {busy === 'xfs-ag' ? 'Sharding 8 AGs...' : 'XFS AG-Sharded Reflink'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('cow-ro-gate', async () => {
                      const r = await v3Api.runCowRoGateBenchmark(150);
                      setCowRoGateBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-rose-700 bg-rose-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-rose-700"
                >
                  {busy === 'cow-ro-gate' ? 'Verifying Diffs...' : 'CoW RO Diff Gate'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('wasm-trigger', async () => {
                      const r = await v3Api.runWasmTriggersBenchmark(200_000);
                      setWasmTriggerBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-amber-700 bg-amber-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                >
                  {busy === 'wasm-trigger' ? 'Running WASM...' : 'WASM In-Process Trigger'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('static-pinned', async () => {
                      const r = await v3Api.runStaticPinnedBucketBenchmark(200, 128, 1000);
                      setStaticPinnedBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-cyan-700 bg-cyan-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-cyan-700"
                >
                  {busy === 'static-pinned' ? 'Pinning 4KB...' : 'Static Pinned + Token Bucket'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('roofline-snap', async () => {
                      const r = await v3Api.runRooflineSnapshotMgrBenchmark(rooflineThreshold, 40);
                      setRooflineSnapBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                >
                  {busy === 'roofline-snap' ? 'Profiling...' : 'Roofline + 50% Snapshot Mgr'}
                </button>
              </div>
              {epycBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    EPYC NUMA+Valkey: 80% Density <strong>+{epycBench.throughputGainPct}%</strong> · P99{' '}
                    <strong>{epycBench.stage80Pct?.tokenStepP99Ms} ms</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(epycBench.decision)}`}>
                    {epycBench.decision}
                  </span>
                </div>
              )}
              {memWallAudit && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    {memWallAudit.diagnosis}: INT8 <strong>+{memWallAudit.quantizationThroughputGainPct}%</strong> tok/s ·
                    PPL Δ <strong>{memWallAudit.quantizationPerplexityDeltaPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(memWallAudit.decision)}`}>
                    {memWallAudit.decision}
                  </span>
                </div>
              )}
              {ucxBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    UCX RDMA: P99 <strong>{ucxBench.dedicatedPfcP99Ms} ms</strong> · Jitter{' '}
                    <strong>{ucxBench.dedicatedJitterUs} us</strong> · Maint{' '}
                    <strong>-{ucxBench.kernelMaintReductionPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(ucxBench.decision)}`}>
                    {ucxBench.decision}
                  </span>
                </div>
              )}
              {singlePodBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Single Pod (Ethernet): P95 <strong>{singlePodBench.p95LatencyMs} ms</strong> (&lt;100ms) ·{' '}
                    <strong>{singlePodBench.throughputReqPerSec} req/s</strong> · CapEx Saved{' '}
                    <strong>${Number(singlePodBench.capExPreservedUsd).toLocaleString()}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(singlePodBench.decision)}`}>
                    {singlePodBench.decision}
                  </span>
                </div>
              )}
              {byomBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    BYOM Bare-Metal ({byomBench.binarySizeKB} KB {byomBench.binaryLinkMode}): Pinned P99{' '}
                    <strong>{byomBench.pinnedTunedP99Us} us</strong> vs Unopt{' '}
                    <strong>{byomBench.unoptimizedDefaultP99Us} us</strong> (+{byomBench.latencyImprovementPct}%)
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(byomBench.decision)}`}>
                    {byomBench.decision}
                  </span>
                </div>
              )}
              {userSpaceRingBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Pinned Ring (0 Sysctl): P99 <strong>{userSpaceRingBench.pinnedRingP99Us} us</strong> (&lt;60 us) vs
                    Churn <strong>{userSpaceRingBench.unpinnedChurnP99Us} us</strong> · Read-Only IPI (0 us overhead)
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(userSpaceRingBench.decision)}`}
                  >
                    {userSpaceRingBench.decision}
                  </span>
                </div>
              )}
              {byocFundingEval && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    BYOC Pod Gate ($0 Day-1 CapEx): Conv <strong>{byocFundingEval.premiumConversionRatePct}%</strong> ·
                    SLA <strong>{byocFundingEval.standardSlaCompliancePct}%</strong> · Capital{' '}
                    <strong>${Number(byocFundingEval.accumulatedCapitalUsd).toLocaleString()}</strong> (
                    {byocFundingEval.procurementGateStatus})
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(byocFundingEval.decision)}`}
                  >
                    {byocFundingEval.decision}
                  </span>
                </div>
              )}
              {boundedStateBench && (
                <div className="rounded border border-blue-200 bg-blue-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Bounded-State ({boundedStateBench.turnsExecuted}T): Sync P99{' '}
                    <strong>{boundedStateBench.boundedStateSyncP99Us} us</strong> (&lt;200 us) · Traffic{' '}
                    <strong>-{boundedStateBench.serializationTrafficReductionPct}%</strong> · Prune P99{' '}
                    <strong>{boundedStateBench.pruningLatencyP99Us} us</strong> · Merkle OK
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(boundedStateBench.decision)}`}
                  >
                    {boundedStateBench.decision}
                  </span>
                </div>
              )}
              {atomicStateBench && (
                <div className="rounded border border-indigo-200 bg-indigo-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Atomic Double-Buffer ({atomicStateBench.contentionSwaps} swaps): Swap P99{' '}
                    <strong>{atomicStateBench.swapLatencyP99Us} us</strong> · Coherence{' '}
                    <strong>{atomicStateBench.coherencePct}%</strong> · Archival{' '}
                    <strong>{atomicStateBench.archivalCompressionRatio}x</strong> async
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(atomicStateBench.decision)}`}
                  >
                    {atomicStateBench.decision}
                  </span>
                </div>
              )}
              {pidSyncBench && (
                <div className="rounded border border-teal-200 bg-teal-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    PID 60us Deadband ({pidSyncBench.hostPageSizeBytes}B pinned): Var P99{' '}
                    <strong>{pidSyncBench.pidDeadbandP99VarianceUs} us</strong> (&lt;15 us) · Sync{' '}
                    <strong>{pidSyncBench.syncOverheadPctOfComputeBudget}%</strong> · Depth-4 Blocked
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(pidSyncBench.decision)}`}
                  >
                    {pidSyncBench.decision}
                  </span>
                </div>
              )}
              {deadBandPollingBench && (
                <div className="rounded border border-cyan-200 bg-cyan-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Dead-Band Polling (90% load): P99{' '}
                    <strong>{deadBandPollingBench.deadBandPollingP99Us} us</strong> (&lt;80 us) · CPU{' '}
                    <strong>-{deadBandPollingBench.cpuOverheadReductionPct}%</strong> · Stall{' '}
                    <strong>{deadBandPollingBench.stallRatePct}%</strong> · 120us Flush OK
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(deadBandPollingBench.decision)}`}
                  >
                    {deadBandPollingBench.decision}
                  </span>
                </div>
              )}
              {homeostaticRssBench && (
                <div className="rounded border border-blue-200 bg-blue-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Homeostatic RSS Gate: OOMs <strong>{homeostaticRssBench.oomKillCount}</strong> · Scale P99{' '}
                    <strong>{homeostaticRssBench.scalingLatencyP99Us} us</strong> · Throughput{' '}
                    <strong>{homeostaticRssBench.throughputRetentionPct}%</strong> · Live RSS{' '}
                    <strong>{homeostaticRssBench.liveTelemetry?.hostRssPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(homeostaticRssBench.decision)}`}>
                    {homeostaticRssBench.decision}
                  </span>
                </div>
              )}
              {pidBreakerBench && (
                <div className="rounded border border-rose-200 bg-rose-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    90% RSS Breaker ({pidBreakerBench.burstSpikeRateMBps} MB/s spike): OOMs{' '}
                    <strong>{pidBreakerBench.hybridBreakerOomCount}</strong> · Purge P99{' '}
                    <strong>{pidBreakerBench.hardPurgeReactionP99Us} us</strong> · PID CPU{' '}
                    <strong>{pidBreakerBench.pidCpuOverheadPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(pidBreakerBench.decision)}`}>
                    {pidBreakerBench.decision}
                  </span>
                </div>
              )}
              {costGatingBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Defensive Cost-Gating ({costGatingBench.iterations} audits): Wedge 2{' '}
                    <strong>${costGatingBench.gatedWedge2HostCostUsd}/mo</strong> vs Phantom{' '}
                    <strong>${costGatingBench.legacyPhantomCostUsd}/mo</strong> (-{costGatingBench.phantomSpendReductionPct}%) ·
                    Var <strong>${costGatingBench.maxVarianceUsd}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(costGatingBench.decision)}`}>
                    {costGatingBench.decision}
                  </span>
                </div>
              )}
              {thermalHysteresisBench && (
                <div className="rounded border border-amber-200 bg-amber-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Thermal Hysteresis ({thermalHysteresisBench.hysteresisGapC}°C gap · 3-pt MA): Osc{' '}
                    <strong>{thermalHysteresisBench.dualHysteresisOscillationHz} Hz</strong> (-{thermalHysteresisBench.oscillationReductionPct}%) ·
                    P95 <strong>{thermalHysteresisBench.decisionLatencyP95Us} us</strong> (&lt;5 us)
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(thermalHysteresisBench.decision)}`}>
                    {thermalHysteresisBench.decision}
                  </span>
                </div>
              )}
              {lockWatchdogBench && (
                <div className="rounded border border-slate-300 bg-slate-100 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    50us Lock Watchdog ({lockWatchdogBench.runsExecuted} runs): Deadlocks{' '}
                    <strong>{lockWatchdogBench.deadlockCount}</strong> · Circular Blocked{' '}
                    <strong>{lockWatchdogBench.circularViolationsBlocked}/{lockWatchdogBench.circularViolationsInjected}</strong> ·
                    Jitter <strong>{lockWatchdogBench.maxJitterUs} us</strong> (&lt;100 us)
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(lockWatchdogBench.decision)}`}>
                    {lockWatchdogBench.decision}
                  </span>
                </div>
              )}
              {xfsCgroupBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Single-Node XFS + cgroups v2 ({xfsCgroupBench.cloneCount} clones · {xfsCgroupBench.hostProbe?.tmpFsType}): P95{' '}
                    <strong>{xfsCgroupBench.cloneLatencyP95Ms} ms</strong> (&lt;200ms) · I/O Wait{' '}
                    <strong>{xfsCgroupBench.ioWaitMs} ms</strong> · Jail Escapes{' '}
                    <strong>{xfsCgroupBench.jailEscapes}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(xfsCgroupBench.decision)}`}>
                    {xfsCgroupBench.decision}
                  </span>
                </div>
              )}
              {shearPinBench && (
                <div className="rounded border border-indigo-200 bg-indigo-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Shear Pin Biscuit + Fuse ({shearPinBench.iterations} ops): Biscuit P50{' '}
                    <strong>{shearPinBench.biscuitVerifyP50Us} us</strong> vs JWT{' '}
                    <strong>{shearPinBench.jwtVerifyP50Us} us</strong> · Gate P99{' '}
                    <strong>{shearPinBench.combinedGateP99Ms} ms</strong> (&lt;10ms) · OOM{' '}
                    <strong>{shearPinBench.oomRatePct}%</strong> · FP{' '}
                    <strong>{shearPinBench.falsePositiveRejectionRatePct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(shearPinBench.decision)}`}>
                    {shearPinBench.decision}
                  </span>
                </div>
              )}
              {dualWedgeBench && (
                <div className="rounded border border-sky-200 bg-sky-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Dual Wedge PLG + Multi-Factor Audit: Activate P99{' '}
                    <strong>{dualWedgeBench.activationP99Ms} ms</strong> (&lt;1s) · Accuracy{' '}
                    <strong>{dualWedgeBench.auditAccuracyPct}%</strong> (FP{' '}
                    <strong>{dualWedgeBench.falsePositiveRatePct}%</strong> vs Naive{' '}
                    {dualWedgeBench.memoryBoundFalsePositivesNaiveSmOnly}) · GnomLedger{' '}
                    <strong>{dualWedgeBench.gnomLedgerSignatureVerifiedPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(dualWedgeBench.decision)}`}>
                    {dualWedgeBench.decision}
                  </span>
                </div>
              )}
              {forklessPidBench && (
                <div className="rounded border border-teal-200 bg-teal-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Forkless RDB + Damped PID ({forklessPidBench.writeBurstMultiplier}x Load): 2x P99{' '}
                    <strong>{forklessPidBench.forkless2xP99Ms} ms</strong> (&lt;15ms) · 5x vs CoW{' '}
                    <strong>{forklessPidBench.forkless5xP99Ms}ms vs {forklessPidBench.forkCow5xP99Ms}ms</strong> · IPI{' '}
                    <strong>{forklessPidBench.forklessIpiShootdowns}</strong> · Integrity{' '}
                    <strong>{forklessPidBench.integrityVerifiedPct}%</strong> · M1–M3{' '}
                    <strong>{forklessPidBench.hardFalsificationGates?.allGatesPassed ? 'PASS' : 'FALLBACK'}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(forklessPidBench.decision)}`}>
                    {forklessPidBench.decision}
                  </span>
                </div>
              )}
              {xfsAgBench && (
                <div className="rounded border border-violet-200 bg-violet-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    XFS AG-Sharded Reflink ({xfsAgBench.allocationGroupCount} AGs · {xfsAgBench.opsExecuted} ops): P99{' '}
                    <strong>{xfsAgBench.shardedAgP99Ms} ms</strong> (&lt;5ms) ·{' '}
                    <strong>{xfsAgBench.achievedOpsPerSec} ops/s</strong> · Contamination{' '}
                    <strong>{xfsAgBench.crossAgentContaminationCount}</strong> · Base Δ{' '}
                    <strong>{xfsAgBench.baseImageBitwiseDeltaBytes} B</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(xfsAgBench.decision)}`}>
                    {xfsAgBench.decision}
                  </span>
                </div>
              )}
              {cowRoGateBench && (
                <div className="rounded border border-rose-200 bg-rose-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    CoW RO Diff Gate ({cowRoGateBench.hardwareTrapBackend}): Gate P99{' '}
                    <strong>{cowRoGateBench.verificationGateP99Ms} ms</strong> (&lt;5ms) · Bypasses{' '}
                    <strong>{cowRoGateBench.securityBypasses}</strong> · Net Blocked{' '}
                    <strong>{cowRoGateBench.unauthorizedNetworkBlockedCount}</strong> · Illegal Diffs Blocked{' '}
                    <strong>{cowRoGateBench.illegalDiffsRejected}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(cowRoGateBench.decision)}`}>
                    {cowRoGateBench.decision}
                  </span>
                </div>
              )}
              {wasmTriggerBench && (
                <div className="rounded border border-amber-200 bg-amber-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    WASM In-Process Trigger ({wasmTriggerBench.wasmBinaryBytes}B): WASM{' '}
                    <strong>{wasmTriggerBench.wasmTriggerAvgUs} us</strong> vs C{' '}
                    <strong>{wasmTriggerBench.nativeCTriggerAvgUs} us</strong> ({wasmTriggerBench.wasmToNativeLatencyRatio}x) ·
                    vs HTTP <strong>-{wasmTriggerBench.latencyReductionVsMicroservicePct}%</strong> · Escapes{' '}
                    <strong>{wasmTriggerBench.hostMemoryEscapes}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(wasmTriggerBench.decision)}`}>
                    {wasmTriggerBench.decision}
                  </span>
                </div>
              )}
              {staticPinnedBench && (
                <div className="rounded border border-cyan-200 bg-cyan-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Static Pinned + Token Bucket (mlock={String(staticPinnedBench.mlockPinnedSucceeded)}): Pinned P99{' '}
                    <strong>{staticPinnedBench.pinnedP99Us} us</strong> (&lt;20us) vs DAMON{' '}
                    <strong>{staticPinnedBench.damonMigrationP99Us} us</strong> ({staticPinnedBench.p99SpeedupVsDamonRatio}x) ·
                    OOMs <strong>{staticPinnedBench.oomCount}</strong> · 85% Bus Shed{' '}
                    <strong>{staticPinnedBench.rejectedBy85PctBusGate}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(staticPinnedBench.decision)}`}>
                    {staticPinnedBench.decision}
                  </span>
                </div>
              )}
              {rooflineSnapBench && (
                <div className="rounded border border-slate-300 bg-white p-2.5 space-y-2">
                  <div className="flex items-center justify-between gap-2 font-mono text-[10px] tabular-nums">
                    <span className="font-semibold text-slate-900">
                      Roofline Decision Router ({rooflineSnapBench.intensityThresholdFlopsPerByte} FLOP/B) &amp; 50% RAM Snapshot Manager ({rooflineSnapBench.nativeCppBackend})
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(rooflineSnapBench.decision)}`}>
                      {rooflineSnapBench.decision}
                    </span>
                  </div>
                  <div className="font-mono text-[10px] text-slate-700 tabular-nums">
                    Host RAM: <strong>{rooflineSnapBench.hostRamTotalMB} MB</strong> · Hard 50% Logical Cap:{' '}
                    <strong>{rooflineSnapBench.logicalDatasetHardCapMB} MB</strong> · CPU/PIM:{' '}
                    <strong>{rooflineSnapBench.cpuPimRoutedCount}</strong> · MIG GPU:{' '}
                    <strong>{rooflineSnapBench.migGpuRoutedCount}</strong> · RO Snapshots:{' '}
                    <strong>{rooflineSnapBench.verifiedReadOnlySnapshots}</strong> (P99{' '}
                    <strong>{rooflineSnapBench.snapshotP99Us} us</strong> · MADV_NOHUGEPAGE=
                    <strong>{String(rooflineSnapBench.madvNoHugepageApplied)}</strong>)
                  </div>

                  {/* Interactive Arithmetic Intensity Threshold Router */}
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-1.5 items-end rounded border border-slate-200 bg-slate-50 p-2">
                    <div>
                      <label htmlFor="rf-thresh" className="block text-[9px] text-slate-500">Threshold (FLOP/B)</label>
                      <input
                        id="rf-thresh"
                        type="number"
                        step="0.5"
                        value={rooflineThreshold}
                        onChange={(e) => setRooflineThreshold(Number(e.target.value) || 12.1)}
                        className="w-full rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px]"
                      />
                    </div>
                    <div>
                      <label htmlFor="rf-flops" className="block text-[9px] text-slate-500">Total FLOPs</label>
                      <input
                        id="rf-flops"
                        type="number"
                        step="1000000"
                        value={rooflineFlops}
                        onChange={(e) => setRooflineFlops(Number(e.target.value) || 0)}
                        className="w-full rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px]"
                      />
                    </div>
                    <div>
                      <label htmlFor="rf-bytes" className="block text-[9px] text-slate-500">Bytes Moved</label>
                      <input
                        id="rf-bytes"
                        type="number"
                        step="65536"
                        value={rooflineBytes}
                        onChange={(e) => setRooflineBytes(Math.max(1, Number(e.target.value) || 1))}
                        className="w-full rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px]"
                      />
                    </div>
                    <div>
                      <label htmlFor="rf-ds" className="block text-[9px] text-slate-500">Dataset (MB)</label>
                      <input
                        id="rf-ds"
                        type="number"
                        step="128"
                        value={rooflineDatasetMB}
                        onChange={(e) => setRooflineDatasetMB(Math.max(1, Number(e.target.value) || 64))}
                        className="w-full rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px]"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        void runAction('rf-decide', async () => {
                          const out = await v3Api.decideArithmeticIntensity({
                            workloadName: 'custom_workload',
                            totalFlops: rooflineFlops,
                            totalBytesMoved: rooflineBytes,
                            intensityThresholdFlopsPerByte: rooflineThreshold,
                            datasetSizeMB: rooflineDatasetMB,
                          });
                          setRooflineCustomDecision(out);
                        })
                      }
                      className="rounded bg-slate-900 px-2 py-1 text-[10px] font-medium text-white hover:bg-slate-800"
                    >
                      Route Workload
                    </button>
                  </div>

                  {rooflineCustomDecision?.decision && (
                    <div className="rounded border border-emerald-200 bg-emerald-50/70 px-2 py-1.5 font-mono text-[10px] text-slate-800">
                      AI: <strong>{rooflineCustomDecision.decision.arithmeticIntensityFlopsPerByte} FLOP/B</strong> vs{' '}
                      <strong>{rooflineCustomDecision.decision.intensityThresholdFlopsPerByte}</strong> →{' '}
                      <strong>{rooflineCustomDecision.decision.targetPlane}</strong>
                      {rooflineCustomDecision.decision.migSliceProfile !== 'none'
                        ? ` (${rooflineCustomDecision.decision.migSliceProfile})`
                        : ' (Zero PCIe Copy)'}{' '}
                      · 50% RAM Cap:{' '}
                      <strong>{rooflineCustomDecision.capGuard?.admitted ? 'ADMITTED' : 'REJECTED'}</strong>
                    </div>
                  )}

                  {/* Host Kernel Recommendations */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                    {(rooflineSnapBench.recommendations ?? []).map((rec: any) => (
                      <div key={rec.parameter} className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[9.5px] space-y-0.5">
                        <div className="flex items-start justify-between gap-2">
                          <strong className="text-slate-900 leading-snug">{rec.parameter}</strong>
                          <span className={`shrink-0 leading-snug ${rec.compliant ? 'text-emerald-700 font-semibold' : 'text-amber-700 font-semibold'}`}>
                            {rec.recommendedValue}
                          </span>
                        </div>
                        <div className="text-slate-600 break-words leading-snug">Host: {rec.currentHostValue}</div>
                      </div>
                    ))}
                  </div>

                  {/* C++17 & Go Memory Manager Prototype Switcher */}
                  {rooflineSnapBench.prototypes && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <div className="inline-flex rounded border border-slate-300 bg-slate-100 p-0.5 text-[10px]">
                          <button
                            type="button"
                            onClick={() => setProtoLang('cpp17')}
                            className={`rounded px-2 py-0.5 font-medium ${protoLang === 'cpp17' ? 'bg-slate-900 text-white' : 'text-slate-700'}`}
                          >
                            C++17 Prototype
                          </button>
                          <button
                            type="button"
                            onClick={() => setProtoLang('go')}
                            className={`rounded px-2 py-0.5 font-medium ${protoLang === 'go' ? 'bg-slate-900 text-white' : 'text-slate-700'}`}
                          >
                            Go Prototype
                          </button>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            copyText(
                              `proto-${protoLang}`,
                              protoLang === 'cpp17'
                                ? rooflineSnapBench.prototypes.cpp17
                                : rooflineSnapBench.prototypes.go
                            )
                          }
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          {copiedId === `proto-${protoLang}` ? (
                            <Check className="h-3 w-3 text-emerald-600" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          Copy {protoLang === 'cpp17' ? 'C++17' : 'Go'}
                        </button>
                      </div>
                      <pre className="max-h-40 overflow-y-auto whitespace-pre-wrap break-words rounded border border-slate-200 bg-slate-950 p-2.5 font-mono text-[9.5px] leading-relaxed text-slate-100">
                        {protoLang === 'cpp17'
                          ? rooflineSnapBench.prototypes.cpp17
                          : rooflineSnapBench.prototypes.go}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 2: DIALOG & MULTI-HOP (RCPT-1323 + RCPT-1328) ==================== */}
      {tab === 'dialogs' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6 space-y-2.5">
            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="font-semibold text-slate-900">Bind AgentProto Dialog 1:1 to OS CoW Branch</div>
              <div className="grid grid-cols-3 gap-1.5">
                <select
                  aria-label="Dialog Transport"
                  value={dlgTransport}
                  onChange={(e) => setDlgTransport(e.target.value as 'moqt-01' | 'agtp-00' | 'http-sse')}
                  className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px]"
                >
                  <option value="moqt-01">moqt-01</option>
                  <option value="agtp-00">agtp-00</option>
                  <option value="http-sse">http-sse</option>
                </select>
                <input
                  aria-label="Agent ID"
                  value={dlgAgent}
                  onChange={(e) => setDlgAgent(e.target.value)}
                  placeholder="agent-id"
                  className="rounded border border-slate-300 px-2 py-1 font-mono text-[11px]"
                />
                <input
                  aria-label="Parent Dialog ID (optional)"
                  value={dlgParentId}
                  onChange={(e) => setDlgParentId(e.target.value)}
                  placeholder="parent dlg (opt)"
                  className="rounded border border-slate-300 px-2 py-1 font-mono text-[11px]"
                />
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('open-dlg', async () => {
                      const out = await v3Api.openAgentProtoDialog({
                        workspaceId: workspace.id,
                        parentBranchId: activeBranch.id,
                        parentDialogId: dlgParentId.trim() || undefined,
                        transport: dlgTransport,
                        agentId: dlgAgent.trim() || 'planner-agent',
                      });
                      if (out.workspace) onWorkspaceSynced(out.workspace, out.branch?.id);
                      setInfoMsg(
                        `Bound ${out.dialog.dialogId} to branch "${out.branch.name}" (core #${out.dialog.pinnedCoreId}, clone ${out.dialog.cowCloneUs} us).`
                      );
                      await refreshActiveTab();
                    })
                  }
                  className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                >
                  Bind CoW Dialog
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('cow-bench', async () => {
                      setCowBench(await v3Api.runAgentProtoBenchmark({ regionSizeMB: 10, iterations: 20 }));
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'cow-bench' ? 'Running C mmap...' : '10MB CoW Benchmark'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('cascade-bench', async () => {
                      const r = await v3Api.runCascadeBenchmark();
                      setCascadeBench(r.benchmark);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'cascade-bench' ? 'Testing SIGKILL...' : '3-Hop SIGKILL (<5ms)'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('prefork-bench', async () => {
                      const r = await v3Api.runPreforkBenchmark(40);
                      setPreforkBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'prefork-bench' ? 'Running...' : 'Pre-Fork Pool'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('txcow-bench', async () => {
                      const r = await v3Api.runTransactionalCowBenchmark(20);
                      setTxCowBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'txcow-bench' ? 'Running...' : 'Transactional CoW'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('hyb-cancel', async () => {
                      const r = await v3Api.runHybridCancelBenchmark(10);
                      setHybridCancelBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'hyb-cancel' ? 'Running...' : 'Hybrid 10-Node Cancel'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('outcomes-bench', async () => {
                      const r = await v3Api.runOutcomesBenchmark(200);
                      setOutcomesBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'outcomes-bench' ? 'Running...' : 'WAL Outcomes'}
                </button>
              </div>

              {/* Active Dialogs List */}
              <ul className="space-y-1.5 max-h-32 overflow-y-auto pt-1">
                {(dialogSummary?.dialogs ?? []).length === 0 ? (
                  <li className="text-[11px] text-slate-500">No active dialogs bound yet. Click "Bind CoW Dialog".</li>
                ) : (
                  (dialogSummary?.dialogs ?? []).slice(0, 6).map((d: any) => (
                    <li key={d.dialogId} className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-900 truncate">
                          {d.dialogId} · {d.transport} · {d.agentId}
                        </span>
                        <span className="text-slate-500 tabular-nums">
                          core {d.pinnedCoreId} · hop {d.hopIndex}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`ho-${d.dialogId}`, async () => {
                              await v3Api.handoffAgentProtoDialog(d.dialogId, {
                                targetAgent: `worker-hop-${d.hopIndex + 1}`,
                                handoffToken: d.latestHandoffToken,
                              });
                              setInfoMsg(`Signed handoff-02 verified for ${d.dialogId}.`);
                              await refreshActiveTab();
                            })
                          }
                          className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-100"
                        >
                          Handoff-02
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`rb-${d.dialogId}`, async () => {
                              const out = await v3Api.rollbackAgentProtoDialog(d.dialogId);
                              if (out.workspace) onWorkspaceSynced(out.workspace, out.branch?.id);
                              setInfoMsg(`Atomic CoW+mmap rollback finished in ${out.rollbackUs} us.`);
                              await refreshActiveTab();
                            })
                          }
                          className="inline-flex items-center gap-0.5 rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-100"
                        >
                          <RotateCcw className="h-2.5 w-2.5" />
                          Rollback
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`prov-${d.dialogId}`, async () => {
                              setProvenanceView(await v3Api.getDialogProvenance(d.dialogId));
                            })
                          }
                          className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-100"
                        >
                          Provenance
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`cancel-${d.dialogId}`, async () => {
                              const out = await v3Api.cancelDialogTree(d.dialogId);
                              setInfoMsg(
                                `Cascading SIGKILL finished in ${out.report.terminationLatencyMs} ms (within 5ms: ${out.report.withinWatchdogBudget}).`
                              );
                              await refreshActiveTab();
                            })
                          }
                          className="rounded border border-red-200 bg-red-50 px-1.5 py-0.5 text-red-700 hover:bg-red-100"
                        >
                          Cancel Tree
                        </button>
                      </div>
                    </li>
                  ))
                )}
              </ul>
            </div>
          </div>

          <div className="md:col-span-6 space-y-2.5">
            {/* Speculative CoW Checkpoint Creator & Resolver */}
            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="font-semibold text-slate-900">Speculative CoW Checkpoint (Diff Before Commit)</div>
              <textarea
                aria-label="Speculative SQL Payload"
                rows={2}
                value={specSql}
                onChange={(e) => setSpecSql(e.target.value)}
                className="w-full rounded border border-slate-300 bg-slate-950 p-2 font-mono text-[10px] text-slate-100"
              />
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('spec-cp', async () => {
                    const out = await v3Api.createSpeculativeCheckpoint({
                      workspaceId: workspace.id,
                      branchId: activeBranch.id,
                      operationType: 'sql',
                      payload: specSql,
                    });
                    if (out.workspace) onWorkspaceSynced(out.workspace);
                    setMultiHopSummary(out.summary);
                    setInfoMsg(`Speculative CoW branch created (${out.checkpoint.id}); awaiting approval.`);
                  })
                }
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                Run Speculative CoW Diff
              </button>

              {(multiHopSummary?.checkpoints ?? []).slice(0, 3).map((cp: any) => (
                <div key={cp.id} className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-900">{cp.id}</span>
                    <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5">{cp.status}</span>
                  </div>
                  <div className="text-slate-600">
                    rowsAffected={cp.stateDiff?.rowsAffected} · mutated={String(cp.stateDiff?.mutated)} · diffSha=
                    {cp.stateDiff?.afterSha256?.slice(0, 10)}
                  </div>
                  {cp.status === 'pending_approval' && (
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          void runAction(`ap-${cp.id}`, async () => {
                            const out = await v3Api.resolveSpeculativeCheckpoint(cp.id, 'approve');
                            if (out.workspace) onWorkspaceSynced(out.workspace);
                            setMultiHopSummary(out.summary);
                          })
                        }
                        className="rounded bg-emerald-600 px-2 py-0.5 text-white hover:bg-emerald-700"
                      >
                        Approve & Commit
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          void runAction(`dn-${cp.id}`, async () => {
                            const out = await v3Api.resolveSpeculativeCheckpoint(cp.id, 'deny');
                            if (out.workspace) onWorkspaceSynced(out.workspace);
                            setMultiHopSummary(out.summary);
                          })
                        }
                        className="rounded border border-red-300 bg-white px-2 py-0.5 text-red-700 hover:bg-red-50"
                      >
                        Deny & Discard
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>

            {cowBench && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums">
                <div className="flex items-center justify-between">
                  <strong>10MB OS mmap+fork CoW Benchmark</strong>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(cowBench.decision)}`}>
                    {cowBench.decision}
                  </span>
                </div>
                <div className="mt-0.5 text-slate-700">
                  p50: {cowBench.p50CloneUs} us · p99: {cowBench.p99CloneUs} us · Frag: {cowBench.memoryFragmentationPct}%
                </div>
              </div>
            )}

            {cascadeBench && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums">
                <div className="flex items-center justify-between">
                  <strong>3-Hop OS SIGKILL Cascade Benchmark</strong>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(cascadeBench.decision)}`}>
                    {cascadeBench.decision}
                  </span>
                </div>
                <div className="mt-0.5 text-slate-700">
                  Termination: {cascadeBench.terminationLatencyMs} ms (&lt;5ms) · RSS/agent: {cascadeBench.rssPerAgentMB} MB
                </div>
              </div>
            )}

            {provenanceView && (
              <div className="rounded border border-emerald-200 bg-emerald-50 p-2 font-mono text-[10px]">
                Ed25519 Provenance Chain ({provenanceView.dialogId}): <strong>{provenanceView.entries?.length ?? 0}</strong>{' '}
                entries · Chain Verified: <strong>{String(provenanceView.chainValid)}</strong>
              </div>
            )}

            {preforkBench && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Pre-Forked CoW Pool: P99 <strong>{preforkBench.preforkedP99Us} us</strong> vs Cold{' '}
                  <strong>{preforkBench.coldForkP99Us} us</strong> ({preforkBench.speedupRatio}x)
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(preforkBench.decision)}`}>
                  {preforkBench.decision}
                </span>
              </div>
            )}

            {txCowBench && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Transactional CoW: Promotion P99 <strong>{txCowBench.promotionP99Us} us</strong> · Post-SIGKILL Leaks:{' '}
                  <strong>{txCowBench.postSigkillLeaks}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(txCowBench.decision)}`}>
                  {txCowBench.decision}
                </span>
              </div>
            )}

            {hybridCancelBench && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Hybrid 10-Node Cancel: Shm Fast-Path P99 <strong>{hybridCancelBench.shmValidBitP99Us} us</strong> · Fallback{' '}
                  <strong>{hybridCancelBench.sigkillFallbackMaxMs} ms</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(hybridCancelBench.decision)}`}>
                  {hybridCancelBench.decision}
                </span>
              </div>
            )}

            {outcomesBench && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Intent-Log WAL Outcomes: Duplicates <strong>{outcomesBench.duplicateMutations}</strong> · P99{' '}
                  <strong>{outcomesBench.lookupP99Us} us</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(outcomesBench.decision)}`}>
                  {outcomesBench.decision}
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 3: ATTENUATED DELEGATION (RCPT-1324) ==================== */}
      {tab === 'delegation' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5 rounded-md border border-slate-200 bg-white p-3 space-y-2">
            <div className="font-semibold text-slate-900">Mint RFC 8693 Branch-Locked HS256 JWT</div>
            <div className="grid grid-cols-3 gap-1.5">
              <div>
                <label htmlFor="del-agent" className="block text-[10px] text-slate-500">Agent</label>
                <input
                  id="del-agent"
                  value={delAgent}
                  onChange={(e) => setDelAgent(e.target.value)}
                  className="w-full rounded border border-slate-300 px-1.5 py-1 font-mono text-[10px]"
                />
              </div>
              <div>
                <label htmlFor="del-cap" className="block text-[10px] text-slate-500">Cap (USD)</label>
                <input
                  id="del-cap"
                  type="number"
                  step="0.5"
                  value={delCap}
                  onChange={(e) => setDelCap(Number(e.target.value))}
                  className="w-full rounded border border-slate-300 px-1.5 py-1 font-mono text-[10px]"
                />
              </div>
              <div>
                <label htmlFor="del-ttl" className="block text-[10px] text-slate-500">TTL (min)</label>
                <input
                  id="del-ttl"
                  type="number"
                  value={delTtl}
                  onChange={(e) => setDelTtl(Number(e.target.value))}
                  className="w-full rounded border border-slate-300 px-1.5 py-1 font-mono text-[10px]"
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('mint-del', async () => {
                    const out = await v3Api.mintDelegation({
                      workspaceId: workspace.id,
                      branchId: activeBranch.id,
                      subjectAgent: delAgent,
                      spendCapUsd: delCap,
                      ttlMinutes: delTtl,
                    });
                    setInfoMsg(`Minted HS256 JWT ${out.token.jti} locked to branch "${activeBranch.name}" ($${delCap} cap).`);
                    await refreshActiveTab();
                  })
                }
                className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
              >
                Mint Delegated Token
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('del-load', async () => {
                    setDelLoadTest(
                      await v3Api.runDelegationLoadTest({
                        totalRequests: 10000,
                        spendCapUsd: 2.0,
                        requestCostUsd: 0.001,
                      })
                    );
                  })
                }
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                {busy === 'del-load' ? 'Running 10k...' : 'Run 10,000-Req Load Test'}
              </button>
            </div>

            {delLoadTest && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums space-y-0.5">
                <div className="flex items-center justify-between">
                  <strong>10,000-Req Atomic Spend-Cap Test</strong>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(delLoadTest.decision)}`}>
                    {delLoadTest.decision}
                  </span>
                </div>
                <div>
                  P99: <strong>{delLoadTest.p99LatencyMs} ms</strong> · Overspend:{' '}
                  <strong>${Number(delLoadTest.overspendUsd ?? 0).toFixed(2)}</strong> · Throughput:{' '}
                  <strong>{delLoadTest.throughputReqPerSec ?? delLoadTest.requestsPerSec} req/s</strong>
                </div>
              </div>
            )}

            {lastAuthz && (
              <div className="rounded border border-blue-200 bg-blue-50/70 p-2 font-mono text-[10px]">
                Decision: <strong>{lastAuthz.allowed ? 'ALLOWED' : 'DENIED'}</strong> · Path:{' '}
                <strong>{lastAuthz.authPath}</strong> · Spent: ${lastAuthz.spentAfterUsd}/${lastAuthz.capUsd} ·{' '}
                {lastAuthz.latencyUs} us
              </div>
            )}

            {/* Offline Attenuated Biscuit Datalog Capabilities & Kinetic Commit */}
            <div className="border-t border-slate-200 pt-2 space-y-1.5">
              <div className="font-semibold text-slate-900">Offline Biscuit Capabilities & Kinetic Commit</div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('biscuit-issue', async () => {
                      const out = await v3Api.issueBiscuitToken({
                        subject: delAgent,
                        workspaceId: workspace.id,
                        branchId: activeBranch.id,
                        budgetUsd: delCap,
                        maxHops: 4,
                      });
                      setBiscuitToken(out.token ?? out);
                      setInfoMsg(`Issued Ed25519 Biscuit token (${out.token?.byteLength ?? out.byteLength} B).`);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  Issue Biscuit
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('biscuit-bench', async () => {
                      const r = await v3Api.runBiscuitBenchmark(1000);
                      setBiscuitBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'biscuit-bench' ? 'Verifying...' : '1k Biscuit Bench'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('kinetic-bench', async () => {
                      const r = await v3Api.runKineticCommitBenchmark(100);
                      setKineticBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'kinetic-bench' ? 'Testing...' : 'Kinetic Commit'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('rev-sync', async () => {
                      setRevocationSync(await v3Api.syncDelegationRevocation());
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  Revocation Sync
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('pcc-kernel', async () => {
                      const r = await v3Api.runPccKernelBenchmark(120, 120);
                      setPccKernelBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded bg-blue-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                >
                  {busy === 'pcc-kernel' ? 'Verifying PCC...' : 'Proof-Carrying Kernel'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('rcu-inv', async () => {
                      const r = await v3Api.runRcuInvariantsBenchmark(25, 250);
                      setRcuInvBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-violet-300 bg-violet-50 px-2 py-1 text-[11px] font-medium text-violet-900 hover:bg-violet-100"
                >
                  {busy === 'rcu-inv' ? 'Swapping RCU...' : 'RCU Invariant Updates'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('cow-shearpin', async () => {
                      const r = await v3Api.runCowShearPinBenchmark(1000);
                      setCowShearBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
                >
                  {busy === 'cow-shearpin' ? 'Shearing 1k...' : 'Batched CoW Shear Pin'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('percore-bitmask', async () => {
                      const r = await v3Api.runPerCoreBitmaskBenchmark(1024);
                      setPerCoreBitmaskBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-cyan-300 bg-cyan-50 px-2 py-1 text-[11px] font-medium text-cyan-900 hover:bg-cyan-100"
                >
                  {busy === 'percore-bitmask' ? 'Checking L1...' : 'Per-Core L1 Bitmask'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('numa-rcu', async () => {
                      const r = await v3Api.runNumaRcuBitmaskBenchmark();
                      setNumaRcuBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-indigo-300 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-900 hover:bg-indigo-100"
                >
                  {busy === 'numa-rcu' ? 'Pinning NUMA...' : 'NUMA-Pinned RCU Bitmask'}
                </button>
              </div>
              {biscuitToken && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-1.5 font-mono text-[10px] truncate">
                  Biscuit ID: <strong>{biscuitToken.tokenId}</strong> · Blocks: {biscuitToken.blockCount} ·{' '}
                  {biscuitToken.byteLength} B (&lt;=4KB)
                </div>
              )}
              {biscuitBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Biscuit VM: P99 <strong>{biscuitBench.p99VerifyMs} ms</strong> ·{' '}
                    <strong>{biscuitBench.throughputRps} req/s</strong> · Escalations:{' '}
                    <strong>{biscuitBench.privilegeEscalations}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(biscuitBench.decision)}`}>
                    {biscuitBench.decision}
                  </span>
                </div>
              )}
              {kineticBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Kinetic mprotect Commit: P99 <strong>{kineticBench.p99CommitUs} us</strong> · Unauthorized:{' '}
                    <strong>{kineticBench.unauthorizedCommits}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(kineticBench.decision)}`}>
                    {kineticBench.decision}
                  </span>
                </div>
              )}
              {revocationSync && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px]">
                  Bloom Revocation Sync: entries={revocationSync.revokedCount ?? 0} · clockSkewOk=
                  <strong>{String(revocationSync.ntpClockSkewValid ?? true)}</strong>
                </div>
              )}
              {pccKernelBench && (
                <div className="rounded border border-blue-200 bg-blue-50/70 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    PCC Verification Kernel: P99 <strong>{pccKernelBench.verificationP99Us} us</strong> (&lt;500 us) ·
                    Unauthorized <strong>{pccKernelBench.unauthorizedMutationsCount}</strong> · Forged Blocked{' '}
                    <strong>{pccKernelBench.adversarialContractsRejected}/{pccKernelBench.adversarialContractsInjected}</strong>
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(pccKernelBench.decision)}`}
                  >
                    {pccKernelBench.decision}
                  </span>
                </div>
              )}
              {rcuInvBench && (
                <div className="rounded border border-violet-200 bg-violet-50/70 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    RCU Invariant Cache ({rcuInvBench.invariantUpdatesExecuted} live swaps): P99{' '}
                    <strong>{rcuInvBench.verificationLatencyP99Us} us</strong> (&lt;500 us) · Stale Reads{' '}
                    <strong>{rcuInvBench.staleOrInconsistentReads}</strong> · Pruned{' '}
                    <strong>{rcuInvBench.prunedLegacyVersionsCount}</strong>
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(rcuInvBench.decision)}`}
                  >
                    {rcuInvBench.decision}
                  </span>
                </div>
              )}
              {cowShearBench && (
                <div className="rounded border border-emerald-200 bg-emerald-50/70 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Batched CoW Shear Pin ({cowShearBench.agentCount} branches): P99{' '}
                    <strong>{cowShearBench.batchedUnlinkP99Ms} ms</strong> · Residue{' '}
                    <strong>{cowShearBench.memoryResidueBytes} B</strong> · Speedup{' '}
                    <strong>{cowShearBench.batchSpeedupRatio}x</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(cowShearBench.decision)}`}>
                    {cowShearBench.decision}
                  </span>
                </div>
              )}
              {perCoreBitmaskBench && (
                <div className="rounded border border-cyan-200 bg-cyan-50/70 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Per-Core L1 Bitmask ({perCoreBitmaskBench.concurrentAgents} agents · {perCoreBitmaskBench.cacheLineAlignmentBytes}B):{' '}
                    <strong>{perCoreBitmaskBench.perCoreBitmaskLatencyNs} ns</strong> vs mprotect{' '}
                    <strong>{perCoreBitmaskBench.kernelMprotectIpiLatencyNs} ns</strong> · Breaches{' '}
                    <strong>{perCoreBitmaskBench.isolationBreaches}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(perCoreBitmaskBench.decision)}`}>
                    {perCoreBitmaskBench.decision}
                  </span>
                </div>
              )}
              {numaRcuBench && (
                <div className="rounded border border-indigo-200 bg-indigo-50/70 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    NUMA-Pinned RCU Bitmask: Local <strong>{numaRcuBench.pinnedLocalLatencyNs} ns</strong> (&lt;150ns) vs
                    Migrated <strong>{numaRcuBench.forcedMigrationLatencyNs} ns</strong> · Remote Blocked{' '}
                    <strong>{numaRcuBench.remoteAccessAttemptsBlocked}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(numaRcuBench.decision)}`}>
                    {numaRcuBench.decision}
                  </span>
                </div>
              )}
            </div>
          </div>

          <div className="md:col-span-7 rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-2">
            <div className="font-semibold text-slate-900">
              Active Attenuated Tokens ({(delegationSummary?.tokens ?? []).length})
            </div>
            <ul className="space-y-1.5 max-h-48 overflow-y-auto">
              {(delegationSummary?.tokens ?? []).length === 0 ? (
                <li className="text-[11px] text-slate-500">No delegated tokens minted yet.</li>
              ) : (
                (delegationSummary?.tokens ?? []).slice(0, 6).map((tok: any) => (
                  <li key={tok.jti} className="rounded border border-slate-200 bg-white p-2 font-mono text-[10px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900">
                        {tok.subjectAgent} ({tok.jti.slice(0, 12)}) · {tok.branchName}
                      </span>
                      <span className="tabular-nums text-slate-700">
                        ${Number(tok.spentUsd).toFixed(2)} / ${Number(tok.spendCapUsd).toFixed(2)} · {tok.revoked ? 'REVOKED' : tok.riskTier}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      <button
                        type="button"
                        onClick={() =>
                          void runAction(`auth-sm-${tok.jti}`, async () => {
                            setLastAuthz(
                              await v3Api.authorizeDelegation({
                                jwtToken: tok.jwtToken,
                                workspaceId: tok.workspaceId,
                                branchId: tok.branchId,
                                requestCostUsd: 0.1,
                                action: 'sql.read',
                              })
                            );
                            await refreshActiveTab();
                          })
                        }
                        className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-50"
                      >
                        Test $0.10 (Local)
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          void runAction(`auth-lg-${tok.jti}`, async () => {
                            setLastAuthz(
                              await v3Api.authorizeDelegation({
                                jwtToken: tok.jwtToken,
                                workspaceId: tok.workspaceId,
                                branchId: tok.branchId,
                                requestCostUsd: 0.5,
                                action: 'gpu.burst',
                              })
                            );
                            await refreshActiveTab();
                          })
                        }
                        className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700 hover:bg-slate-50"
                      >
                        Test $0.50 (Central)
                      </button>
                      <button
                        type="button"
                        onClick={() => copyText(tok.jti, `Bearer ac_del_${tok.jwtToken}`)}
                        className="inline-flex items-center gap-0.5 rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700"
                      >
                        {copiedId === tok.jti ? <Check className="h-2.5 w-2.5 text-emerald-600" /> : <Copy className="h-2.5 w-2.5" />}
                        Bearer
                      </button>
                      {!tok.revoked && (
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`rev-${tok.jti}`, async () => {
                              await v3Api.revokeDelegation(tok.jti, 'Operator revoked');
                              await refreshActiveTab();
                            })
                          }
                          className="rounded border border-red-200 bg-red-50 px-1.5 py-0.5 text-red-700"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  </li>
                ))
              )}
            </ul>
          </div>
        </div>
      )}

      {/* ==================== TAB 4: DAWN VPC DISCOVERY (RCPT-1325) ==================== */}
      {tab === 'dawn' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5 rounded-md border border-slate-200 bg-white p-3 space-y-2">
            <div className="font-semibold text-slate-900">Unicast mTLS Gossip Seed & Peer Handshake</div>
            {dawnSummary && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] space-y-0.5">
                <div>
                  TLS 1.3 Listener: <strong>127.0.0.1:{dawnSummary.listenPort}</strong> · Fan-out Cap:{' '}
                  <strong>{dawnSummary.guards?.maxFanOut}</strong>
                </div>
                <div className="truncate text-slate-600">CA SHA-256: {dawnSummary.caFingerprintSha256}</div>
              </div>
            )}
            <div className="grid grid-cols-2 gap-1.5">
              <input
                aria-label="Peer Common Name"
                value={peerCn}
                onChange={(e) => setPeerCn(e.target.value)}
                className="rounded border border-slate-300 px-2 py-1 font-mono text-[10px]"
              />
              <select
                aria-label="Peer Role"
                value={peerRole}
                onChange={(e) => setPeerRole(e.target.value as any)}
                className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[10px]"
              >
                <option value="llm-endpoint">llm-endpoint</option>
                <option value="activecore-pod">activecore-pod</option>
                <option value="branch-replica">branch-replica</option>
              </select>
            </div>
            <label className="flex items-center gap-1.5 text-[11px] text-slate-700">
              <input type="checkbox" checked={peerRogue} onChange={(e) => setPeerRogue(e.target.checked)} />
              Test untrusted rogue self-signed cert (must reject)
            </label>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('dawn-peer', async () => {
                    try {
                      const out = await v3Api.registerDawnPeer({
                        commonName: peerCn,
                        role: peerRole,
                        useRogueCert: peerRogue,
                      });
                      setLastPeerHandshake(out.handshake);
                      setDawnSummary(out.summary);
                    } catch (err) {
                      setLastPeerHandshake({ accepted: false, reason: err instanceof Error ? err.message : 'Rejected' });
                      setDawnSummary(await v3Api.getDawnDiscovery());
                    }
                  })
                }
                className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
              >
                Handshake Peer
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('dawn-exp', async () => {
                    const out = await v3Api.runDawnExperiment(8);
                    setDawnExp(out.experiment);
                    setDawnSummary(out.summary);
                  })
                }
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                {busy === 'dawn-exp' ? 'Probing mDNS/mTLS...' : 'Run mDNS vs mTLS Experiment'}
              </button>
            </div>

            {lastPeerHandshake && (
              <div
                className={`rounded border p-2 font-mono text-[10px] ${
                  lastPeerHandshake.accepted
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                    : 'border-amber-200 bg-amber-50 text-amber-900'
                }`}
              >
                mTLS Handshake: <strong>{lastPeerHandshake.accepted ? 'ACCEPTED' : 'DROPPED (Rogue Cert Blocked)'}</strong>
                {lastPeerHandshake.latencyMs ? ` · ${lastPeerHandshake.latencyMs} ms` : ''}
              </div>
            )}
          </div>

          <div className="md:col-span-7 space-y-2">
            {dawnExp && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10px] tabular-nums space-y-1">
                <div className="flex items-center justify-between">
                  <strong>Live UDP/5353 mDNS vs mTLS Unicast Gossip</strong>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(dawnExp.decision)}`}>
                    {dawnExp.decision}
                  </span>
                </div>
                <div>
                  mTLS Discovery P95: <strong>{dawnExp.mtlsGossipProbe?.p95LatencyMs ?? dawnExp.mtlsP95LatencyMs} ms</strong> (&lt;50ms) ·
                  Identity Verification:{' '}
                  <strong>{dawnExp.mtlsGossipProbe?.identityVerificationPct ?? dawnExp.identityVerificationPct}%</strong> ·
                  Spoof Blocked: <strong>{String(dawnExp.mtlsGossipProbe?.rogueRejected ?? true)}</strong>
                </div>
              </div>
            )}

            <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2">
              <div className="font-semibold text-slate-900">
                Tiered Cluster State Sync & Bulk Firewall Auditor
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('tiered-sync', async () => {
                      const r = await v3Api.runTieredSyncBenchmark(20);
                      setTieredSyncBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'tiered-sync' ? 'Syncing...' : '20% Loss Quorum Sync'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('seq-buf', async () => {
                      const r = await v3Api.runSequenceBufferBenchmark(2500);
                      setSeqBufBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'seq-buf' ? 'Testing...' : 'Seqlock Contention'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('fw-audit', async () => {
                      const r = await v3Api.runFirewallAuditBenchmark(600);
                      setFirewallBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'fw-audit' ? 'Auditing...' : 'Bulk InstanceID Firewall'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('wfp-gen', async () => {
                      const r = await v3Api.runWfpGenCounterBenchmark(1000);
                      setWfpGenBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'wfp-gen' ? 'Auditing...' : 'WFP Gen-Counter'}
                </button>
              </div>
              {tieredSyncBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Tiered Sync (20% Loss): Local CAS P99 <strong>{tieredSyncBench.nonCriticalCasP99Us} us</strong> ·
                    Critical Quorum <strong>{tieredSyncBench.criticalQuorumSuccessPct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(tieredSyncBench.decision)}`}>
                    {tieredSyncBench.decision}
                  </span>
                </div>
              )}
              {seqBufBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    64B Seqlock: Lock-Free P99 <strong>{seqBufBench.lockFreeP99Ns} ns</strong> vs Mutex{' '}
                    <strong>{seqBufBench.mutexP99Ns} ns</strong> · Torn Reads: <strong>{seqBufBench.tornReads}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(seqBufBench.decision)}`}>
                    {seqBufBench.decision}
                  </span>
                </div>
              )}
              {firewallBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Bulk Firewall ({firewallBench.ruleCount} rules): <strong>{firewallBench.bulkHashJoinMs} ms</strong> vs
                    Per-Rule <strong>{firewallBench.perRuleBaselineMs} ms</strong> (-{firewallBench.latencyReductionPct}%)
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(firewallBench.decision)}`}>
                    {firewallBench.decision}
                  </span>
                </div>
              )}
              {wfpGenBench && (
                <div className="rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    WFP Gen-Counter: <strong>{wfpGenBench.directWfpAuditMs} ms</strong> (&lt;150ms) · Retry Rate{' '}
                    <strong>{wfpGenBench.retryFailureRatePct}%</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(wfpGenBench.decision)}`}>
                    {wfpGenBench.decision}
                  </span>
                </div>
              )}
            </div>

            <div className="rounded-md border border-slate-200 bg-white p-3">
              <div className="font-semibold text-slate-900 mb-1.5">
                Verified VPC Peers ({(dawnSummary?.peers ?? []).length})
              </div>
              <ul className="space-y-1 max-h-24 overflow-y-auto font-mono text-[10px]">
                {(dawnSummary?.peers ?? []).map((p: any) => (
                  <li key={p.peerId} className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-2 py-1">
                    <span className="truncate text-slate-900">{p.commonName} ({p.role})</span>
                    <span className="text-emerald-700 shrink-0">mTLS verified</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 5: WIMSE/RATS ATTESTATION (RCPT-1326) ==================== */}
      {tab === 'attestation' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6 rounded-md border border-slate-200 bg-white p-3 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900">WIMSE/RATS Hardware Telemetry Enclave</span>
              {attestStatus?.hardwareProbe && (
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                    attestStatus.hardwareProbe.trustScore === 'HIGH'
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      : 'border-amber-200 bg-amber-50 text-amber-800'
                  }`}
                >
                  Trust: {attestStatus.hardwareProbe.trustScore} ({attestStatus.hardwareProbe.tier})
                </span>
              )}
            </div>
            {attestStatus && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] space-y-0.5">
                <div className="truncate">SPIFFE ID: <strong>{attestStatus.spiffeId}</strong></div>
                <div>
                  TPM: {String(attestStatus.hardwareProbe?.tpmAvailable)} · SGX/TDX:{' '}
                  {String(attestStatus.hardwareProbe?.sgxAvailable || attestStatus.hardwareProbe?.tdxAvailable)} · Sampling:{' '}
                  {attestStatus.adaptiveSamplingHz} Hz
                </div>
              </div>
            )}
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('att-sign', async () => {
                    const out = await v3Api.signAttestation();
                    setLatestAttest(out);
                    setAttestStatus(out.status);
                  })
                }
                className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
              >
                Sign Live Merkle EAT/JWT
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('att-spoof', async () => {
                    // Inject deliberate 4GB spoof vs real /proc/self/statm RSS
                    const out = await v3Api.signAttestation(4 * 1024 * 1024 * 1024);
                    setLatestAttest(out);
                    setAttestStatus(out.status);
                  })
                }
                className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
              >
                Test Kernel-Spoof Alert
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('att-bench', async () => {
                    const out = await v3Api.runAttestationBenchmark(300);
                    setAttestBench(out.benchmark);
                    setAttestStatus(out.status);
                  })
                }
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                {busy === 'att-bench' ? 'Signing...' : '150us Enclave Benchmark'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('att-hdr', async () => {
                    setEnclaveHeaderRes(await v3Api.testInferenceIntegrityHeader({ enclaveMemoryUtilizationPct: 42 }));
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                64B Enclave Header
              </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('merkle-dag', async () => {
                      const r = await v3Api.runProvenanceBenchmark(10000);
                      setMerkleDagBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
                >
                  {busy === 'merkle-dag' ? 'Verifying 10k...' : '10k Merkle-DAG Ring'}
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction('tee-bench', async () => {
                      const r = await v3Api.runTeeAttestationBenchmark(32);
                      setTeeBench(r.benchmark ?? r);
                    })
                  }
                  className="rounded bg-blue-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                >
                  {busy === 'tee-bench' ? 'Attesting TEE...' : 'TEE Enclave Attestation'}
                </button>
              </div>
            </div>

            <div className="md:col-span-6 space-y-2">
              {latestAttest?.token && (
                <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10px] space-y-1">
                  <div className="flex items-center justify-between">
                    <strong>Latest Ed25519 EAT/JWT · {latestAttest.token.signingLatencyUs} us</strong>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-semibold ${
                        latestAttest.token.spoofCheck?.spoofDetected
                          ? 'border-red-200 bg-red-50 text-red-800'
                          : 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      }`}
                    >
                      {latestAttest.token.spoofCheck?.spoofDetected ? 'SPOOF CAUGHT' : 'KERNEL MATCH'}
                    </span>
                  </div>
                  <div className="truncate text-slate-700">Merkle Root: {latestAttest.token.merkleRoot}</div>
                  <div className="flex items-center gap-2">
                    <span>Proof Valid: <strong>{String(latestAttest.sampleProofValid)}</strong></span>
                    <button
                      type="button"
                      onClick={() =>
                        void runAction('att-ver', async () => {
                          setAttestVerify(await v3Api.verifyAttestation(latestAttest.token.jwt));
                        })
                      }
                      className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-800"
                    >
                      Verify Signature
                    </button>
                    {attestVerify && (
                      <span className="text-emerald-700 font-semibold">Verified={String(attestVerify.valid)}</span>
                    )}
                  </div>
                </div>
              )}

              {attestBench && (
                <div className="rounded-md border border-slate-200 bg-white p-2.5 font-mono text-[10px] tabular-nums space-y-1">
                  <div className="flex items-center justify-between">
                    <strong>Ed25519 Merkle-Root Enclave Benchmark</strong>
                    <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(attestBench.decision)}`}>
                      {attestBench.decision}
                    </span>
                  </div>
                  <div>
                    P50: <strong>{attestBench.p50SignUs} us</strong> · P95: <strong>{attestBench.p95SignUs} us</strong>{' '}
                    (&lt;=150us) · Spoof Detection: <strong>{attestBench.spoofDetectionRatePct}%</strong>
                  </div>
                </div>
              )}

              {enclaveHeaderRes && (
                <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums">
                  64B HMAC-SHA256 Enclave Header: <strong>{enclaveHeaderRes.header?.headerBytes} B</strong> · Verified:{' '}
                  <strong>{String(enclaveHeaderRes.verification?.valid)}</strong> · Latency:{' '}
                  <strong>{enclaveHeaderRes.header?.hmacLatencyUs} us</strong>
                </div>
              )}

              {merkleDagBench && (
                <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    Ed25519 Merkle-DAG ({merkleDagBench.signatureCount} sigs): Total{' '}
                    <strong>{merkleDagBench.totalVerifyMs} ms</strong> · Avg{' '}
                    <strong>{merkleDagBench.perSignatureAvgUs} us</strong> · Ring Slots:{' '}
                    <strong>{merkleDagBench.ringCapacity}</strong>
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(merkleDagBench.decision)}`}>
                    {merkleDagBench.decision}
                  </span>
                </div>
              )}

              {teeBench && (
                <div className="rounded-md border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                  <span>
                    TEE Enclave ({teeBench.hostCapabilities?.detectedTeeHardware}): Handshake{' '}
                    <strong>{teeBench.attestationHandshakeMs} ms</strong> (&lt;150ms) · Overhead{' '}
                    <strong>{teeBench.encryptionOverheadPct}%</strong> (&lt;15%) · Zeroize{' '}
                    <strong>{teeBench.kvCacheZeroizeUs} us</strong> (0 B leaked)
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(teeBench.decision)}`}>
                    {teeBench.decision}
                  </span>
                </div>
              )}
          </div>
        </div>
      )}

      {/* ==================== TAB 6: BINARY TRANSPORT (RCPT-1327) ==================== */}
      {tab === 'transport' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5 rounded-md border border-slate-200 bg-white p-3 space-y-2">
            <div className="font-semibold text-slate-900">112B FlatBuffer Codec + HTTP/2 Multiplexed Server</div>
            {transportStatus && (
              <div className="rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] space-y-0.5 tabular-nums">
                <div>
                  Multiplex Port: <strong>{transportStatus.multiplexedPort ?? transportStatus.h2Port}</strong> · Frame Size:{' '}
                  <strong>{transportStatus.fixedFrameBytes} B</strong> (Max {transportStatus.hardFrameLimitBytes ?? transportStatus.maxFrameBytes} B)
                </div>
                <div>
                  Encoded: <strong>{transportStatus.framesEncoded ?? transportStatus.totalFramesEncoded}</strong> · Oversize Drops:{' '}
                  <strong>{transportStatus.droppedOversizeFrames}</strong>
                </div>
              </div>
            )}
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('enc-ok', async () => {
                    const out = await v3Api.encodeBinaryFrame({ streamClass: 'TOOL_CALL', extraBytes: 0 });
                    setLastFrame(out);
                    setTransportStatus(out.status);
                  })
                }
                className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
              >
                Encode 112B Frame
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('enc-drop', async () => {
                    try {
                      await v3Api.encodeBinaryFrame({ streamClass: 'TELEMETRY', extraBytes: 64 });
                    } catch (err) {
                      setLastFrame({ ok: false, droppedReason: err instanceof Error ? err.message : 'Dropped >128B' });
                      setTransportStatus(await v3Api.getTransportStatus());
                    }
                  })
                }
                className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900"
              >
                Test &gt;128B Drop Guard
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('tr-bench', async () => {
                    const out = await v3Api.runTransportBenchmark({ toolCalls: 25, telemetryBursts: 50, simulatedLoadMbps: 550 });
                    setTransportBench(out.benchmark);
                    setTransportStatus(out.status);
                  })
                }
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                {busy === 'tr-bench' ? 'Benchmarking...' : 'HTTP/1.1 vs H2 Binary Bench'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('dual-quic', async () => {
                    const r = await v3Api.runDualTrackQuicBenchmark({ toolCalls: 30, telemetryFrames: 120 });
                    setDualTrackBench(r.benchmark ?? r);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'dual-quic' ? 'Running...' : 'Dual-Track QUIC 70%'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('dyn-pid', async () => {
                    const r = await v3Api.runDynamicPidBenchmark({ samples: 120, peakRttMs: 140 });
                    setDynPidBench(r.benchmark ?? r);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'dyn-pid' ? 'Running...' : 'Dynamic RTT PID'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('pid-drain', async () => {
                    const r = await v3Api.runPidDrainBenchmark({ samples: 150, linkCapacityMbps: 100 });
                    setPidDrainBench(r.benchmark ?? r);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'pid-drain' ? 'Running...' : '512KiB PID vs MLP'}
              </button>
            </div>
          </div>

          <div className="md:col-span-7 space-y-2">
            {lastFrame && (
              <div
                className={`rounded-md border p-2.5 font-mono text-[10px] ${
                  lastFrame.ok
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                    : 'border-amber-200 bg-amber-50 text-amber-950'
                }`}
              >
                {lastFrame.ok ? (
                  <div>
                    <strong>112B Frame Valid</strong> · CRC-32: <code>{lastFrame.crc32Hex}</code> · Stream:{' '}
                    {lastFrame.decoded?.streamClass} · RSS: {lastFrame.decoded?.rssPct}%
                  </div>
                ) : (
                  <div>
                    <strong>128B Guard Triggered:</strong> {lastFrame.droppedReason}
                  </div>
                )}
              </div>
            )}

            {transportBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10px] tabular-nums space-y-1">
                <div className="flex items-center justify-between">
                  <strong>Head-to-Head Transport & 30% Blackout Damped Fence</strong>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(transportBench.decision)}`}>
                    {transportBench.decision}
                  </span>
                </div>
                <div>
                  HTTP/1.1 JSON P99: <strong>{transportBench.http1Baseline?.p99ToolLatencyMs ?? transportBench.http1JsonP99Ms} ms</strong> vs H2 112B Binary P99:{' '}
                  <strong>{transportBench.multiplexedBinary?.p99ToolLatencyMs ?? transportBench.h2BinaryP99Ms} ms</strong> (&lt;15ms) · Telemetry Throttled:{' '}
                  <strong>{String(transportBench.bbrThrottleTriggered ?? transportBench.telemetryThrottled)}</strong>
                </div>
                <div>
                  30% Loss Velocity-Bleed Fence Max Error:{' '}
                  <strong>{transportBench.dampedFence?.fencedMaxErrorMm ?? transportBench.dampedFence?.maxErrorMm} mm</strong> (&lt;10mm)
                </div>
              </div>
            )}

            {dualTrackBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Dual-Track QUIC 70% Cap: Tool P99 <strong>{dualTrackBench.toolStreamP99Ms} ms</strong> · Telemetry Drops{' '}
                  <strong>{dualTrackBench.telemetryDroppedFrames}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(dualTrackBench.decision)}`}>
                  {dualTrackBench.decision}
                </span>
              </div>
            )}

            {dynPidBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Dynamic RTT-Linked PID: P99 <strong>{dynPidBench.dynamicPidP99Ms} ms</strong> vs Static{' '}
                  <strong>{dynPidBench.staticBucketP99Ms} ms</strong> · Recovery <strong>{dynPidBench.recoveryTimeMs} ms</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(dynPidBench.decision)}`}>
                  {dynPidBench.decision}
                </span>
              </div>
            )}

            {pidDrainBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  512KiB Ring PID vs MLP: PID Step <strong>{pidDrainBench.pidAvgComputeUs} us</strong> vs MLP{' '}
                  <strong>{pidDrainBench.mlpAvgComputeUs} us</strong> · Drop Delta <strong>{pidDrainBench.dropRateDeltaPct}%</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(pidDrainBench.decision)}`}>
                  {pidDrainBench.decision}
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 7: MMU GUARD (RCPT-1329) ==================== */}
      {tab === 'mmu' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5 rounded-md border border-slate-200 bg-white p-3 space-y-2">
            <div className="font-semibold text-slate-900">4 KiB Shared-Memory & mprotect(PROT_READ) Guard</div>
            <div className="grid grid-cols-2 gap-1.5">
              <input
                aria-label="MMU Segment Label"
                value={segLabel}
                onChange={(e) => setSegLabel(e.target.value)}
                className="rounded border border-slate-300 px-2 py-1 font-mono text-[10px]"
              />
              <input
                aria-label="Segment Size Bytes"
                type="number"
                step="4096"
                value={segSize}
                onChange={(e) => setSegSize(Number(e.target.value))}
                className="rounded border border-slate-300 px-2 py-1 font-mono text-[10px]"
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('mmu-alloc', async () => {
                    const out = await v3Api.allocateMmuSegment({
                      label: segLabel,
                      sizeBytes: segSize,
                      protection: 'PROT_READ',
                    });
                    setMmuStatus(out.summary);
                    setInfoMsg(`Allocated 4KB-aligned segment ${out.segment.segmentId} (${out.segment.pages} pages).`);
                  })
                }
                className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
              >
                Allocate Segment
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('mmu-misalign', async () => {
                    try {
                      await v3Api.allocateMmuSegment({ label: 'bad-5000b', sizeBytes: 5000, protection: 'PROT_READ' });
                    } catch (err) {
                      setInfoMsg(`4KB Alignment Guard enforced: ${err instanceof Error ? err.message : 'Rejected'}`);
                    }
                  })
                }
                className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900"
              >
                Test 5000B Reject
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('mmu-bench', async () => {
                    const out = await v3Api.runMmuBenchmark({ pages: 4, iterations: 100 });
                    setMmuBench(out.benchmark);
                    setMmuStatus(out.summary);
                  })
                }
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                {busy === 'mmu-bench' ? 'Running SIGSEGV...' : 'Hardware SIGSEGV Benchmark'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('mpk-bench', async () => {
                    const out = await v3Api.runMpkBenchmark({ pages: 16, iterations: 2000 });
                    setMpkBench(out.benchmark ?? out);
                    if (out.summary) setMmuStatus(out.summary);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'mpk-bench' ? 'Running...' : 'Intel MPK / PKRU'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('kv-pinned', async () => {
                    const out = await v3Api.runKvPinnedBenchmark({ trials: 400, blockSizeBytes: 65536, poolSlots: 32 });
                    setKvPinnedBench(out.benchmark ?? out);
                    if (out.summary) setMmuStatus(out.summary);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'kv-pinned' ? 'Zeroing...' : '4KB KV-Cache Pool'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('mpk-tenant', async () => {
                    const out = await v3Api.runMultiTenantMpkBenchmark({ tenantCount: 1024, iterations: 1000 });
                    setMpkTenantBench(out.benchmark ?? out);
                    if (out.summary) setMmuStatus(out.summary);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'mpk-tenant' ? 'Rotating...' : 'Multi-Tenant MPK+LFENCE'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('shadow-bench', async () => {
                    const out = await v3Api.runShadowBenchmark({ benignCount: 500, adversarialCount: 500 });
                    setShadowBench(out.benchmark ?? out);
                  })
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50"
              >
                {busy === 'shadow-bench' ? 'Testing...' : 'Shadow Fail-Closed Gate'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('landlock-ephem', async () => {
                    const out = await v3Api.runLandlockEphemeralBenchmark(200);
                    setLandlockBench(out.benchmark ?? out);
                  })
                }
                className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
              >
                {busy === 'landlock-ephem' ? 'Isolating...' : 'Landlock Ephemeral Ring'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('pinned-vma', async () => {
                    const out = await v3Api.runPinnedVmaPolicyBenchmark(400);
                    setPinnedVmaBench(out.benchmark ?? out);
                  })
                }
                className="rounded border border-blue-300 bg-blue-50 px-2 py-1 text-[11px] font-medium text-blue-900 hover:bg-blue-100"
              >
                {busy === 'pinned-vma' ? 'Trapping RO...' : 'Pinned VMA Read-Only Policy'}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('static-ring-cas', async () => {
                    const out = await v3Api.runStaticRingCasBenchmark(10000);
                    setStaticRingBench(out.benchmark ?? out);
                  })
                }
                className="rounded border border-indigo-300 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-900 hover:bg-indigo-100"
              >
                {busy === 'static-ring-cas' ? 'CAS Swapping...' : 'Static Ring Atomic CAS'}
              </button>
            </div>

            {lastFaultResult && (
              <div className="rounded border border-emerald-200 bg-emerald-50 p-2 font-mono text-[10px]">
                Live Hardware Trap: <strong>{lastFaultResult.signal}</strong> · Latency:{' '}
                <strong>{lastFaultResult.faultLatencyUs} us</strong> · Bypass Detected:{' '}
                <strong>{String(lastFaultResult.bypassDetected)}</strong>
              </div>
            )}
          </div>

          <div className="md:col-span-7 space-y-2">
            {mmuBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10px] tabular-nums space-y-1">
                <div className="flex items-center justify-between">
                  <strong>Native C mprotect + SIGSEGV + pthread Bypass Benchmark</strong>
                  <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(mmuBench.decision)}`}>
                    {mmuBench.decision}
                  </span>
                </div>
                <div>
                  Fault Median: <strong>{mmuBench.sigsegvFaultP50Us ?? mmuBench.medianFaultUs} us</strong> · P95:{' '}
                  <strong>{mmuBench.sigsegvFaultP95Us ?? mmuBench.p95FaultUs} us</strong>{' '}
                  (&lt;20us) · Bypasses: <strong>{mmuBench.securityBypasses}</strong> · Concurrent Threads:{' '}
                  <strong>{mmuBench.concurrentThreadTraps}</strong>
                </div>
              </div>
            )}

            {mpkBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  MPK/PKRU ({mpkBench.hardwareMpkActive ? 'HW PKRU' : 'mprotect fallback'}): Switch P99{' '}
                  <strong>{mpkBench.mpkSwitchP99Us} us</strong> vs mprotect{' '}
                  <strong>{mpkBench.mprotectP99Us} us</strong> · Bypasses: <strong>{mpkBench.securityBypasses}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(mpkBench.decision)}`}>
                  {mpkBench.decision}
                </span>
              </div>
            )}

            {kvPinnedBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  4KB Pinned KV Zeroization: User-Space P99 <strong>{kvPinnedBench.userSpaceFillP99Us} us</strong> vs
                  Kernel <strong>{kvPinnedBench.kernelRemapP99Us} us</strong> · Leaks:{' '}
                  <strong>{kvPinnedBench.residualNonZeroBytes} B</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(kvPinnedBench.decision)}`}>
                  {kvPinnedBench.decision}
                </span>
              </div>
            )}

            {mpkTenantBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Multi-Tenant MPK+LFENCE ({mpkTenantBench.tenantCount} tenants): P99{' '}
                  <strong>{mpkTenantBench.mpkLfenceP99Us} us</strong> · Cross-Tenant Breaches:{' '}
                  <strong>{mpkTenantBench.crossTenantBreaches}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(mpkTenantBench.decision)}`}>
                  {mpkTenantBench.decision}
                </span>
              </div>
            )}

            {shadowBench && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Shadow Fail-Closed Gate: Recall <strong>{shadowBench.adversarialCatchRatePct}%</strong> · False Positives{' '}
                  <strong>{shadowBench.benignFalsePositiveRatePct}%</strong> · P99 <strong>{shadowBench.p99OverheadUs} us</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(shadowBench.decision)}`}>
                  {shadowBench.decision}
                </span>
              </div>
            )}

            {landlockBench && (
              <div className="rounded-md border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Landlock Ephemeral Ring: P95 <strong>{landlockBench.ephemeralRingP95Ms} ms</strong> (&lt;50ms) ·
                  Bypasses <strong>{landlockBench.securityBypasses}</strong> · Forged Terminated{' '}
                  <strong>{landlockBench.forgedTokensTerminated}/{landlockBench.forgedTokensInjected}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(landlockBench.decision)}`}>
                  {landlockBench.decision}
                </span>
              </div>
            )}

            {pinnedVmaBench && (
              <div className="rounded-md border border-blue-200 bg-blue-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Pinned VMA Read-Only Policy: Latency <strong>-{pinnedVmaBench.latencyReductionPct}%</strong> · SIGSEGV Trap{' '}
                  <strong>{String(pinnedVmaBench.protReadSigsegvTrapped)}</strong> · Write Violations{' '}
                  <strong>{pinnedVmaBench.writeViolationsAllowed}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(pinnedVmaBench.decision)}`}>
                  {pinnedVmaBench.decision}
                </span>
              </div>
            )}

            {staticRingBench && (
              <div className="rounded-md border border-indigo-200 bg-indigo-50/70 p-2 font-mono text-[10px] tabular-nums flex items-center justify-between gap-2">
                <span>
                  Static Ring Atomic CAS ({staticRingBench.updatesExecuted.toLocaleString()} ops): P95{' '}
                  <strong>{staticRingBench.atomicCasP95Us} us</strong> ({staticRingBench.speedupFactor}x vs mprotect) ·
                  Hot-Path Syscalls <strong>{staticRingBench.hotPathSyscallCount}</strong>
                </span>
                <span className={`rounded border px-1.5 py-0.5 font-semibold ${decisionBadge(staticRingBench.decision)}`}>
                  {staticRingBench.decision}
                </span>
              </div>
            )}

            <div className="rounded-md border border-slate-200 bg-white p-3">
              <div className="font-semibold text-slate-900 mb-1.5">
                Protected 4 KiB Segments ({(mmuStatus?.segments ?? []).length})
              </div>
              <ul className="space-y-1 max-h-32 overflow-y-auto font-mono text-[10px]">
                {(mmuStatus?.segments ?? []).length === 0 ? (
                  <li className="text-slate-500">No MMU segments allocated yet.</li>
                ) : (
                  (mmuStatus?.segments ?? []).map((seg: any) => (
                    <li key={seg.segmentId} className="flex items-center justify-between gap-2 rounded border border-slate-200 bg-slate-50 px-2 py-1">
                      <span className="truncate">
                        <strong>{seg.label}</strong> ({seg.sizeBytes} B · {seg.protection})
                      </span>
                      <div className="flex gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`prot-${seg.segmentId}`, async () => {
                              const next = seg.protection === 'PROT_READ' ? 'PROT_NONE' : 'PROT_READ';
                              const out = await v3Api.protectMmuSegment(seg.segmentId, next);
                              setMmuStatus(out.summary);
                            })
                          }
                          className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-slate-700"
                        >
                          Toggle Mode
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void runAction(`flt-${seg.segmentId}`, async () => {
                              const out = await v3Api.testMmuFault(seg.segmentId);
                              setLastFaultResult(out.fault);
                              setMmuStatus(out.summary);
                            })
                          }
                          className="inline-flex items-center gap-0.5 rounded bg-red-600 px-1.5 py-0.5 text-white hover:bg-red-700"
                        >
                          <ShieldAlert className="h-2.5 w-2.5" />
                          Trigger SIGSEGV
                        </button>
                      </div>
                    </li>
                  ))
                )}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
