/**
 * Veklom ActiveCore — Live v3 API & CLI Explorer Panel
 * Lets users and AI agents run live GET /api/v3/* queries against the running
 * Express + SQLite control plane and copy exact CLI / curl invocations.
 */

import { useState, type FormEvent } from 'react';
import { Check, Copy, Play } from 'lucide-react';
import { v3Api, type ClientWorkspace, type RawGetInspection } from '../../api/v3Client';

interface V3ApiExplorerPanelProps {
  workspace: ClientWorkspace;
  activeBranchId: string;
}

export function V3ApiExplorerPanel({ workspace, activeBranchId }: V3ApiExplorerPanelProps) {
  const quickGets: { label: string; path: string; cli: string }[] = [
    { label: 'GET /health', path: '/health', cli: 'npx tsx cli/activecore.ts get health' },
    { label: 'GET /workspaces', path: '/workspaces', cli: 'npx tsx cli/activecore.ts get workspaces' },
    {
      label: 'GET /workspace',
      path: `/workspaces/${workspace.id}`,
      cli: `npx tsx cli/activecore.ts get workspace ${workspace.id}`,
    },
    {
      label: 'GET /branches',
      path: `/workspaces/${workspace.id}/branches`,
      cli: `npx tsx cli/activecore.ts get branches ${workspace.id}`,
    },
    {
      label: 'GET /billing',
      path: `/workspaces/${workspace.id}/billing`,
      cli: `npx tsx cli/activecore.ts get billing ${workspace.id}`,
    },
    {
      label: 'GET /audit-log',
      path: `/workspaces/${workspace.id}/audit-log?limit=15`,
      cli: `npx tsx cli/activecore.ts get audit-log ${workspace.id}`,
    },
    { label: 'GET /monitor', path: '/monitor', cli: 'npx tsx cli/activecore.ts get monitor' },
    { label: 'GET /manifest', path: `/workspaces/${workspace.id}/branches/${activeBranchId}/manifest`, cli: `npx tsx cli/activecore.ts get manifest ${workspace.id} ${activeBranchId}` },
    { label: 'GET /dialogs', path: '/agentproto/dialogs', cli: 'npx tsx cli/activecore.ts get dialogs' },
    { label: 'GET /delegations', path: '/agentproto/delegations', cli: 'npx tsx cli/activecore.ts get delegations' },
    { label: 'GET /multihop', path: '/agentproto/multihop', cli: 'npx tsx cli/activecore.ts get multihop' },
    { label: 'GET /dawn', path: '/dawn/discovery', cli: 'npx tsx cli/activecore.ts get dawn' },
    { label: 'GET /attestation', path: '/attestation/status', cli: 'npx tsx cli/activecore.ts get attestation' },
    { label: 'GET /transport', path: '/transport/status', cli: 'npx tsx cli/activecore.ts get transport' },
    { label: 'GET /mmu', path: '/mmu/status', cli: 'npx tsx cli/activecore.ts get mmu' },
    { label: 'GET /audit', path: '/fabric/audit', cli: 'npx tsx cli/activecore.ts get audit' },
    { label: 'GET /guardrails', path: '/guardrails', cli: 'npx tsx cli/activecore.ts get guardrails' },
    { label: 'GET /telemetry/pod', path: '/telemetry/pod', cli: 'npx tsx cli/activecore.ts get telemetry' },
    { label: 'GET /openapi.json', path: '/openapi.json', cli: 'npx tsx cli/activecore.ts get openapi' },
  ];

  const [pathInput, setPathInput] = useState(`/workspaces/${workspace.id}/branches/${activeBranchId}`);
  const [activeCli, setActiveCli] = useState(
    `npx tsx cli/activecore.ts get branch ${workspace.id} ${activeBranchId}`
  );
  const [inspection, setInspection] = useState<RawGetInspection | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  async function runGet(path: string, cliCmd?: string) {
    setLoading(true);
    setPathInput(path);
    if (cliCmd) setActiveCli(cliCmd);
    try {
      const res = await v3Api.rawGet(path);
      setInspection(res);
    } catch (err) {
      setInspection({
        path: `/api/v3${path.startsWith('/') ? path : `/${path}`}`,
        status: 0,
        latencyMs: 0,
        requestId: null,
        etag: null,
        body: { error: err instanceof Error ? err.message : String(err) },
      });
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!pathInput.trim()) return;
    runGet(pathInput.trim());
  }

  function copy(key: string, value: string) {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  }

  const curlCmd = `curl -sS "http://localhost:3000/api/v3${pathInput.startsWith('/') ? pathInput : `/${pathInput}`}"`;

  return (
    <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
      <div className="md:col-span-5 space-y-2">
        <div className="text-[11px] font-semibold text-slate-800">Live v3 Control Plane GET Endpoints</div>
        <div className="flex flex-wrap gap-1">
          {quickGets.map((item) => (
            <button
              key={item.label}
              type="button"
              onClick={() => runGet(item.path, item.cli)}
              className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[10px] font-medium text-slate-800 hover:border-blue-600 hover:text-blue-700"
            >
              {item.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="flex gap-1.5">
          <label htmlFor="v3-get-path" className="sr-only">
            API v3 GET Path
          </label>
          <span className="inline-flex items-center rounded-l border border-r-0 border-slate-300 bg-slate-100 px-2 font-mono text-[10px] text-slate-600">
            GET /api/v3
          </span>
          <input
            id="v3-get-path"
            type="text"
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            className="min-w-0 flex-1 rounded-r border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-1 rounded bg-blue-600 px-2.5 py-1 font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            <Play className="h-3 w-3" aria-hidden="true" />
            Send
          </button>
        </form>

        <div className="flex flex-wrap gap-1.5 pt-0.5">
          <button
            type="button"
            onClick={() => copy('cli', activeCli)}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[10px] text-slate-700 hover:bg-slate-50"
          >
            {copiedKey === 'cli' ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
            {copiedKey === 'cli' ? 'CLI Copied' : 'Copy activecore CLI'}
          </button>
          <button
            type="button"
            onClick={() => copy('curl', curlCmd)}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[10px] text-slate-700 hover:bg-slate-50"
          >
            {copiedKey === 'curl' ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
            {copiedKey === 'curl' ? 'cURL Copied' : 'Copy cURL'}
          </button>
        </div>
      </div>

      <div className="md:col-span-7 rounded-md bg-slate-950 p-3 font-mono text-[10px] text-slate-100">
        {inspection ? (
          <>
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-slate-400">
              <span>
                <strong className={inspection.status >= 200 && inspection.status < 300 ? 'text-emerald-400' : 'text-red-400'}>
                  HTTP {inspection.status}
                </strong>{' '}
                · {inspection.path} · {inspection.latencyMs} ms
              </span>
              <span className="truncate">
                {inspection.requestId ? `id=${inspection.requestId.slice(0, 14)}` : ''}
                {inspection.etag ? ` · ${inspection.etag}` : ''}
              </span>
            </div>
            <pre className="max-h-36 overflow-y-auto leading-relaxed text-emerald-300">
              {JSON.stringify(inspection.body, null, 2)}
            </pre>
          </>
        ) : (
          <div className="space-y-1.5 text-slate-400">
            <div className="font-semibold text-white">Live v3 Control Plane Inspector</div>
            <p>
              Select any <code className="text-blue-300">GET /api/v3/*</code> endpoint to query your live persistent
              SQLite workspace, branches, billing ledger, audit log, or OpenAPI 3.1 contract.
            </p>
            <div className="rounded bg-slate-900 px-2 py-1 text-emerald-300 truncate">{activeCli}</div>
          </div>
        )}
      </div>
    </div>
  );
}
