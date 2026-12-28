#!/usr/bin/env -S npx tsx
/**
 * Veklom ActiveCore Enterprise CLI (`activecore`)
 *
 * Executes real HTTP requests against the live /api/v3 control plane covering
 * the complete lifecycle including explicit `get` commands, workspace init/claim,
 * isolated on-disk SQLite CoW branching, manual snapshots, binary rollbacks,
 * real SQL execution, real Python 3.11 execution, Dockerfile/K8s OCI bundles,
 * MCP JSON-RPC 2.0 calls, enforceable runtime guardrails, BYOC egress allowlist,
 * and client billing/payments.
 */

import fs from 'node:fs';
import path from 'node:path';

interface ParsedCli {
  positionals: string[];
  flags: Record<string, string | boolean>;
}

const BOOLEAN_FLAGS = new Set(['json', 'use-credits', 'help']);

function parseArgs(argv: string[]): ParsedCli {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx > 2) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (!BOOLEAN_FLAGS.has(key) && next && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function parseOptionalBool(val: string | boolean | undefined): boolean | undefined {
  if (typeof val === 'boolean') return val;
  if (val === 'true' || val === '1') return true;
  if (val === 'false' || val === '0') return false;
  return undefined;
}

function printHelp(): void {
  console.log(`Veklom ActiveCore CLI (v3.0.0)

Global Flags:
  --url <baseUrl>             API base URL (default: $ACTIVECORE_API_URL or http://localhost:3000/api/v3)
  --token <bearerToken>       Optional Bearer API token (or $ACTIVECORE_API_KEY)
  --idempotency-key <key>     Idempotency-Key header for safe POST retries
  --json                      Print raw JSON response

GET Command Family:
  get health                  Live server health, SQLite WAL status, OS runtime
  get openapi                 OpenAPI 3.1.0 specification
  get workspaces              List workspaces (--region, --plan, --q)
  get workspace <wsId>        Fetch workspace details
  get branches <wsId>         List isolated SQLite branches
  get branch <wsId> <brId>    Fetch branch file metadata, tables, triggers, snapshots
  get billing <wsId>          Fetch plan, credits, balance, cards, and invoices
  get invoices <wsId>         List workspace invoices & receipts
  get monitor                 Live memory RSS (>50% RAM) & CPU frequency / AVX-512 monitor
  get guardrails              Fetch active enforceable runtime guardrails
  get telemetry               Live Linux host CPU/RAM/disk & execution latency snapshot
  get audit-log <wsId>        Persisted audit event log
  get allowlist <wsId>        Egress proxy allowlist
  get mcp-tools               Registered MCP agent tools
  get manifest <wsId> <brId>  Ed25519-signed UnifiedBranchManifest (4th ABI)
  get dialogs                 Active agentproto CoW dialogs & guards
  get delegations             Attenuated JWT delegations & atomic spend ledger
  get multihop                Multi-hop delegation tree & speculative checkpoints
  get dawn                    Unicast mTLS VPC peer discovery status
  get attestation             WIMSE/RATS Merkle telemetry attestation & hardware probe
  get transport               HTTP/2 multiplexed binary transport & 112B codec status
  get mmu                     Hardware MMU (mprotect/SIGSEGV) 4KB segments & status
  get audit                   True-SM & Multiplier TCO audit + live host GPU probe
  get switchboard             Canadian Private Vault, CR0-CR4 registers, Cloud Burst & x402
  get ism-profiles            Loaded OSCAL ASD ISM SECRET (1,141) & TOP SECRET (1,150) profiles
  get pki-ye1                 Inspect bundled X.509 certificate certs/ye1.der & PQC readiness
  get windows-net             Windows Network Profile, IPv4/IPv6 & Encrypted DoH posture
  get pod-pnl                 Reference 3-Layer Pod P&L & Unit Gross Margin Sensitivity
  get shadow-ai               Shadow AI & approved AI tools inventory

Lifecycle Commands:
  init [--region <r>] [--name <n>]
  claim <wsId> --email <email>
  workspace create <name> [--region <r>] [--plan <p>]
  workspace delete <wsId>
  branch create <wsId> <name> [--parent <id>] [--gpu <profile>] [--engines <csv>]
  branch snapshot <wsId> <brId> [--label "<text>"]
  branch rollback <wsId> <brId> [--checkpoint <chkId>]
  branch promote <wsId> <brId>
  branch hibernate <wsId> <brId>
  branch resume <wsId> <brId>
  branch wipe <wsId> <brId>   Zero-residue XO-10 ephemeral wipe (zero-fill + crypto-shred + clflush)
  branch delete <wsId> <brId>
  fabric placement --ai <flops/B> [--div <pct>] [--bytes <n>] [--op "<name>"]
  fabric scrub-bench [--bytes <n>] [--iters <n>]
  sql <wsId> <brId> "<SQL>"
  fn run <wsId> <brId> [--code "<python>" | --file <script.py> | --preset <id>]
  oci compile <wsId> <brId> [--code "<python>" | --file <script.py>] [--fn <name>]
  mcp call <tool> --workspace <wsId> [--branch <brId>] [--name <branchName>] [--query "<sql>"] [--code "<py>"]
  monitor config [--rss-cap <pct>] [--warn-drop <pct>] [--crit-drop <pct>] [--baseline-mhz <mhz>]
  monitor clear-alerts
  guardrails set [--sql-timeout <ms>] [--python-timeout <ms>] [--max-rows <n>] [--max-output-kb <n>] [--max-branches <n>] [--auto-hibernate <sec>] [--read-only true|false] [--spend-cap true|false]
  billing subscribe <wsId> --plan free-claimable|pro-scale|enterprise-byoc
  billing add-card <wsId> --name "<holder>" --brand Visa --last4 4242 --exp 12/2029
  billing topup <wsId> --amount <usd>
  billing checkout <wsId> --amount <usd>
  billing pay <wsId> [--invoice <invId>] [--use-credits]
  byoc allowlist add|remove <wsId> <domain>
  switchboard mode <local_sovereign|cloud_burst|hybrid_split> [--freeze true|false]
  switchboard bucket-b [--amount <usd>] [--pass true|false]
  x402 settle --network <base|solana|polygon|algorand> --amount <usd> [--payer <addr>]
  ai assess --task "<text>" [--data public|internal|pii_financial|classified_secret]
  ai scan-injection --text "<text>"`);
}

async function apiRequest(
  baseUrl: string,
  method: string,
  endpoint: string,
  options: {
    body?: unknown;
    token?: string;
    idempotencyKey?: string;
  } = {}
): Promise<{ status: number; requestId: string | null; etag: string | null; payload: unknown }> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Actor': 'activecore-cli',
  };
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.idempotencyKey) {
    headers['Idempotency-Key'] = options.idempotencyKey;
  }

  const res = await fetch(`${baseUrl.replace(/\/$/, '')}${endpoint}`, {
    method,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const text = await res.text();
  let payload: unknown = text;
  try {
    payload = JSON.parse(text);
  } catch {
    // non-JSON fallback
  }

  return {
    status: res.status,
    requestId: res.headers.get('x-request-id'),
    etag: res.headers.get('etag'),
    payload,
  };
}

function outputResult(
  res: { status: number; requestId: string | null; etag: string | null; payload: unknown },
  asJson: boolean
): void {
  if (asJson) {
    console.log(JSON.stringify(res.payload, null, 2));
  } else {
    const meta = [`HTTP ${res.status}`, res.requestId ? `req=${res.requestId}` : '', res.etag ? `etag=${res.etag}` : '']
      .filter(Boolean)
      .join(' | ');
    console.log(meta);
    console.log(JSON.stringify(res.payload, null, 2));
  }
  if (res.status >= 400) {
    process.exitCode = 1;
  }
}

function readCodeFlag(flags: Record<string, string | boolean>): string | undefined {
  if (typeof flags.code === 'string' && flags.code.trim()) {
    return flags.code;
  }
  if (typeof flags.file === 'string' && flags.file.trim()) {
    const resolved = path.resolve(flags.file);
    return fs.readFileSync(resolved, 'utf8');
  }
  return undefined;
}

async function main(): Promise<void> {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  if (positionals.length === 0 || flags.help || positionals[0] === 'help') {
    printHelp();
    return;
  }

  const baseUrl =
    (typeof flags.url === 'string' ? flags.url : process.env.ACTIVECORE_API_URL) ||
    'http://localhost:3000/api/v3';
  const token =
    typeof flags.token === 'string' ? flags.token : process.env.ACTIVECORE_API_KEY || undefined;
  const idempotencyKey =
    typeof flags['idempotency-key'] === 'string' ? flags['idempotency-key'] : undefined;
  const asJson = Boolean(flags.json);

  const [cmd, sub, a1, a2] = positionals;

  // ==================== GET FAMILY ====================
  if (cmd === 'get') {
    if (!sub) {
      console.error('Usage: activecore get <health|openapi|workspaces|workspace|branches|branch|billing|invoices|guardrails|telemetry|audit-log|allowlist|mcp-tools>');
      process.exitCode = 1;
      return;
    }

    switch (sub) {
      case 'health':
        return outputResult(await apiRequest(baseUrl, 'GET', '/health', { token }), asJson);
      case 'openapi':
        return outputResult(await apiRequest(baseUrl, 'GET', '/openapi.json', { token }), asJson);
      case 'workspaces': {
        const qs = new URLSearchParams();
        if (typeof flags.region === 'string') qs.set('region', flags.region);
        if (typeof flags.plan === 'string') qs.set('planTier', flags.plan);
        if (typeof flags.q === 'string') qs.set('q', flags.q);
        const q = qs.toString() ? `?${qs.toString()}` : '';
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces${q}`, { token }), asJson);
      }
      case 'workspace':
        if (!a1) throw new Error('workspaceId required: activecore get workspace <wsId>');
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}`, { token }), asJson);
      case 'branches':
        if (!a1) throw new Error('workspaceId required: activecore get branches <wsId>');
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/branches`, { token }), asJson);
      case 'branch':
        if (!a1 || !a2) throw new Error('Usage: activecore get branch <wsId> <branchId>');
        return outputResult(
          await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}`, { token }),
          asJson
        );
      case 'billing':
        if (!a1) throw new Error('workspaceId required: activecore get billing <wsId>');
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/billing`, { token }), asJson);
      case 'invoices':
        if (!a1) throw new Error('workspaceId required: activecore get invoices <wsId>');
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/billing/invoices`, { token }), asJson);
      case 'monitor':
        return outputResult(await apiRequest(baseUrl, 'GET', '/monitor', { token }), asJson);
      case 'guardrails':
        return outputResult(await apiRequest(baseUrl, 'GET', '/guardrails', { token }), asJson);
      case 'telemetry':
        return outputResult(await apiRequest(baseUrl, 'GET', '/telemetry/pod', { token }), asJson);
      case 'audit-log':
        if (!a1) throw new Error('workspaceId required: activecore get audit-log <wsId>');
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/audit-log`, { token }), asJson);
      case 'allowlist':
        if (!a1) throw new Error('workspaceId required: activecore get allowlist <wsId>');
        return outputResult(await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/egress-allowlist`, { token }), asJson);
      case 'mcp-tools':
        return outputResult(await apiRequest(baseUrl, 'GET', '/mcp/tools', { token }), asJson);
      case 'manifest':
        if (!a1 || !a2) throw new Error('Usage: activecore get manifest <wsId> <branchId>');
        return outputResult(
          await apiRequest(baseUrl, 'GET', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/manifest`, { token }),
          asJson
        );
      case 'dialogs':
        return outputResult(await apiRequest(baseUrl, 'GET', '/agentproto/dialogs', { token }), asJson);
      case 'delegations':
        return outputResult(await apiRequest(baseUrl, 'GET', '/agentproto/delegations', { token }), asJson);
      case 'multihop':
        return outputResult(await apiRequest(baseUrl, 'GET', '/agentproto/multihop', { token }), asJson);
      case 'dawn':
        return outputResult(await apiRequest(baseUrl, 'GET', '/dawn/discovery', { token }), asJson);
      case 'attestation':
        return outputResult(await apiRequest(baseUrl, 'GET', '/attestation/status', { token }), asJson);
      case 'transport':
        return outputResult(await apiRequest(baseUrl, 'GET', '/transport/status', { token }), asJson);
      case 'mmu':
        return outputResult(await apiRequest(baseUrl, 'GET', '/mmu/status', { token }), asJson);
      case 'audit':
        return outputResult(await apiRequest(baseUrl, 'GET', '/fabric/audit', { token }), asJson);
      case 'switchboard':
        return outputResult(await apiRequest(baseUrl, 'GET', '/switchboard/overview', { token }), asJson);
      case 'ism-profiles':
        return outputResult(await apiRequest(baseUrl, 'GET', '/compliance/ism-profiles', { token }), asJson);
      case 'pki-ye1':
        return outputResult(await apiRequest(baseUrl, 'GET', '/compliance/pki/ye1', { token }), asJson);
      case 'windows-net':
        return outputResult(await apiRequest(baseUrl, 'GET', '/network/windows-posture', { token }), asJson);
      case 'pod-pnl':
        return outputResult(await apiRequest(baseUrl, 'GET', '/economics/pod-pnl', { token }), asJson);
      case 'shadow-ai':
        return outputResult(await apiRequest(baseUrl, 'GET', '/ai-security/shadow-tools', { token }), asJson);
      default:
        throw new Error(`Unknown GET resource "${sub}". Run "activecore --help".`);
    }
  }

  // ==================== INIT & CLAIM ====================
  if (cmd === 'init') {
    const body: Record<string, unknown> = {};
    if (typeof flags.region === 'string') body.region = flags.region;
    if (typeof flags.name === 'string') body.name = flags.name;
    return outputResult(
      await apiRequest(baseUrl, 'POST', '/workspaces/init', { body, token, idempotencyKey }),
      asJson
    );
  }

  if (cmd === 'claim') {
    if (!sub || typeof flags.email !== 'string') {
      throw new Error('Usage: activecore claim <wsId> --email you@company.com');
    }
    return outputResult(
      await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(sub)}/claim`, {
        body: { email: flags.email },
        token,
        idempotencyKey,
      }),
      asJson
    );
  }

  // ==================== WORKSPACE ====================
  if (cmd === 'workspace') {
    if (sub === 'create') {
      if (!a1) throw new Error('Usage: activecore workspace create <name> [--region us-east-1]');
      return outputResult(
        await apiRequest(baseUrl, 'POST', '/workspaces', {
          body: {
            name: a1,
            region: typeof flags.region === 'string' ? flags.region : 'us-east-1',
            planTier: typeof flags.plan === 'string' ? flags.plan : 'free-claimable',
          },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'delete') {
      if (!a1) throw new Error('Usage: activecore workspace delete <wsId>');
      return outputResult(
        await apiRequest(baseUrl, 'DELETE', `/workspaces/${encodeURIComponent(a1)}`, { token }),
        asJson
      );
    }
    throw new Error('Usage: activecore workspace <create|delete> ...');
  }

  // ==================== BRANCH ====================
  if (cmd === 'branch') {
    if (!a1 || !a2) {
      throw new Error('Usage: activecore branch <create|snapshot|rollback|promote|hibernate|resume|delete> <wsId> <branchIdOrName>');
    }
    if (sub === 'create') {
      const engines =
        typeof flags.engines === 'string'
          ? flags.engines.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/branches`, {
          body: {
            name: a2,
            parentBranchId: typeof flags.parent === 'string' ? flags.parent : undefined,
            gpuProfile: typeof flags.gpu === 'string' ? flags.gpu : undefined,
            isolation: typeof flags.isolation === 'string' ? flags.isolation : undefined,
            engines,
          },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'snapshot') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/snapshots`, {
          body: typeof flags.label === 'string' ? { label: flags.label } : {},
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'rollback') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/rollback`, {
          body: typeof flags.checkpoint === 'string' ? { checkpointId: flags.checkpoint } : {},
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'promote' || sub === 'hibernate' || sub === 'resume') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/${sub}`, {
          body: {},
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'wipe') {
      return outputResult(
        await apiRequest(
          baseUrl,
          'POST',
          `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/ephemeral-wipe`,
          { body: { force: true }, token, idempotencyKey }
        ),
        asJson
      );
    }
    if (sub === 'delete') {
      return outputResult(
        await apiRequest(baseUrl, 'DELETE', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}`, { token }),
        asJson
      );
    }
    throw new Error(`Unknown branch action "${sub}".`);
  }

  // ==================== FABRIC ROOFLINE & CACHE-SCRUB ====================
  if (cmd === 'fabric') {
    if (sub === 'placement') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', '/fabric/placement-explain', {
          body: {
            operatorName: typeof flags.op === 'string' ? flags.op : 'cli_operator',
            arithmeticIntensityFlopsPerByte: typeof flags.ai === 'string' ? Number(flags.ai) : 8.5,
            branchDivergencePct: typeof flags.div === 'string' ? Number(flags.div) : 4,
            payloadBytes: typeof flags.bytes === 'string' ? Number(flags.bytes) : 262144,
          },
          token,
        }),
        asJson
      );
    }
    if (sub === 'scrub-bench') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', '/fabric/cache-scrub-benchmark', {
          body: {
            bufferBytes: typeof flags.bytes === 'string' ? Number(flags.bytes) : 1048576,
            iterations: typeof flags.iters === 'string' ? Number(flags.iters) : 30,
          },
          token,
        }),
        asJson
      );
    }
    throw new Error('Usage: activecore fabric <placement|scrub-bench> ...');
  }

  // ==================== REAL SQL / PYTHON 3.11 / PORTABLE OCI ====================
  if (cmd === 'sql') {
    if (!sub || !a1 || !a2) throw new Error('Usage: activecore sql <wsId> <branchId> "<SQL>"');
    return outputResult(
      await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(sub)}/branches/${encodeURIComponent(a1)}/sql`, {
        body: { query: a2 },
        token,
        idempotencyKey,
      }),
      asJson
    );
  }

  if (cmd === 'fn' && sub === 'run') {
    if (!a1 || !a2) {
      throw new Error('Usage: activecore fn run <wsId> <branchId> [--code "<py>" | --file <path> | --preset <id>]');
    }
    const code = readCodeFlag(flags);
    const body: Record<string, unknown> = {};
    if (code) body.code = code;
    else if (typeof flags.preset === 'string') body.presetId = flags.preset;
    return outputResult(
      await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/functions/run`, {
        body,
        token,
        idempotencyKey,
      }),
      asJson
    );
  }

  if (cmd === 'oci' && sub === 'compile') {
    if (!a1 || !a2) {
      throw new Error('Usage: activecore oci compile <wsId> <branchId> [--code "<py>" | --file <path>] [--fn <name>]');
    }
    const code = readCodeFlag(flags);
    const body: Record<string, unknown> = {};
    if (code) body.code = code;
    if (typeof flags.fn === 'string') body.fnName = flags.fn;
    return outputResult(
      await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/branches/${encodeURIComponent(a2)}/oci/compile`, {
        body,
        token,
        idempotencyKey,
      }),
      asJson
    );
  }

  // ==================== MCP ====================
  if (cmd === 'mcp' && sub === 'call') {
    if (!a1 || typeof flags.workspace !== 'string') {
      throw new Error('Usage: activecore mcp call <tool> --workspace <wsId> [--branch <brId>]');
    }
    const args: Record<string, unknown> = { workspaceId: flags.workspace };
    if (typeof flags.branch === 'string') args.branchId = flags.branch;
    if (typeof flags.name === 'string') args.name = flags.name;
    if (typeof flags.query === 'string') args.query = flags.query;
    const code = readCodeFlag(flags);
    if (code) args.code = code;
    return outputResult(
      await apiRequest(baseUrl, 'POST', '/mcp', {
        body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: a1, arguments: args } },
        token,
      }),
      asJson
    );
  }

  // ==================== FABRIC MONITOR ====================
  if (cmd === 'monitor') {
    if (sub === 'config') {
      const patch: Record<string, unknown> = {};
      if (typeof flags['rss-cap'] === 'string') patch.rssThresholdPct = Number(flags['rss-cap']);
      if (typeof flags['warn-drop'] === 'string') patch.downclockWarnPct = Number(flags['warn-drop']);
      if (typeof flags['crit-drop'] === 'string') patch.downclockCriticalPct = Number(flags['crit-drop']);
      if (typeof flags['baseline-mhz'] === 'string') {
        patch.baselineFreqMHzOverride = flags['baseline-mhz'] === 'auto' ? null : Number(flags['baseline-mhz']);
      }
      return outputResult(await apiRequest(baseUrl, 'PATCH', '/monitor/config', { body: patch, token }), asJson);
    }
    if (sub === 'clear-alerts') {
      return outputResult(await apiRequest(baseUrl, 'DELETE', '/monitor/alerts', { token }), asJson);
    }
    throw new Error('Usage: activecore monitor <config|clear-alerts> ...');
  }

  // ==================== ENFORCEABLE RUNTIME GUARDRAILS ====================
  if (cmd === 'guardrails' && sub === 'set') {
    const patch: Record<string, unknown> = {};
    if (typeof flags['sql-timeout'] === 'string') patch.sqlTimeoutMs = Number(flags['sql-timeout']);
    if (typeof flags['python-timeout'] === 'string') patch.pythonTimeoutMs = Number(flags['python-timeout']);
    if (typeof flags['max-rows'] === 'string') patch.maxResultRows = Number(flags['max-rows']);
    if (typeof flags['max-output-kb'] === 'string') patch.maxOutputKB = Number(flags['max-output-kb']);
    if (typeof flags['max-branches'] === 'string') patch.maxBranchesPerWorkspace = Number(flags['max-branches']);
    if (typeof flags['auto-hibernate'] === 'string') patch.autoHibernateSec = Number(flags['auto-hibernate']);
    const ro = parseOptionalBool(flags['read-only']);
    if (ro !== undefined) patch.readOnlyMode = ro;
    const sc = parseOptionalBool(flags['spend-cap']);
    if (sc !== undefined) patch.enforceSpendCap = sc;
    return outputResult(await apiRequest(baseUrl, 'PATCH', '/guardrails', { body: patch, token }), asJson);
  }

  // ==================== BILLING & PAYMENTS ====================
  if (cmd === 'billing') {
    if (sub === 'subscribe') {
      if (!a1 || typeof flags.plan !== 'string') {
        throw new Error('Usage: activecore billing subscribe <wsId> --plan pro-scale');
      }
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/billing/subscribe`, {
          body: { planTier: flags.plan },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'add-card') {
      if (!a1 || typeof flags.name !== 'string' || typeof flags.last4 !== 'string') {
        throw new Error('Usage: activecore billing add-card <wsId> --name "Alex Rivera" --brand Visa --last4 4242 --exp 12/2029');
      }
      const [mStr, yStr] = (typeof flags.exp === 'string' ? flags.exp : '12/2029').split('/');
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/billing/payment-methods`, {
          body: {
            cardholderName: flags.name,
            brand: typeof flags.brand === 'string' ? flags.brand : 'Visa',
            last4: flags.last4,
            expMonth: Number(mStr) || 12,
            expYear: Number(yStr) || 2029,
          },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'topup') {
      if (!a1 || typeof flags.amount !== 'string') {
        throw new Error('Usage: activecore billing topup <wsId> --amount 100');
      }
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/billing/topup`, {
          body: { amountUsd: Number(flags.amount) },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'checkout') {
      if (!a1 || typeof flags.amount !== 'string') {
        throw new Error('Usage: activecore billing checkout <wsId> --amount 50');
      }
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/billing/checkout`, {
          body: { amountUsd: Number(flags.amount) },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (sub === 'pay') {
      if (!a1) throw new Error('Usage: activecore billing pay <wsId> [--invoice <invId>] [--use-credits]');
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(a1)}/billing/pay`, {
          body: {
            invoiceId: typeof flags.invoice === 'string' ? flags.invoice : undefined,
            useCredits: Boolean(flags['use-credits']),
          },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    throw new Error('Usage: activecore billing <subscribe|add-card|topup|checkout|pay> ...');
  }

  // ==================== BYOC ALLOWLIST ====================
  if (cmd === 'byoc' && sub === 'allowlist') {
    const action = a1;
    const wsId = a2;
    const domain = positionals[4];
    if (!wsId || !domain) throw new Error('Usage: activecore byoc allowlist <add|remove> <wsId> <domain>');
    if (action === 'add') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', `/workspaces/${encodeURIComponent(wsId)}/egress-allowlist`, {
          body: { domain },
          token,
          idempotencyKey,
        }),
        asJson
      );
    }
    if (action === 'remove') {
      return outputResult(
        await apiRequest(
          baseUrl,
          'DELETE',
          `/workspaces/${encodeURIComponent(wsId)}/egress-allowlist/${encodeURIComponent(domain)}`,
          { token }
        ),
        asJson
      );
    }
  }

  // ==================== SOVEREIGN SWITCHBOARD, x402 & AI SECURITY ====================
  if (cmd === 'switchboard') {
    if (sub === 'mode') {
      const mode = a1 || 'hybrid_split';
      return outputResult(
        await apiRequest(baseUrl, 'PATCH', '/switchboard/mode', {
          body: {
            mode,
            vaultFrozen: parseOptionalBool(flags.freeze),
          },
          token,
        }),
        asJson
      );
    }
    if (sub === 'bucket-b') {
      const pass = parseOptionalBool(flags.pass) ?? true;
      return outputResult(
        await apiRequest(baseUrl, 'POST', '/switchboard/bucket-b/evaluate', {
          body: {
            amountUsdc: typeof flags.amount === 'string' ? Number(flags.amount) : 1.5,
            verifierPassed: pass,
            hardwareKeyApproved: pass,
          },
          token,
        }),
        asJson
      );
    }
  }

  if (cmd === 'x402' && sub === 'settle') {
    return outputResult(
      await apiRequest(baseUrl, 'POST', '/x402/settle', {
        body: {
          network: typeof flags.network === 'string' ? flags.network : 'base',
          amountUsdc: typeof flags.amount === 'string' ? Number(flags.amount) : 0.05,
          payer: typeof flags.payer === 'string' ? flags.payer : '0xCliAgentWallet',
        },
        token,
      }),
      asJson
    );
  }

  if (cmd === 'ai') {
    if (sub === 'assess') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', '/ai-security/assess-risk', {
          body: {
            taskSummary: typeof flags.task === 'string' ? flags.task : 'Workspace AI task',
            dataSensitivity: typeof flags.data === 'string' ? flags.data : 'internal',
            authorityScope: typeof flags.authority === 'string' ? flags.authority : 'branch_write',
            autonomyLevel: typeof flags.autonomy === 'string' ? flags.autonomy : 'generating',
            consequenceSeverity: typeof flags.consequence === 'string' ? flags.consequence : 'moderate',
          },
          token,
        }),
        asJson
      );
    }
    if (sub === 'scan-injection') {
      return outputResult(
        await apiRequest(baseUrl, 'POST', '/ai-security/scan-injection', {
          body: { content: typeof flags.text === 'string' ? flags.text : '' },
          token,
        }),
        asJson
      );
    }
  }

  throw new Error(`Unknown command "${positionals.join(' ')}". Run "activecore --help".`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
