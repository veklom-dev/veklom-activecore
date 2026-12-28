/**
 * Veklom ActiveCore — Real Python 3.11 Sandbox Runner & Portable OCI/K8s Builder
 *
 * Executes actual user-authored Python code in an isolated python3 child process
 * (shell: false, -I isolated mode, stripped environment without host secrets,
 * hard timeout enforcement, output size caps) with a real `active` Python SDK
 * wired directly to the selected branch's SQLite database.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import type { RuntimeGuardrailPolicy } from './branchEngine.ts';

export interface PythonExecutionResult {
  fnName: string;
  pythonVersion: string;
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  outputTruncated: boolean;
  returnValue: unknown;
  durationMs: number;
  dbMutated: boolean;
}

export interface PortableOciBundle {
  fnName: string;
  imageRef: string;
  sourceSha256: string;
  dockerfile: string;
  k8sManifest: string;
}

export const CLIENT_PYTHON_TEMPLATES: {
  id: string;
  label: string;
  fnName: string;
  code: string;
}[] = [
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
    code: `import math
import active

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

const ACTIVE_SDK_PY = `
import json
import os
import re
import sqlite3

workspace_id = os.environ.get("ACTIVECORE_WORKSPACE_ID", "")
branch_name = os.environ.get("ACTIVECORE_BRANCH_NAME", "")
db_path = os.environ.get("ACTIVECORE_BRANCH_DB", "")
read_only = os.environ.get("ACTIVECORE_READ_ONLY", "0") == "1"
max_rows = int(os.environ.get("ACTIVECORE_MAX_ROWS", "500"))
egress_allowlist = json.loads(os.environ.get("ACTIVECORE_EGRESS_ALLOWLIST", "[]"))

_REGISTERED_FNS = []
_MUTATED = False
_MUTATING_RE = re.compile(r"^\\s*(INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|VACUUM|REINDEX)", re.I)
_BLOCKED_RE = re.compile(r"\\b(ATTACH\\s+DATABASE|DETACH\\s+DATABASE|LOAD_EXTENSION)\\b", re.I)

def fn(state="branch", accelerator="auto", **kwargs):
    def decorator(func):
        _REGISTERED_FNS.append(func)
        return func
    return decorator

def sql(query, params=()):
    global _MUTATED
    q = query.strip()
    if _BLOCKED_RE.search(q):
        raise RuntimeError("ATTACH DATABASE and LOAD_EXTENSION are disabled.")
    if read_only and _MUTATING_RE.match(q):
        raise RuntimeError("Read-Only SQL Lock is enabled in Guardrails.")
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(q, params)
        if cur.description is not None:
            rows = [dict(r) for r in cur.fetchmany(max_rows)]
            conn.commit()
            return rows
        conn.commit()
        _MUTATED = True
        return {"rows_affected": cur.rowcount}
    finally:
        conn.close()

def tables():
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        out = []
        for (name,) in cur.fetchall():
            cnt = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            out.append({"name": name, "rowCount": cnt})
        return out
    finally:
        conn.close()
`;

const RUNNER_HARNESS_PY = `
import json
import os
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import active

RESULT_MARKER = "__ACTIVECORE_RESULT_JSON__"

def main():
    user_file = sys.argv[1]
    with open(user_file, "r", encoding="utf-8") as f:
        code = f.read()

    ns = {"__name__": "__main__", "active": active}
    exec(compile(code, "user_fn.py", "exec"), ns)

    ret = None
    fn_name = "script"
    if active._REGISTERED_FNS:
        target = active._REGISTERED_FNS[-1]
        fn_name = getattr(target, "__name__", "active_fn")
        ret = target()

    payload = {
        "fnName": fn_name,
        "returnValue": ret,
        "dbMutated": bool(active._MUTATED),
        "pythonVersion": sys.version.split()[0],
    }
    sys.stdout.flush()
    print("\\n" + RESULT_MARKER + json.dumps(payload, default=str))

if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
`;

function resolvePythonExecutable(): { bin: string; prefixArgs: string[] } {
  if (process.env.ACTIVECORE_PYTHON_BIN) {
    return { bin: process.env.ACTIVECORE_PYTHON_BIN, prefixArgs: [] };
  }
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    const candidates = [
      path.join(localAppData, 'Programs', 'Python', 'Python312', 'python.exe'),
      path.join(localAppData, 'Programs', 'Python', 'Python313', 'python.exe'),
      path.join(localAppData, 'Programs', 'Python', 'Python311', 'python.exe'),
      'C:\\Python312\\python.exe',
      'C:\\Python311\\python.exe',
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        return { bin: candidate, prefixArgs: [] };
      }
    }
    return { bin: 'python', prefixArgs: [] };
  }
  const linuxBin = fs.existsSync('/usr/bin/python3') ? '/usr/bin/python3' : 'python3';
  return { bin: linuxBin, prefixArgs: [] };
}

export async function executeRealPython(params: {
  sandboxBaseDir: string;
  workspaceId: string;
  branchName: string;
  branchDbPath: string;
  egressAllowlist: string[];
  code: string;
  policy: RuntimeGuardrailPolicy;
  onSpawn?: (child: ChildProcess) => void;
}): Promise<PythonExecutionResult> {
  const { sandboxBaseDir, workspaceId, branchName, branchDbPath, egressAllowlist, code, policy, onSpawn } = params;

  if (!code.trim()) {
    throw new Error('Python source code cannot be empty.');
  }
  if (code.length > 32_000) {
    throw new Error('Python code exceeds 32 KB safety limit.');
  }

  const runId = crypto.randomBytes(6).toString('hex');
  const runDir = path.resolve(sandboxBaseDir, `run-${runId}`);
  if (!runDir.startsWith(path.resolve(sandboxBaseDir) + path.sep)) {
    throw new Error('Sandbox directory confinement error.');
  }
  fs.mkdirSync(runDir, { recursive: true });

  const sdkPath = path.join(runDir, 'active.py');
  const harnessPath = path.join(runDir, '_runner.py');
  const userPath = path.join(runDir, 'user_fn.py');

  fs.writeFileSync(sdkPath, ACTIVE_SDK_PY, 'utf8');
  fs.writeFileSync(harnessPath, RUNNER_HARNESS_PY, 'utf8');
  fs.writeFileSync(userPath, code, 'utf8');

  const timeoutMs = Math.max(250, Math.min(15_000, policy.pythonTimeoutMs));
  const maxBytes = Math.max(8, Math.min(256, policy.maxOutputKB)) * 1024;
  const t0 = performance.now();
  const pyExec = resolvePythonExecutable();
  try {
    return await new Promise<PythonExecutionResult>((resolve) => {
      // Strictly sanitized environment — zero server secrets passed to child process
      const sanitizedEnv: Record<string, string> = {
        PATH: process.platform === 'win32' ? (process.env.PATH ?? '') : '/usr/bin:/bin',
        PYTHONUNBUFFERED: '1',
        ACTIVECORE_WORKSPACE_ID: workspaceId,
        ACTIVECORE_BRANCH_NAME: branchName,
        ACTIVECORE_BRANCH_DB: branchDbPath,
        ACTIVECORE_READ_ONLY: policy.readOnlyMode ? '1' : '0',
        ACTIVECORE_MAX_ROWS: String(policy.maxResultRows),
        ACTIVECORE_EGRESS_ALLOWLIST: JSON.stringify(egressAllowlist),
      };
      if (process.platform === 'win32' && process.env.SystemRoot) {
        sanitizedEnv.SystemRoot = process.env.SystemRoot;
      }
      const child = spawn(pyExec.bin, [...pyExec.prefixArgs, '-I', '-u', harnessPath, userPath], {
        cwd: runDir,
        shell: false,
        env: sanitizedEnv,
      });
      if (onSpawn) {
        try {
          onSpawn(child);
        } catch {
          // ignore registration errors
        }
      }

      let stdoutBuf = '';
      let stderrBuf = '';
      let totalBytes = 0;
      let outputTruncated = false;
      let timedOut = false;

      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGKILL');
      }, timeoutMs);

      child.stdout.on('data', (chunk: Buffer) => {
        if (totalBytes >= maxBytes) {
          outputTruncated = true;
          return;
        }
        const slice = chunk.subarray(0, maxBytes - totalBytes);
        stdoutBuf += slice.toString('utf8');
        totalBytes += slice.length;
        if (slice.length < chunk.length) outputTruncated = true;
      });

      child.stderr.on('data', (chunk: Buffer) => {
        if (totalBytes >= maxBytes) {
          outputTruncated = true;
          return;
        }
        const slice = chunk.subarray(0, maxBytes - totalBytes);
        stderrBuf += slice.toString('utf8');
        totalBytes += slice.length;
        if (slice.length < chunk.length) outputTruncated = true;
      });

      child.on('error', (err) => {
        clearTimeout(timer);
        resolve({
          fnName: 'script',
          pythonVersion: 'unavailable',
          exitCode: 127,
          timedOut: false,
          stdout: '',
          stderr: `Failed to launch python3: ${err.message}`,
          outputTruncated: false,
          returnValue: null,
          durationMs: Number((performance.now() - t0).toFixed(2)),
          dbMutated: false,
        });
      });

      child.on('close', (exitCode) => {
        clearTimeout(timer);
        const durationMs = Number((performance.now() - t0).toFixed(2));
        const marker = '__ACTIVECORE_RESULT_JSON__';
        const markerIdx = stdoutBuf.lastIndexOf(marker);

        let cleanStdout = stdoutBuf.trim();
        let fnName = 'script';
        let returnValue: unknown = null;
        let dbMutated = false;
        let pythonVersion = '3.11';

        if (markerIdx !== -1) {
          cleanStdout = stdoutBuf.slice(0, markerIdx).trim();
          const jsonPart = stdoutBuf.slice(markerIdx + marker.length).trim();
          try {
            const parsed = JSON.parse(jsonPart) as {
              fnName?: string;
              returnValue?: unknown;
              dbMutated?: boolean;
              pythonVersion?: string;
            };
            fnName = parsed.fnName ?? 'script';
            returnValue = parsed.returnValue ?? null;
            dbMutated = Boolean(parsed.dbMutated);
            pythonVersion = parsed.pythonVersion ?? '3.11';
          } catch {
            // Leave parsed defaults
          }
        }

        const finalStderr = timedOut
          ? `${stderrBuf.trim()}\nExecution killed after exceeding ${timeoutMs} ms guardrail timeout.`.trim()
          : stderrBuf.trim();

        resolve({
          fnName,
          pythonVersion,
          exitCode,
          timedOut,
          stdout: cleanStdout,
          stderr: finalStderr,
          outputTruncated,
          returnValue,
          durationMs,
          dbMutated,
        });
      });
    });
  } finally {
    fs.rmSync(runDir, { recursive: true, force: true });
  }
}

export function buildPortableOciBundle(params: {
  code: string;
  fnName?: string;
  branchName: string;
  region: string;
  gpuProfile: string;
}): PortableOciBundle {
  const fnMatch = params.code.match(/def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/);
  const cleanFn = (params.fnName || fnMatch?.[1] || 'active_handler')
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-');
  const sourceSha256 = crypto.createHash('sha256').update(params.code).digest('hex');
  const shortTag = sourceSha256.slice(0, 12);
  const imageRef = `ghcr.io/activecore/${cleanFn}:${params.branchName}-${shortTag}`;

  const dockerfile = [
    'FROM python:3.11-slim',
    'WORKDIR /app',
    'ENV PYTHONUNBUFFERED=1',
    `LABEL org.opencontainers.image.title="${cleanFn}"`,
    `LABEL org.opencontainers.image.revision="${sourceSha256}"`,
    'COPY user_fn.py /app/user_fn.py',
    'USER nobody',
    'CMD ["python3", "-I", "/app/user_fn.py"]',
  ].join('\n');

  const gpuLimitBlock =
    params.gpuProfile === 'auto-cpu-only'
      ? ''
      : `\n            nvidia.com/gpu: "1"`;

  const k8sManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${cleanFn}-${params.branchName}
  labels:
    app: ${cleanFn}
    activecore.io/region: ${params.region}
    activecore.io/source-sha: "${shortTag}"
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ${cleanFn}
  template:
    metadata:
      labels:
        app: ${cleanFn}
    spec:
      containers:
        - name: worker
          image: ${imageRef}
          env:
            - name: ACTIVECORE_BRANCH
              value: "${params.branchName}"
          resources:
            requests:
              cpu: "500m"
              memory: "512Mi"
            limits:
              cpu: "2"
              memory: "2Gi"${gpuLimitBlock}`;

  return {
    fnName: cleanFn,
    imageRef,
    sourceSha256,
    dockerfile,
    k8sManifest,
  };
}
