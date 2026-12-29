/**
 * Veklom ActiveCore — Node.js <-> veklomd Native Bridge (Fail-Closed, Zero-Mock)
 *
 * Bridges ActiveCore's Node.js control plane to the native `veklomd` daemon/CLI
 * for Win32 SHM Ring (CreateFileMappingW) verification and latency telemetry.
 *
 * Strictly fail-closed:
 * - Never fabricates SHM numbers when `veklomd` is missing or unreachable.
 * - Bounds round-trips (default 200, max 2000) to avoid exhausting host commit charge.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface VeklomdDiscoveryResult {
  found: boolean;
  binaryPath: string | null;
  sizeBytes: number | null;
  platform: NodeJS.Platform;
  transportPrimitive: 'win32_createfilemappingw_shm_ring' | 'posix_shm_open_mmap';
  searchedPaths: string[];
}

export interface VeklomdShmBenchmarkResult {
  ok: boolean;
  source: 'LIVE_VEKLOMD' | 'UNAVAILABLE_FAIL_CLOSED';
  platform: NodeJS.Platform;
  binaryPath: string | null;
  roundTrips: number;
  durationMs: number;
  rawOutput: string | null;
  parsedMetrics: Record<string, unknown> | null;
  error?: string;
}

export function discoverVeklomdBinary(): VeklomdDiscoveryResult {
  const home = os.homedir();
  const exe = process.platform === 'win32' ? 'veklomd.exe' : 'veklomd';
  const candidates = [
    process.env.VEKLOMD_BIN || '',
    path.join(home, 'veklomd', 'target', 'release', exe),
    path.join(home, 'Downloads', 'veklomd', 'target', 'release', exe),
    path.join(home, 'Downloads', 'veklom-layer0', 'target', 'release', exe),
    path.join(process.cwd(), 'bin', exe),
  ].filter(Boolean);

  for (const p of candidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        return {
          found: true,
          binaryPath: p,
          sizeBytes: fs.statSync(p).size,
          platform: process.platform,
          transportPrimitive:
            process.platform === 'win32' ? 'win32_createfilemappingw_shm_ring' : 'posix_shm_open_mmap',
          searchedPaths: candidates,
        };
      }
    } catch {
      // continue
    }
  }

  return {
    found: false,
    binaryPath: null,
    sizeBytes: null,
    platform: process.platform,
    transportPrimitive:
      process.platform === 'win32' ? 'win32_createfilemappingw_shm_ring' : 'posix_shm_open_mmap',
    searchedPaths: candidates,
  };
}

export function runBoundedVeklomdShmProbe(params?: {
  roundTrips?: number;
  timeoutMs?: number;
}): VeklomdShmBenchmarkResult {
  const roundTrips = Math.max(10, Math.min(2000, params?.roundTrips ?? 200));
  const timeoutMs = Math.max(1000, Math.min(20000, params?.timeoutMs ?? 12000));
  const disc = discoverVeklomdBinary();

  if (!disc.found || !disc.binaryPath) {
    return {
      ok: false,
      source: 'UNAVAILABLE_FAIL_CLOSED',
      platform: process.platform,
      binaryPath: null,
      roundTrips,
      durationMs: 0,
      rawOutput: null,
      parsedMetrics: null,
      error: 'veklomd binary not found in configured paths. Set VEKLOMD_BIN to enable live SHM IPC probing.',
    };
  }

  const t0 = Date.now();
  try {
    const raw = execFileSync(disc.binaryPath, ['bench-shm', '--round-trips', String(roundTrips)], {
      timeout: timeoutMs,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const durationMs = Date.now() - t0;

    let parsedMetrics: Record<string, unknown> | null = null;
    try {
      const jsonStart = raw.indexOf('{');
      const jsonEnd = raw.lastIndexOf('}');
      if (jsonStart >= 0 && jsonEnd > jsonStart) {
        parsedMetrics = JSON.parse(raw.slice(jsonStart, jsonEnd + 1)) as Record<string, unknown>;
      }
    } catch {
      parsedMetrics = null;
    }

    return {
      ok: true,
      source: 'LIVE_VEKLOMD',
      platform: process.platform,
      binaryPath: disc.binaryPath,
      roundTrips,
      durationMs,
      rawOutput: raw.slice(0, 4096),
      parsedMetrics,
    };
  } catch (err) {
    return {
      ok: false,
      source: 'UNAVAILABLE_FAIL_CLOSED',
      platform: process.platform,
      binaryPath: disc.binaryPath,
      roundTrips,
      durationMs: Date.now() - t0,
      rawOutput: null,
      parsedMetrics: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
