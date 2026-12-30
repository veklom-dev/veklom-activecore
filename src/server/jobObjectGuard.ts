/**
 * Veklom ActiveCore — Win32 Job Object Hard Memory-Cap Wrapper (RCPT-1428)
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export interface JobObjectSelfTestResult {
  ok: boolean;
  kernelPrimitive?: string;
  limitMb?: number;
  attemptedAllocMb?: number;
  allocationBlockedByKernel?: boolean;
  win32Error?: number;
  peakProcessMemoryBytes?: number;
  error?: string;
}

export function getJobGuardBinaryPath(): string {
  return path.resolve(process.cwd(), 'bin', process.platform === 'win32' ? 'veklom_job_guard.exe' : 'veklom_job_guard');
}

export function runJobObjectSelfTest(limitMb = 64, allocMb = 96): JobObjectSelfTestResult {
  if (process.platform !== 'win32') {
    return { ok: false, error: 'Win32 Job Objects are Windows-only; use cgroup v2 / setrlimit on Linux.' };
  }
  const bin = getJobGuardBinaryPath();
  if (!fs.existsSync(bin)) {
    return { ok: false, error: `Job Object guard binary not found at ${bin}` };
  }
  try {
    const out = execFileSync(bin, ['--self-test', String(limitMb), String(allocMb)], {
      timeout: 8000,
      encoding: 'utf8',
    }).trim();
    return JSON.parse(out) as JobObjectSelfTestResult;
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}
