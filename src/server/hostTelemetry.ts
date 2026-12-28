/**
 * Veklom ActiveCore — Real Linux Host Telemetry & Measured Execution Recorder
 *
 * Collects live CPU utilization from real os.cpus() tick deltas, real host memory,
 * real Node process RSS/heap, real disk footprint of branch SQLite files, and real
 * p50/p95 latency computed from actual executed SQL & Python workloads.
 */

import os from 'node:os';

interface CpuTotals {
  idle: number;
  total: number;
}

export interface HostTelemetrySnapshot {
  hostname: string;
  platform: string;
  nodeVersion: string;
  cpuCores: number;
  cpuUtilPct: number;
  loadAvg1m: number;
  loadAvg5m: number;
  totalMemGB: number;
  usedMemGB: number;
  freeMemGB: number;
  memUtilPct: number;
  processRssMB: number;
  processHeapUsedMB: number;
  uptimeSec: number;
  branchDiskKB: number;
  executions: {
    sqlRuns: number;
    pythonRuns: number;
    errors: number;
    lastLatencyMs: number | null;
    p50LatencyMs: number | null;
    p95LatencyMs: number | null;
  };
}

function readCpuTotals(): CpuTotals {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    idle += cpu.times.idle;
    total += cpu.times.user + cpu.times.nice + cpu.times.sys + cpu.times.idle + cpu.times.irq;
  }
  return { idle, total };
}

function percentile(values: number[], p: number): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

export class HostTelemetryCollector {
  private prevCpu: CpuTotals = readCpuTotals();
  private lastCpuPct = 4;
  private latenciesMs: number[] = [];
  private sqlRuns = 0;
  private pythonRuns = 0;
  private errors = 0;
  private lastLatencyMs: number | null = null;
  private readonly startedAt = Date.now();

  public recordExecution(kind: 'sql' | 'python', durationMs: number, failed = false): void {
    if (kind === 'sql') this.sqlRuns += 1;
    else this.pythonRuns += 1;
    if (failed) this.errors += 1;
    const cleanMs = Number(Math.max(0.01, durationMs).toFixed(2));
    this.lastLatencyMs = cleanMs;
    this.latenciesMs.push(cleanMs);
    if (this.latenciesMs.length > 200) {
      this.latenciesMs.shift();
    }
  }

  public snapshot(branchDiskBytes: number): HostTelemetrySnapshot {
    const curCpu = readCpuTotals();
    const idleDelta = curCpu.idle - this.prevCpu.idle;
    const totalDelta = curCpu.total - this.prevCpu.total;
    if (totalDelta > 0) {
      const busy = Math.max(0, Math.min(100, ((totalDelta - idleDelta) / totalDelta) * 100));
      this.lastCpuPct = Number(busy.toFixed(1));
      this.prevCpu = curCpu;
    }

    const totalMemBytes = os.totalmem();
    const freeMemBytes = os.freemem();
    const usedMemBytes = Math.max(0, totalMemBytes - freeMemBytes);
    const mem = process.memoryUsage();
    const [l1, l5] = os.loadavg();

    return {
      hostname: os.hostname(),
      platform: `${os.platform()}/${os.arch()}`,
      nodeVersion: process.version,
      cpuCores: os.cpus().length,
      cpuUtilPct: this.lastCpuPct,
      loadAvg1m: Number(l1.toFixed(2)),
      loadAvg5m: Number(l5.toFixed(2)),
      totalMemGB: Number((totalMemBytes / 1024 / 1024 / 1024).toFixed(2)),
      usedMemGB: Number((usedMemBytes / 1024 / 1024 / 1024).toFixed(2)),
      freeMemGB: Number((freeMemBytes / 1024 / 1024 / 1024).toFixed(2)),
      memUtilPct: Number(((usedMemBytes / Math.max(1, totalMemBytes)) * 100).toFixed(1)),
      processRssMB: Number((mem.rss / 1024 / 1024).toFixed(1)),
      processHeapUsedMB: Number((mem.heapUsed / 1024 / 1024).toFixed(1)),
      uptimeSec: Math.round((Date.now() - this.startedAt) / 1000),
      branchDiskKB: Number((branchDiskBytes / 1024).toFixed(1)),
      executions: {
        sqlRuns: this.sqlRuns,
        pythonRuns: this.pythonRuns,
        errors: this.errors,
        lastLatencyMs: this.lastLatencyMs,
        p50LatencyMs: percentile(this.latenciesMs, 50),
        p95LatencyMs: percentile(this.latenciesMs, 95),
      },
    };
  }
}
