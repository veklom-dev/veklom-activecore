/**
 * Veklom ActiveCore — Copy-on-Write (CoW) Database Memory Monitor
 *
 * Enforces safe CoW memory invariants for the database layer:
 * - Caps logical working set at <= 50% of physical RAM (reserving 50% headroom for CoW page splits).
 * - Probes real host kernel state for vm.overcommit_memory (target: 1) and Transparent Huge Pages (target: never).
 * - Zero mock telemetry: probes real OS memory via Node os/process APIs and Linux sysfs/procfs when available.
 */

import fs from 'node:fs';
import os from 'node:os';

export const COW_WORKING_SET_CAP_PCT = 50;
export const COW_WARNING_THRESHOLD_PCT = 40;

export interface CowKernelPosture {
  platform: NodeJS.Platform;
  environment: 'wsl2' | 'linux-bare-metal' | 'windows' | 'macos' | 'other';
  memoryCeilingScope: 'wsl2-vm-slice' | 'host-physical-ram';
  overcommitMemory: number | null;
  overcommitCompliant: boolean | null;
  thpEnabled: string | null;
  thpDisabledCompliant: boolean | null;
  wslSystemdEnabled: boolean | null;
  note: string;
}

export interface CowMemorySnapshot {
  sampledAt: string;
  physicalRamBytes: number;
  freeRamBytes: number;
  logicalWorkingSetCapBytes: number;
  processRssBytes: number;
  heapUsedBytes: number;
  workingSetPctOfPhysicalRam: number;
  capPct: number;
  status: 'healthy' | 'warning' | 'cap_exceeded';
  allowCowFork: boolean;
  kernelPosture: CowKernelPosture;
  recommendations: string[];
}

function readLinuxText(filePath: string): string | null {
  try {
    if (fs.existsSync(filePath)) {
      return fs.readFileSync(filePath, 'utf8').trim();
    }
  } catch {
    // unreadable
  }
  return null;
}

export function probeCowKernelPosture(): CowKernelPosture {
  if (process.platform !== 'linux') {
    return {
      platform: process.platform,
      environment: process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'other',
      memoryCeilingScope: 'host-physical-ram',
      overcommitMemory: null,
      overcommitCompliant: null,
      thpEnabled: null,
      thpDisabledCompliant: null,
      wslSystemdEnabled: null,
      note: 'Host is non-Linux; vm.overcommit_memory and THP apply on Linux/WSL2 production nodes via deploy/configure-cow-memory.sh.',
    };
  }

  const procVersion = readLinuxText('/proc/version') ?? '';
  const isWsl2 = /microsoft/i.test(procVersion);
  const wslConf = isWsl2 ? readLinuxText('/etc/wsl.conf') ?? '' : '';
  const wslSystemdEnabled = isWsl2 ? /systemd\s*=\s*true/i.test(wslConf) : null;

  const overcommitRaw = readLinuxText('/proc/sys/vm/overcommit_memory');
  const overcommitMemory = overcommitRaw !== null ? Number(overcommitRaw) : null;
  const thpRaw = readLinuxText('/sys/kernel/mm/transparent_hugepage/enabled');
  const thpDisabledCompliant = thpRaw !== null ? thpRaw.includes('[never]') : null;

  return {
    platform: 'linux',
    environment: isWsl2 ? 'wsl2' : 'linux-bare-metal',
    memoryCeilingScope: isWsl2 ? 'wsl2-vm-slice' : 'host-physical-ram',
    overcommitMemory: Number.isFinite(overcommitMemory) ? overcommitMemory : null,
    overcommitCompliant: overcommitMemory === 1,
    thpEnabled: thpRaw,
    thpDisabledCompliant,
    wslSystemdEnabled,
    note: isWsl2
      ? 'WSL 2 detected: os.totalmem() reflects the WSL 2 VM memory slice (.wslconfig), not raw Windows physical RAM.'
      : 'Live Linux procfs/sysfs kernel posture probed directly.',
  };
}

export function evaluateCowMemoryStatus(override?: {
  physicalRamBytes?: number;
  workingSetBytes?: number;
}): CowMemorySnapshot {
  const physicalRamBytes = override?.physicalRamBytes ?? os.totalmem();
  const freeRamBytes = os.freemem();
  const mem = process.memoryUsage();
  const processRssBytes = override?.workingSetBytes ?? mem.rss;
  const logicalWorkingSetCapBytes = Math.floor(physicalRamBytes * (COW_WORKING_SET_CAP_PCT / 100));
  const workingSetPctOfPhysicalRam = Number(
    ((processRssBytes / Math.max(1, physicalRamBytes)) * 100).toFixed(2)
  );

  const status: CowMemorySnapshot['status'] =
    workingSetPctOfPhysicalRam >= COW_WORKING_SET_CAP_PCT
      ? 'cap_exceeded'
      : workingSetPctOfPhysicalRam >= COW_WARNING_THRESHOLD_PCT
      ? 'warning'
      : 'healthy';

  const kernelPosture = probeCowKernelPosture();
  const recommendations: string[] = [];

  if (status === 'cap_exceeded') {
    recommendations.push(
      `Logical working set (${workingSetPctOfPhysicalRam}%) reached/exceeded the ${COW_WORKING_SET_CAP_PCT}% CoW safety cap. Block new CoW forks and flush/evict cold pages.`
    );
  } else if (status === 'warning') {
    recommendations.push(
      `Logical working set (${workingSetPctOfPhysicalRam}%) is approaching the ${COW_WORKING_SET_CAP_PCT}% CoW cap. Schedule checkpoint compaction.`
    );
  }

  if (kernelPosture.platform === 'linux') {
    if (kernelPosture.overcommitCompliant === false) {
      recommendations.push('Run `sudo sysctl -w vm.overcommit_memory=1` (or deploy/configure-cow-memory.sh).');
    }
    if (kernelPosture.thpDisabledCompliant === false) {
      recommendations.push('Disable Transparent Huge Pages (`echo never > /sys/kernel/mm/transparent_hugepage/enabled`).');
    }
  }

  return {
    sampledAt: new Date().toISOString(),
    physicalRamBytes,
    freeRamBytes,
    logicalWorkingSetCapBytes,
    processRssBytes,
    heapUsedBytes: mem.heapUsed,
    workingSetPctOfPhysicalRam,
    capPct: COW_WORKING_SET_CAP_PCT,
    status,
    allowCowFork: status !== 'cap_exceeded',
    kernelPosture,
    recommendations,
  };
}
