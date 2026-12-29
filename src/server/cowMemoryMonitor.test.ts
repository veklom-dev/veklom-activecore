import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  COW_WORKING_SET_CAP_PCT,
  evaluateCowMemoryStatus,
} from './cowMemoryMonitor.ts';

test('CoW memory monitor enforces 50% physical RAM logical working set cap', () => {
  const total = 16 * 1024 * 1024 * 1024; // 16 GiB

  const healthy = evaluateCowMemoryStatus({
    physicalRamBytes: total,
    workingSetBytes: 4 * 1024 * 1024 * 1024, // 25%
  });
  assert.equal(healthy.status, 'healthy');
  assert.equal(healthy.allowCowFork, true);
  assert.equal(healthy.capPct, COW_WORKING_SET_CAP_PCT);
  assert.equal(healthy.logicalWorkingSetCapBytes, total / 2);

  const warning = evaluateCowMemoryStatus({
    physicalRamBytes: total,
    workingSetBytes: 7 * 1024 * 1024 * 1024, // 43.75%
  });
  assert.equal(warning.status, 'warning');
  assert.equal(warning.allowCowFork, true);

  const exceeded = evaluateCowMemoryStatus({
    physicalRamBytes: total,
    workingSetBytes: 8.5 * 1024 * 1024 * 1024, // 53.13%
  });
  assert.equal(exceeded.status, 'cap_exceeded');
  assert.equal(exceeded.allowCowFork, false);
  assert.ok(exceeded.recommendations.length > 0);
});

test('deploy/configure-cow-memory.sh enforces vm.overcommit_memory=1, THP=never, and 50% RAM cap', () => {
  const scriptPath = path.resolve('deploy/configure-cow-memory.sh');
  const content = fs.readFileSync(scriptPath, 'utf8');
  assert.ok(content.includes('vm.overcommit_memory=1'));
  assert.ok(content.includes('/sys/kernel/mm/transparent_hugepage/enabled'));
  assert.ok(content.includes('echo never'));
  assert.ok(content.includes('WORKING_SET_CAP_MB=$(( TOTAL_MEM_MB / 2 ))'));
});

test('deploy/configure-cow-memory.ps1 provides Windows parity 50% RAM cap & .wslconfig alignment', () => {
  const scriptPath = path.resolve('deploy/configure-cow-memory.ps1');
  const content = fs.readFileSync(scriptPath, 'utf8');
  assert.ok(content.includes('Win32_ComputerSystem'));
  assert.ok(content.includes('$totalRamBytes * 0.5'));
  assert.ok(content.includes('autoMemoryReclaim=gradual'));
  assert.ok(content.includes('ACTIVECORE_COW_MAX_WORKING_SET_BYTES'));
});

test('desktop/update-policy.cjs enforces opt-in GitHub Releases updates without silent auto-install', async () => {
  const mod = await import('../../desktop/update-policy.cjs');
  const policy = mod.UPDATE_POLICY ?? mod.default?.UPDATE_POLICY;
  assert.equal(policy.provider, 'github');
  assert.equal(policy.owner, 'veklom-dev');
  assert.equal(policy.repo, 'veklom-activecore');
  assert.equal(policy.autoDownload, false);
  assert.equal(policy.autoInstallOnAppQuit, false);
  assert.equal(policy.requireUserConsent, true);
});
