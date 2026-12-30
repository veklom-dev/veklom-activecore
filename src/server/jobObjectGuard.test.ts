import assert from 'node:assert/strict';
import test from 'node:test';
import { runJobObjectSelfTest } from './jobObjectGuard.ts';

test('Win32 Job Object kernel fence blocks over-budget allocation and allows within-budget allocation', () => {
  if (process.platform !== 'win32') return;

  // Over-budget: 64 MB cap vs 96 MB committed allocation -> MUST be blocked by Windows kernel
  const blocked = runJobObjectSelfTest(64, 96);
  assert.equal(blocked.ok, true, blocked.error);
  assert.equal(blocked.kernelPrimitive, 'Win32_JobObject_PROCESS_MEMORY');
  assert.equal(blocked.allocationBlockedByKernel, true);

  // Within-budget: 128 MB cap vs 16 MB committed allocation -> MUST succeed
  const allowed = runJobObjectSelfTest(128, 16);
  assert.equal(allowed.ok, true, allowed.error);
  assert.equal(allowed.allocationBlockedByKernel, false);

  console.log(
    `JOB_OBJECT_PROOF blocked=${blocked.allocationBlockedByKernel} (err=${blocked.win32Error}) allowed=${!allowed.allocationBlockedByKernel} peakBytes=${allowed.peakProcessMemoryBytes}`
  );
});
