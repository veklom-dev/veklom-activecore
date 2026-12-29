import assert from 'node:assert/strict';
import test from 'node:test';
import { discoverVeklomdBinary, runBoundedVeklomdShmProbe } from './veklomdBridge.ts';

test('veklomdBridge discovers binary or fails closed with zero mock telemetry', () => {
  const disc = discoverVeklomdBinary();
  assert.equal(typeof disc.found, 'boolean');
  assert.ok(disc.searchedPaths.length >= 1);
  assert.ok(
    disc.transportPrimitive === 'win32_createfilemappingw_shm_ring' ||
      disc.transportPrimitive === 'posix_shm_open_mmap'
  );

  const probe = runBoundedVeklomdShmProbe({ roundTrips: 50, timeoutMs: 8000 });
  if (disc.found) {
    assert.equal(typeof probe.durationMs, 'number');
    assert.ok(probe.source === 'LIVE_VEKLOMD' || probe.source === 'UNAVAILABLE_FAIL_CLOSED');
  } else {
    assert.equal(probe.ok, false);
    assert.equal(probe.source, 'UNAVAILABLE_FAIL_CLOSED');
    assert.equal(probe.parsedMetrics, null);
    assert.ok(probe.error && probe.error.includes('VEKLOMD_BIN'));
  }
});

test('veklomdBridge fails closed when VEKLOMD_BIN points to a missing path', () => {
  const prev = process.env.VEKLOMD_BIN;
  process.env.VEKLOMD_BIN = 'C:\\nonexistent\\veklomd-missing.exe';
  try {
    const probe = runBoundedVeklomdShmProbe({ roundTrips: 10 });
    assert.equal(probe.ok, false);
    assert.equal(probe.source, 'UNAVAILABLE_FAIL_CLOSED');
  } finally {
    if (prev === undefined) delete process.env.VEKLOMD_BIN;
    else process.env.VEKLOMD_BIN = prev;
  }
});
