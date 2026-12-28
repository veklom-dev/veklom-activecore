import assert from 'node:assert/strict';
import test from 'node:test';
import { selectCoordinationPlane } from './coordinationRouter.ts';

test('CoordinationRouter routes intra-node hot paths to Win32 SHM Ring + cborlog WAL', () => {
  const browser = selectCoordinationPlane({ workload: 'browser_agent_cell' });
  assert.equal(browser.selectedPlane, 'win32_shm_ring_cborlog');
  assert.equal(browser.measuredP99Us, 1.0);
  assert.equal(browser.backpressureWatermarkPct, 80);

  const cow = selectCoordinationPlane({ workload: 'cow_branch_lock' });
  assert.equal(cow.selectedPlane, 'win32_shm_ring_cborlog');
});

test('CoordinationRouter routes cross-host settlement to batched Redis 8.12.1 EVALSHA', () => {
  const rail = selectCoordinationPlane({ workload: 'payment_rail_settlement' });
  assert.equal(rail.selectedPlane, 'redis_batched_evalsha');
  assert.equal(rail.batchMerkleRoot, true);

  const cluster = selectCoordinationPlane({ workload: 'multi_host_lock', scope: 'cross_host' });
  assert.equal(cluster.selectedPlane, 'redis_batched_evalsha');
  assert.equal(cluster.batchMerkleRoot, true);
});
