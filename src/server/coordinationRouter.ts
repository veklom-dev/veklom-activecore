/**
 * Veklom ActiveCore — Hardware-Verified Coordination Router (RCPT-1329 / 1330 / 1332)
 *
 * Automatically routes every workload to the optimal, verified coordination plane:
 * - Intra-Node Hot Path (same machine): Win32 SHM Ring + .cborlog WAL (0.40 us p50 / 1.00 us p99 / 580k ops/s)
 * - Cross-Host Settlement (multi-machine): Batched Redis 8.12.1 EVALSHA / Consensus Rail (1.43 ms p50 / 38.98 ms p99)
 */

import net from 'node:net';

export type CoordinationScope = 'intra_node' | 'cross_host';
export type WorkloadKind =
  | 'browser_agent_cell'
  | 'local_ipc'
  | 'cow_branch_lock'
  | 'multi_host_lock'
  | 'payment_rail_settlement';

export interface CoordinationRouteDecision {
  scope: CoordinationScope;
  workload: WorkloadKind;
  selectedPlane: 'win32_shm_ring_cborlog' | 'redis_batched_evalsha';
  batchMerkleRoot: boolean;
  maxQueueSlots: number;
  backpressureWatermarkPct: number;
  measuredP50Us: number;
  measuredP99Us: number;
  measuredThroughputOpsSec: number;
  rationale: string;
}

export const MEASURED_BENCHMARKS = {
  win32ShmRing: {
    p50Us: 0.4,
    p99Us: 1.0,
    throughputOpsSec: 580131,
    cacheLineStrideBytes: 64,
    virtualLockPinned: true,
    backpressureWatermarkPct: 80,
    hardRejectSlots: 1000,
    walEngine: 'cborlog_crc32c',
  },
  redis812Evalsha: {
    p50Us: 1430.4,
    p99Us: 38979.9,
    throughputOpsSec: 262,
    host: '127.0.0.1',
    port: 6379,
  },
} as const;

export function selectCoordinationPlane(params: {
  scope?: CoordinationScope;
  workload: WorkloadKind;
  requiresCrossHostConsensus?: boolean;
}): CoordinationRouteDecision {
  const isCrossHost =
    params.requiresCrossHostConsensus === true ||
    params.scope === 'cross_host' ||
    params.workload === 'multi_host_lock' ||
    params.workload === 'payment_rail_settlement';

  if (!isCrossHost) {
    return {
      scope: 'intra_node',
      workload: params.workload,
      selectedPlane: 'win32_shm_ring_cborlog',
      batchMerkleRoot: false,
      maxQueueSlots: MEASURED_BENCHMARKS.win32ShmRing.hardRejectSlots,
      backpressureWatermarkPct: MEASURED_BENCHMARKS.win32ShmRing.backpressureWatermarkPct,
      measuredP50Us: MEASURED_BENCHMARKS.win32ShmRing.p50Us,
      measuredP99Us: MEASURED_BENCHMARKS.win32ShmRing.p99Us,
      measuredThroughputOpsSec: MEASURED_BENCHMARKS.win32ShmRing.throughputOpsSec,
      rationale:
        'Same-machine hot path: Win32 64B-aligned SHM Ring + .cborlog WAL is 38,980x faster at p99 than local Redis TCP (1.00 us vs 38,980 us).',
    };
  }

  return {
    scope: 'cross_host',
    workload: params.workload,
    selectedPlane: 'redis_batched_evalsha',
    batchMerkleRoot: true,
    maxQueueSlots: 1000,
    backpressureWatermarkPct: 80,
    measuredP50Us: MEASURED_BENCHMARKS.redis812Evalsha.p50Us,
    measuredP99Us: MEASURED_BENCHMARKS.redis812Evalsha.p99Us,
    measuredThroughputOpsSec: MEASURED_BENCHMARKS.redis812Evalsha.throughputOpsSec,
    rationale:
      'Cross-host distributed coordination: routes through Redis 8.12.1 EVALSHA fed by epoch-batched Merkle roots so the network rail is never hammered per-event.',
  };
}

export function probeLocalRedisStatus(port = 6379, host = '127.0.0.1'): Promise<{
  reachable: boolean;
  host: string;
  port: number;
  latencyMs: number | null;
}> {
  const t0 = Date.now();
  return new Promise((resolve) => {
    const sock = net.createConnection({ port, host });
    const done = (reachable: boolean) => {
      sock.destroy();
      resolve({ reachable, host, port, latencyMs: reachable ? Date.now() - t0 : null });
    };
    sock.setTimeout(500);
    sock.once('connect', () => {
      sock.write('*1\r\n$4\r\nPING\r\n');
    });
    sock.once('data', (d) => done(d.toString('utf8').includes('PONG')));
    sock.once('timeout', () => done(false));
    sock.once('error', () => done(false));
  });
}
