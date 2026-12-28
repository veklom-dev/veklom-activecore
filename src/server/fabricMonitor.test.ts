import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ActiveFabricMonitor,
  DEFAULT_FABRIC_MONITOR_CONFIG,
  evaluateFabricSample,
  parseProcCpuinfo,
  parseProcVmRssBytes,
  probeLocalHostHardware,
  type RawHardwareSample,
} from './fabricMonitor';

const SAMPLE_CPUINFO = `
processor\t: 0
model name\t: Intel Xeon Platinum 8480+
cpu MHz\t\t: 2900.000
flags\t\t: fpu vme avx2 avx512f avx512dq avx512bw avx512vl avx512_vnni

processor\t: 1
model name\t: Intel Xeon Platinum 8480+
cpu MHz\t\t: 2420.500
flags\t\t: fpu vme avx2 avx512f avx512dq avx512bw avx512vl avx512_vnni
`;

test('parseProcCpuinfo extracts per-core MHz and AVX-512 ISA flags accurately', () => {
  const parsed = parseProcCpuinfo(SAMPLE_CPUINFO);
  assert.deepEqual(parsed.coreFreqsMHz, [2900, 2420.5]);
  assert.deepEqual(parsed.avx512Flags, ['avx512_vnni', 'avx512bw', 'avx512dq', 'avx512f', 'avx512vl']);
});

test('parseProcVmRssBytes extracts resident set size in bytes', () => {
  const raw = 'Name:\tnode\nVmPeak:\t1048576 kB\nVmRSS:\t262144 kB\nThreads:\t11\n';
  assert.equal(parseProcVmRssBytes(raw), 262144 * 1024);
  assert.equal(parseProcVmRssBytes('Name:\tnode\n'), null);
});

test('evaluateFabricSample flags critical whenever RSS exceeds 50% of physical RAM', () => {
  const phys16GB = 16 * 1024 * 1024 * 1024;
  const baseSample: RawHardwareSample = {
    timestamp: '2026-11-29T22:00:00.000Z',
    source: 'local-host',
    nodeName: 'fabric-node-01',
    physicalRamBytes: phys16GB,
    rssBytes: Math.round(phys16GB * 0.45),
    heapUsedBytes: Math.round(phys16GB * 0.2),
    coreFreqsMHz: [3200, 3200, 3200, 3200],
    avx512Flags: ['avx512f', 'avx512vl'],
    freqSource: 'proc-cpuinfo',
  };

  // At 45% (approaching 50% cap -> warning, not violation)
  const nearCap = evaluateFabricSample(baseSample, DEFAULT_FABRIC_MONITOR_CONFIG, 3200);
  assert.equal(nearCap.memory.rssViolation, false);
  assert.equal(nearCap.memory.severity, 'warning');
  assert.equal(nearCap.overallStatus, 'warning');

  // Exactly 50.0% -> allowed boundary (violation triggers when strictly exceeding 50%)
  const exactCap = evaluateFabricSample(
    { ...baseSample, rssBytes: Math.round(phys16GB * 0.5) },
    DEFAULT_FABRIC_MONITOR_CONFIG,
    3200
  );
  assert.equal(exactCap.memory.rssViolation, false);

  // At 51.2% -> strictly exceeds 50% physical RAM -> CRITICAL flag raised
  const breached = evaluateFabricSample(
    { ...baseSample, rssBytes: Math.round(phys16GB * 0.512) },
    DEFAULT_FABRIC_MONITOR_CONFIG,
    3200
  );
  assert.equal(breached.memory.rssViolation, true);
  assert.equal(breached.memory.severity, 'critical');
  assert.equal(breached.overallStatus, 'critical');
  assert.ok(breached.activeFlags.includes('RSS_EXCEEDS_50PCT_RAM'));
  assert.ok(breached.memory.headroomMB < 0);
});

test('evaluateFabricSample detects AVX-512 L1 light SIMD and L2 heavy downclocking', () => {
  const phys32GB = 32 * 1024 * 1024 * 1024;
  const nominalSample: RawHardwareSample = {
    timestamp: '2026-11-29T22:00:00.000Z',
    source: 'local-host',
    nodeName: 'epyc-node-02',
    physicalRamBytes: phys32GB,
    rssBytes: 2 * 1024 * 1024 * 1024, // 6.25%
    heapUsedBytes: 512 * 1024 * 1024,
    coreFreqsMHz: [3500, 3480, 3500, 3490],
    avx512Flags: ['avx512f', 'avx512dq', 'avx512bw', 'avx512vl'],
    freqSource: 'sysfs-cpufreq',
  };

  const nomEval = evaluateFabricSample(nominalSample, DEFAULT_FABRIC_MONITOR_CONFIG, 3500);
  assert.equal(nomEval.cpuFrequency.clockState, 'L0_NOMINAL');
  assert.equal(nomEval.cpuFrequency.avx512DownclockingFlagged, false);
  assert.equal(nomEval.overallStatus, 'nominal');

  // 10% drop on core 2 -> L1_LIGHT_SIMD warning
  const l1Eval = evaluateFabricSample(
    { ...nominalSample, coreFreqsMHz: [3500, 3500, 3150, 3500] },
    DEFAULT_FABRIC_MONITOR_CONFIG,
    3500
  );
  assert.equal(l1Eval.cpuFrequency.clockState, 'L1_LIGHT_SIMD');
  assert.equal(l1Eval.cpuFrequency.avx512DownclockingFlagged, true);
  assert.equal(l1Eval.cpuFrequency.severity, 'warning');
  assert.equal(l1Eval.cpuFrequency.cores[2].downclocked, true);
  assert.ok(l1Eval.activeFlags.includes('AVX512_DOWNCLOCK_L1_LIGHT_SIMD'));

  // 20% drop on core 1 -> L2_HEAVY_AVX512_THROTTLE critical
  const l2Eval = evaluateFabricSample(
    { ...nominalSample, coreFreqsMHz: [3500, 2800, 3480, 3500] },
    DEFAULT_FABRIC_MONITOR_CONFIG,
    3500
  );
  assert.equal(l2Eval.cpuFrequency.clockState, 'L2_HEAVY_AVX512_THROTTLE');
  assert.equal(l2Eval.cpuFrequency.avx512DownclockingFlagged, true);
  assert.equal(l2Eval.cpuFrequency.severity, 'critical');
  assert.equal(l2Eval.overallStatus, 'critical');
  assert.ok(l2Eval.activeFlags.includes('AVX512_DOWNCLOCK_L2_HEAVY_AVX512_THROTTLE'));
});

test('ActiveFabricMonitor reads live host hardware and logs alerts on ingested violation samples', () => {
  const hw = probeLocalHostHardware();
  assert.ok(hw.physicalRamBytes > 0);
  assert.ok(hw.rssBytes > 0);
  assert.ok(hw.coreFreqsMHz.length >= 1);

  const monitor = new ActiveFabricMonitor();
  const snap1 = monitor.getSnapshot(false);
  assert.ok(snap1.totalSamples >= 1);
  assert.equal(snap1.config.rssThresholdPct, 50);

  // Ingest a real high-RSS + downclocked probe sample from a worker node
  const evalOut = monitor.ingestExternalSample({
    nodeName: 'worker-07',
    physicalRamBytes: 10 * 1024 * 1024 * 1024,
    rssBytes: 6 * 1024 * 1024 * 1024, // 60% > 50%
    coreFreqsMHz: [3000, 2200, 3000, 3000], // 26.7% drop
    avx512Flags: ['avx512f', 'avx512vl'],
  });
  assert.equal(evalOut.memory.rssViolation, true);
  assert.equal(evalOut.cpuFrequency.avx512DownclockingFlagged, true);

  const snap2 = monitor.getSnapshot(false);
  assert.ok(snap2.alerts.some((a) => a.code === 'RSS_EXCEEDS_THRESHOLD'));
  assert.ok(snap2.alerts.some((a) => a.code === 'AVX512_DOWNCLOCKING'));

  monitor.clearAlerts();
  assert.equal(monitor.getSnapshot(false).alerts.length, 0);
});
