import assert from 'node:assert/strict';
import test from 'node:test';
import { runFdpNomadHeadToHeadBenchmark } from './fdpNomadTieringEngine.ts';

test('FDP Stream-Tagging + NOMAD Non-Exclusive Tiering measurably beats Legacy Exclusive Mixed FTL', () => {
  const res = runFdpNomadHeadToHeadBenchmark({ workloadOps: 4000, dramCapacityPages: 128 });

  assert.equal(res.improvements.verdict, 'BETTER_VERIFIED');
  assert.ok(
    res.fdpNomadNonExclusive.waf <= 1.05 && res.fdpNomadNonExclusive.waf < res.legacyExclusiveMixedFtl.waf,
    `Expected FDP WAF (~1.0) < Legacy WAF (${res.legacyExclusiveMixedFtl.waf}), got ${res.fdpNomadNonExclusive.waf}`
  );
  assert.ok(
    res.fdpNomadNonExclusive.syncDemotionWritebacks < res.legacyExclusiveMixedFtl.syncDemotionWritebacks,
    'Expected NOMAD clean-shadow discards to eliminate majority of synchronous demotion write-backs'
  );
  assert.ok(res.improvements.syncWritebacksEliminatedPct >= 60);
  assert.ok(res.improvements.criticalPathSpeedupX >= 2.0);
  assert.equal(res.streams.length, 3);

  console.log(
    `FDP_NOMAD_PASS legacyWaf=${res.legacyExclusiveMixedFtl.waf} fdpWaf=${res.fdpNomadNonExclusive.waf} (-${res.improvements.wafReductionPct}%) syncWritebacks=${res.legacyExclusiveMixedFtl.syncDemotionWritebacks}->${res.fdpNomadNonExclusive.syncDemotionWritebacks} (-${res.improvements.syncWritebacksEliminatedPct}%) speedup=${res.improvements.criticalPathSpeedupX}x`
  );
});
