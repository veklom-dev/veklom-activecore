import test from 'node:test';
import assert from 'node:assert/strict';
import {SortedRangePolicyIndex} from './sortedRangePolicyLookup';

test('SortedRangePolicyIndex matches valid ranges and fails closed outside ranges', () => {
  const idx = new SortedRangePolicyIndex([
    {start: 8000, end: 8099, policyId: 'cap-os', allow: true},
    {start: 3000, end: 3099, policyId: 'vlink', allow: true},
    {start: 9500, end: 9500, policyId: 'activecore', allow: true},
    {start: 4400, end: 4400, policyId: 'restricted', allow: false},
  ]);

  assert.deepEqual(idx.lookup(3002), {matched: true, policyId: 'vlink', allow: true});
  assert.deepEqual(idx.lookup(8001), {matched: true, policyId: 'cap-os', allow: true});
  assert.deepEqual(idx.lookup(9500), {matched: true, policyId: 'activecore', allow: true});
  assert.deepEqual(idx.lookup(4400), {matched: true, policyId: 'restricted', allow: false});
  assert.deepEqual(idx.lookup(9999), {matched: false, policyId: null, allow: false});
});

test('SortedRangePolicyIndex handles 18/18 policy churn events cleanly', () => {
  const ranges = Array.from({length: 18}, (_, i) => ({
    start: i * 100,
    end: i * 100 + 50,
    policyId: `pol-${i}`,
    allow: i % 2 === 0,
  }));
  const idx = new SortedRangePolicyIndex(ranges);
  for (let i = 0; i < 18; i += 1) {
    const res = idx.lookup(i * 100 + 10);
    assert.equal(res.matched, true);
    assert.equal(res.policyId, `pol-${i}`);
    assert.equal(res.allow, i % 2 === 0);
  }
});
