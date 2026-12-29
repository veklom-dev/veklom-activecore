import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ADVERSARIAL_BITS,
  BIT_E_STOP_HALTED,
  NATIVE_STATE_SCHEMA,
  verifyDialogNativeStateTransition,
  verifyDialogReceiptChain,
} from './nativeStateAgentGate';

function baseInput(overrides: Record<string, unknown> = {}) {
  const hash = 'c'.repeat(64);
  return {
    dialogId: 'dlg-alpha-01',
    expectedStateHash: hash,
    expectedTargetId: 'handoff-node-1',
    expectedEpoch: 7,
    highwaterEpoch: 6,
    checkpoint: { id: 'cp-1', stateDigest: hash },
    observed: {
      snapshotId: 'snap-7',
      epoch: 7,
      stateHash: hash,
      targetId: 'handoff-node-1',
      duplicateBidCount: 1,
      inShadow: false,
      overlayDetected: false,
      occluded: false,
    },
    ...overrides,
  };
}

test('nativeStateAgentGate verifies valid AgentProto handoff and seals RCPT-1428 receipt', () => {
  const res = verifyDialogNativeStateTransition(baseInput());
  assert.equal(res.schema, NATIVE_STATE_SCHEMA);
  assert.equal(res.decision, 'ALLOW');
  assert.equal(res.httpStatus, 200);
  assert.equal(verifyDialogReceiptChain([res.receipt]).valid, true);
});

test('nativeStateAgentGate blocks stale checkpoint digest and all 4 adversarial substitutions', () => {
  for (const [bit, patch] of [
    [ADVERSARIAL_BITS.STALE_STATE_HASH, { checkpoint: { id: 'cp-1', stateDigest: '0'.repeat(64) } }],
    [ADVERSARIAL_BITS.DOM_NODE_SPOOFING, { expectedTargetId: 'spoofed' }],
    [ADVERSARIAL_BITS.BID_HIJACKING, { observed: { ...baseInput().observed, duplicateBidCount: 3 } }],
    [ADVERSARIAL_BITS.SHADOW_DOM_OCCLUSION, { observed: { ...baseInput().observed, inShadow: true } }],
    [ADVERSARIAL_BITS.TRANSPARENT_VISUAL_OVERLAY, { observed: { ...baseInput().observed, overlayDetected: true } }],
  ] as const) {
    const r = verifyDialogNativeStateTransition(baseInput(patch as any));
    assert.equal(r.allowed, false);
    assert.equal(r.httpStatus, 403);
    assert.ok((r.faultMask & bit) !== 0);
  }
});

test('nativeStateAgentGate enforces E-Stop 423 and tamper detection', () => {
  const estop = verifyDialogNativeStateTransition(baseInput({ estopActive: true }));
  assert.equal(estop.httpStatus, 423);
  assert.equal(estop.faultMask, BIT_E_STOP_HALTED);

  const ok = verifyDialogNativeStateTransition(baseInput());
  assert.equal(verifyDialogReceiptChain([{ ...ok.receipt, dialogId: 'forged' }]).valid, false);
});
