import assert from 'node:assert/strict';
import test from 'node:test';
import {
  advanceSnowDepth,
  buildChristmasHatMesh,
  isChristmasDay,
  isDecemberSeason,
  SNOW_MAX_DEPTH_M,
  SNOW_MIN_DEPTH_M,
} from './seasonalAtmosphere.ts';
import { HOLIDAY_ACTIVECORE_GIFTS, VEKLOM_COMMUNITY_PLEDGE } from '../models/holidayGiftPack.ts';

test('Seasonal calendar transitions: Nov 30 -> Dec 4 -> Dec 25 -> Jan 1', () => {
  const nov30 = new Date(2026, 10, 30, 12, 0, 0);
  const dec4 = new Date(2026, 11, 4, 12, 0, 0);
  const dec25 = new Date(2026, 11, 25, 12, 0, 0);
  const jan1 = new Date(2027, 0, 1, 0, 1, 0);

  assert.equal(isDecemberSeason(nov30), false);
  assert.equal(isChristmasDay(nov30), false);

  assert.equal(isDecemberSeason(dec4), true);
  assert.equal(isChristmasDay(dec4), false);

  assert.equal(isDecemberSeason(dec25), true);
  assert.equal(isChristmasDay(dec25), true);

  assert.equal(isDecemberSeason(jan1), false);
  assert.equal(isChristmasDay(jan1), false);
});

test('Snow accumulation advances monotonically from 0.8 cm and caps naturally at 26 cm', () => {
  let depth = SNOW_MIN_DEPTH_M;
  for (let i = 0; i < 600; i += 1) {
    const next = advanceSnowDepth(depth, 1.0);
    assert.ok(next >= depth);
    assert.ok(next <= SNOW_MAX_DEPTH_M);
    depth = next;
  }
  assert.ok(depth > 0.25 && depth <= SNOW_MAX_DEPTH_M);
});

test('3D Christmas Hat mesh contains brim, crimson cone, and pom-pom', () => {
  const hat = buildChristmasHatMesh();
  assert.equal(hat.name, 'veklom-christmas-hat');
  assert.equal(hat.children.length, 3);
});

test('ActiveCore Christmas Day Community Pledge & 3 Sovereign Starter Gifts are complete', () => {
  assert.ok(VEKLOM_COMMUNITY_PLEDGE.commitments.length >= 4);
  assert.equal(HOLIDAY_ACTIVECORE_GIFTS.length, 3);
  for (const gift of HOLIDAY_ACTIVECORE_GIFTS) {
    assert.ok(gift.fileName.length > 0);
    assert.ok(gift.content.length > 100);
  }
});
