import test from "node:test";
import assert from "node:assert/strict";
import { grantHourOptions, initialGrantHours } from "../lib/grant-duration.ts";

test("grant card: starts on the requested duration", () => {
  assert.equal(initialGrantHours(24, 24), 24);
  assert.equal(initialGrantHours(8, 24), 8);
  assert.equal(initialGrantHours("24", 24), 24);
});

test("grant card: a missing or invalid request falls back to the maximum, and an oversized one is clamped", () => {
  assert.equal(initialGrantHours(undefined, 24), 24);
  assert.equal(initialGrantHours(0, 24), 24);
  assert.equal(initialGrantHours(48, 24), 24);
});

test("grant card: options let the owner shorten the request but never extend it, and always include it", () => {
  assert.deepEqual(grantHourOptions(24), [1, 4, 8, 12, 24]);
  assert.deepEqual(grantHourOptions(8), [1, 4, 8]);
  assert.deepEqual(grantHourOptions(6), [1, 4, 6]);
  assert.deepEqual(grantHourOptions(1), [1]);
});
