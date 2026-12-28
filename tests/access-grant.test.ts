import { test } from "node:test";
import assert from "node:assert/strict";
import { AccessGrantStore, MAX_GRANT_HOURS } from "../lib/access-grant.ts";

const H = 3_600_000;

test("AccessGrantStore: grant covers only the thread it was issued to", () => {
  const store = new AccessGrantStore();
  store.start("thr_a", 2, "test", 0);
  assert.ok(store.activeFor("thr_a", 1000));
  assert.strictEqual(store.activeFor("thr_b", 1000), null);
  assert.strictEqual(store.activeFor(undefined, 1000), null);
});

test("AccessGrantStore: grant ends exactly at expiry", () => {
  const store = new AccessGrantStore();
  store.start("thr_a", 2, "test", 0);
  assert.ok(store.activeFor("thr_a", 2 * H - 1));
  assert.strictEqual(store.activeFor("thr_a", 2 * H), null);
  assert.strictEqual(store.remainingMs(2 * H), 0);
});

test("AccessGrantStore: duration is capped at MAX_GRANT_HOURS", () => {
  const store = new AccessGrantStore();
  const g = store.start("thr_a", 1000, "test", 0);
  assert.strictEqual(g.expiresAt, MAX_GRANT_HOURS * H);
});

test("AccessGrantStore: rejects non-positive durations and missing thread", () => {
  const store = new AccessGrantStore();
  assert.throws(() => store.start("thr_a", 0, "test"), /positive/);
  assert.throws(() => store.start("thr_a", Number.NaN, "test"), /positive/);
  assert.throws(() => store.start("", 1, "test"), /thread/);
});

test("AccessGrantStore: grants are per thread; a new grant never ends another thread's", () => {
  const store = new AccessGrantStore();
  store.start("thr_a", 4, "gemini key", 0);
  store.start("thr_b", 1, "keyvault", H);
  assert.ok(store.activeFor("thr_a", H + 1));
  assert.ok(store.activeFor("thr_b", H + 1));
  assert.deepEqual(store.list(H + 1).map((g) => g.threadId), ["thr_b", "thr_a"]);
  // Each keeps its own expiry: thr_b ends at 2h, thr_a runs on to 4h.
  assert.strictEqual(store.activeFor("thr_b", 2 * H), null);
  assert.ok(store.activeFor("thr_a", 2 * H));
  assert.strictEqual(store.remainingMs(undefined, 3 * H), H);
  // Re-granting a thread replaces only that thread's grant.
  store.start("thr_a", 8, "renewed", 3 * H);
  assert.strictEqual(store.activeFor("thr_a", 3 * H)!.expiresAt, 11 * H);
});

test("AccessGrantStore: revoke ends one thread's grant, revokeAll ends every grant", () => {
  const store = new AccessGrantStore();
  store.start("thr_a", 4, "a", 0);
  store.start("thr_b", 4, "b", 0);
  assert.strictEqual(store.revoke("thr_a", 1)?.threadId, "thr_a");
  assert.strictEqual(store.activeFor("thr_a", 1), null);
  assert.ok(store.activeFor("thr_b", 1));
  assert.strictEqual(store.revoke("thr_a", 1), null);
  assert.deepEqual(store.revokeAll(1).map((g) => g.threadId), ["thr_b"]);
  assert.deepEqual(store.list(1), []);
});
