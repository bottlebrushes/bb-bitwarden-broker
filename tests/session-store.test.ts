import { test, mock } from "node:test";
import assert from "node:assert/strict";
import { BitwardenSessionStore } from "../lib/session-store.ts";

test("BitwardenSessionStore: stores and retrieves session token", () => {
  const store = new BitwardenSessionStore(60_000);
  assert.strictEqual(store.getSession(), null);
  assert.strictEqual(store.getRemainingTtlMs(), 0);

  store.setSession("test-token-12345");
  assert.strictEqual(store.getSession(), "test-token-12345");
  assert.ok(store.getRemainingTtlMs() > 50_000);
});

test("BitwardenSessionStore: auto-locks after TTL expires with mock timer", () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"] });
  try {
    const store = new BitwardenSessionStore(1000);
    store.setSession("short-lived-token");
    assert.strictEqual(store.getSession(), "short-lived-token");

    mock.timers.tick(1500);
    assert.strictEqual(store.getSession(), null);
    assert.strictEqual(store.getRemainingTtlMs(), 0);
  } finally {
    mock.timers.reset();
  }
});

test("BitwardenSessionStore: touch extends session TTL", () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"] });
  try {
    const store = new BitwardenSessionStore(1000);
    store.setSession("touch-token");

    mock.timers.tick(600);
    store.touch(2000);
    assert.ok(store.getRemainingTtlMs() > 1000);

    mock.timers.tick(1500);
    assert.strictEqual(store.getSession(), "touch-token");

    mock.timers.tick(600);
    assert.strictEqual(store.getSession(), null);
  } finally {
    mock.timers.reset();
  }
});

test("BitwardenSessionStore: lock explicitly clears session immediately", () => {
  const store = new BitwardenSessionStore(60_000);
  store.setSession("to-be-locked");
  assert.strictEqual(store.getSession(), "to-be-locked");

  store.lock();
  assert.strictEqual(store.getSession(), null);
  assert.strictEqual(store.getRemainingTtlMs(), 0);
});

test("BitwardenSessionStore: rejects invalid token", () => {
  const store = new BitwardenSessionStore(60_000);
  assert.throws(() => store.setSession(""), /Invalid session token/);
  const untypedStore = store as unknown as { setSession: (val: unknown) => void };
  assert.throws(() => untypedStore.setSession(null), /Invalid session token/);
});
