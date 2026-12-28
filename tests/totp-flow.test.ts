// End-to-end command flows for TOTP hand-out and blanket access, with a mocked
// `bw`, a mocked clock, and the audit log redirected to a temporary HOME.
import test, { afterEach, beforeEach, mock } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const HOME = mkdtempSync(join(tmpdir(), "bw-broker-test-"));
process.env.HOME = HOME;
const AUDIT_LOG = join(HOME, ".bb", "logs", "bitwarden-broker-audit.jsonl");

// Dynamic imports: server.ts fixes the audit log path from HOME when it loads,
// so HOME must point at the temp dir first (static imports are hoisted).
const { default: plugin } = await import("../server.ts");
const { globalBwRunner } = await import("../lib/bw-runner.ts");
const { globalSessionStore } = await import("../lib/session-store.ts");
const { globalAccessGrant } = await import("../lib/access-grant.ts");
const { parseTotpSeed, totpCodeAt } = await import("../lib/totp.ts");

const SECRET = "JBSWY3DPEHPK3PXP";
const SEED = `otpauth://totp/Example:me?secret=${SECRET}&issuer=Example`;
const ITEM = {
  id: "item-totp",
  type: 1,
  name: "accounts.example.com",
  login: {
    username: "me@example.com", password: "pw-Secret-123", totp: SEED, uris: [{ uri: "https://accounts.example.com" }],
    fido2Credentials: [{ rpId: "accounts.example.com", userName: "me@example.com" }],
  },
};
const STEP_START = 30_000 * 59_833_334;
const STEP = STEP_START / 30_000;
const config = parseTotpSeed(SEED);
const codeAt = (step: number) => totpCodeAt(config, step);

// Test seam: swap the global runner's private `bw` executor for a canned vault.
(globalBwRunner as unknown as { executor: unknown }).executor = {
  async exec(args: string[]) {
    const ok = (value: unknown) => ({ stdout: JSON.stringify(value), stderr: "", exitCode: 0 });
    if (args[0] === "sync") return { stdout: "Syncing complete.", stderr: "", exitCode: 0 };
    if (args[0] === "list" && args[1] === "items") return ok([ITEM]);
    if (args[0] === "get" && args[1] === "item" && args[2] === ITEM.id) return ok(ITEM);
    return { stdout: "", stderr: `unexpected bw ${args.slice(0, 2).join(" ")}`, exitCode: 1 };
  },
};

interface Harness {
  cli: { run(argv: string[], ctx: { threadId?: string }): Promise<{ exitCode: number; stdout?: string; stderr?: string }> };
  cards: Array<{ rendererId: string; payload: unknown; timeoutMs?: number }>;
  rpcs: Array<{ method: string; input: Record<string, unknown> }>;
  logs: string[];
}

/** An `answer` returning this closes the card the way bb does when its caller aborts it. */
const WITHDRAWN = Symbol("withdrawn");

function harness(answer: (rendererId: string, signal?: AbortSignal) => unknown, rpc?: (method: string, input: Record<string, unknown>) => unknown): Harness {
  let cli: Harness["cli"] | undefined;
  const h = { cards: [], rpcs: [], logs: [] } as unknown as Harness;
  plugin({
    cli: { register: (def: Harness["cli"]) => { cli = def; } },
    ui: {
      async requestInput(req: { rendererId: string; payload: unknown; timeoutMs?: number }, opts?: { signal?: AbortSignal }) {
        h.cards.push({ rendererId: req.rendererId, payload: req.payload, timeoutMs: req.timeoutMs });
        const value = await answer(req.rendererId, opts?.signal);
        return value === WITHDRAWN ? { outcome: "cancelled", reason: "request-aborted" } : { outcome: "submitted", value };
      },
    },
    sdk: {
      plugins: {
        async callRpc(req: { method: string; input: Record<string, unknown> }) {
          h.rpcs.push({ method: req.method, input: req.input });
          if (!rpc) throw new Error("no AI Browser in this test");
          return rpc(req.method, req.input);
        },
      },
    },
  } as never);
  h.cli = cli!;
  for (const level of ["log", "info", "warn", "error"] as const) {
    mock.method(console, level, (...args: unknown[]) => { h.logs.push(args.map(String).join(" ")); });
  }
  return h;
}

const auditEntries = () =>
  existsSync(AUDIT_LOG) ? readFileSync(AUDIT_LOG, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
const approveItem = () => ({ approved: true, selectedItemId: ITEM.id });

function assertNoSecrets(text: string, codes: string[]) {
  assert.ok(!text.includes(SECRET), "seed leaked");
  assert.ok(!text.includes("otpauth://"), "seed URI leaked");
  for (const code of codes) assert.ok(!text.includes(code), "code leaked");
}

beforeEach(() => {
  rmSync(AUDIT_LOG, { force: true });
  globalAccessGrant.revokeAll();
});
afterEach(() => {
  mock.restoreAll();
  mock.timers.reset();
  globalSessionStore.lock();
});

function at(ms: number) {
  mock.timers.enable({ apis: ["Date"], now: ms });
  globalSessionStore.setSession("session-token");
}

test("request: a login disclosure near the step end carries the current code, its expiry and the next code", async () => {
  at(STEP_START + 25_000);
  const h = harness(() => approveItem());
  const res = await h.cli.run(["request", "https://accounts.example.com", "2FA sign-in", "--type", "login"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  const out = JSON.parse(res.stdout!);
  assert.equal(out.totp, codeAt(STEP));
  assert.equal(out.totpExpiresAt, new Date(STEP_START + 30_000).toISOString());
  assert.deepEqual(out.totpNext, {
    code: codeAt(STEP + 1),
    validFrom: new Date(STEP_START + 30_000).toISOString(),
    expiresAt: new Date(STEP_START + 60_000).toISOString(),
  });
  assertNoSecrets(res.stdout!, []);
  assert.equal(h.cards.length, 1);

  const entries = auditEntries();
  assert.equal(entries.length, 1);
  assert.equal(entries[0].event, "disclosed");
  assert.equal(entries[0].approval, "per-item");
  assert.equal(entries[0].totpNext, true);
  assertNoSecrets(readFileSync(AUDIT_LOG, "utf8"), [codeAt(STEP), codeAt(STEP + 1)]);
  assertNoSecrets(h.logs.join("\n"), [codeAt(STEP), codeAt(STEP + 1)]);
});

test("request: with plenty of time left there is no next code", async () => {
  at(STEP_START + 3_000);
  const h = harness(() => approveItem());
  const out = JSON.parse((await h.cli.run(["request", "https://accounts.example.com", "2FA", "--type", "login"], { threadId: "thr_a" })).stdout!);
  assert.equal(out.totp, codeAt(STEP));
  assert.equal(out.totpNext, undefined);
});

test("request-totp: per-item approval returns a fresh code and logs the disclosure without it", async () => {
  at(STEP_START + 12_000);
  const h = harness(() => approveItem());
  const res = await h.cli.run(["request-totp", "https://accounts.example.com", "2FA", "--id", ITEM.id], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  const out = JSON.parse(res.stdout!);
  assert.equal(out.code, codeAt(STEP));
  assert.equal(out.expiresAt, new Date(STEP_START + 30_000).toISOString());
  assert.equal(out.next, undefined);
  assertNoSecrets(res.stdout!, []);
  assert.equal(h.cards.length, 1);
  assert.equal(h.rpcs.length, 0, "no AI Browser call without --tab-id");

  const [entry] = auditEntries();
  assert.equal(entry.event, "totp_disclosed");
  assert.equal(entry.approval, "per-item");
  assert.equal(entry.itemId, ITEM.id);
  assert.equal(entry.expiresAt, out.expiresAt);
  assertNoSecrets(readFileSync(AUDIT_LOG, "utf8"), [out.code]);
  assertNoSecrets(h.logs.join("\n"), [out.code]);
});

test("request-totp: under blanket access there is no card, and the next code is added near the boundary", async () => {
  at(STEP_START + 26_000);
  globalAccessGrant.start("thr_a", 24, "test");
  const h = harness(() => assert.fail("no card expected under blanket access"));
  const res = await h.cli.run(["request-totp", "https://accounts.example.com", "2FA", "--id", ITEM.id], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  const out = JSON.parse(res.stdout!);
  assert.equal(out.code, codeAt(STEP));
  assert.equal(out.next.code, codeAt(STEP + 1));
  assert.equal(h.cards.length, 0);
  const [entry] = auditEntries();
  assert.equal(entry.approval, "blanket");
  assert.equal(entry.next, true);
  assertNoSecrets(readFileSync(AUDIT_LOG, "utf8"), [codeAt(STEP), codeAt(STEP + 1)]);
});

test("request-totp: a grant for another thread still needs the card", async () => {
  at(STEP_START + 1_000);
  globalAccessGrant.start("thr_other", 24, "test");
  const h = harness(() => approveItem());
  const res = await h.cli.run(["request-totp", "https://accounts.example.com", "2FA", "--id", ITEM.id], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  assert.equal(h.cards.length, 1);
});

test("request-totp --tab-id: arms the tab and types the code into it", async () => {
  at(STEP_START + 4_000);
  globalAccessGrant.start("thr_a", 24, "test");
  const h = harness(() => assert.fail("no card expected"), (method, input) =>
    method === "armTotp"
      ? { tabId: input.tabId, totp: { state: "armed", expiresAt: new Date(STEP_START + 4_000 + 300_000).toISOString() } }
      : { tabId: input.tabId, filled: true, fields: 1 });
  const res = await h.cli.run(["request-totp", "https://accounts.example.com", "2FA", "--id", ITEM.id, "--tab-id", "thr_a:tab-1"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  const out = JSON.parse(res.stdout!);
  assert.equal(out.code, codeAt(STEP));
  assert.equal(out.filled, true);
  assert.equal(out.tabId, "thr_a:tab-1");
  assert.deepEqual(h.rpcs.map((r) => r.method), ["armTotp", "fillOneTimeCode"]);
  assert.equal(h.rpcs[0]!.input.ttlSeconds, 300);
  assert.deepEqual(h.rpcs[1]!.input, { threadId: "thr_a", tabId: "thr_a:tab-1", code: codeAt(STEP) });
  assertNoSecrets(res.stdout!, []);
  const [entry] = auditEntries();
  assert.equal(entry.filled, true);
  assert.equal(entry.tabId, "thr_a:tab-1");
  assertNoSecrets(readFileSync(AUDIT_LOG, "utf8"), [codeAt(STEP)]);
});

test("request-totp --tab-id: a failed fill is reported, with the code redacted from the reason", async () => {
  at(STEP_START + 4_000);
  globalAccessGrant.start("thr_a", 24, "test");
  const h = harness(() => assert.fail("no card expected"), (method, input) => {
    if (method === "armTotp") return { tabId: input.tabId, totp: { state: "armed", expiresAt: new Date(STEP_START + 300_000).toISOString() } };
    throw new Error(`daemon choked on ${String(input.code)}`);
  });
  const res = await h.cli.run(["request-totp", "https://accounts.example.com", "2FA", "--id", ITEM.id, "--tab-id", "thr_a:tab-1"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  const out = JSON.parse(res.stdout!);
  assert.equal(out.filled, false);
  assert.equal(out.fillError, "daemon choked on [code]");
  assert.equal(auditEntries()[0].filled, false);
});

test("request-access --hours 24: grants 24 h and keeps the vault session for the grant", async () => {
  at(STEP_START);
  const h = harness((rendererId) => (rendererId === "bitwarden-grant" ? { approved: true, hours: 24 } : assert.fail(rendererId)));
  const res = await h.cli.run(["request-access", "--hours", "24", "Hetzner 2FA"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  assert.match(res.stdout!, /\(24h\)/);
  assert.deepEqual(h.cards[0]!.payload, { threadId: "thr_a", purpose: "Hetzner 2FA", hours: 24, maxHours: 24 });
  assert.equal(globalAccessGrant.activeFor("thr_a")!.expiresAt - STEP_START, 24 * 3_600_000);
  assert.equal(globalSessionStore.getRemainingTtlMs(), 24 * 3_600_000);
  const [entry] = auditEntries();
  assert.equal(entry.event, "grant_started");
  assert.equal(entry.hours, 24);
  assert.equal(entry.requestedHours, 24);
});

test("request-access: a duration shortened on the card is reported, not silently granted", async () => {
  at(STEP_START);
  const h = harness(() => ({ approved: true, hours: 1 }));
  const res = await h.cli.run(["request-access", "--hours", "24", "Hetzner 2FA"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  assert.match(res.stdout!, /\(1h; 24h was requested, the approval card was submitted with 1h\)/);
  assert.equal(globalAccessGrant.activeFor("thr_a")!.expiresAt - STEP_START, 3_600_000);
  assert.equal(auditEntries()[0].requestedHours, 24);
});

test("request-access: a duration the owner chose on the card is granted and attributed to them", async () => {
  at(STEP_START);
  const h = harness(() => ({ approved: true, hours: 4, changedByUser: true }));
  const res = await h.cli.run(["request-access", "--hours", "24", "Hetzner 2FA"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  assert.match(res.stdout!, /\(4h; 24h was requested, the owner chose 4h on the approval card\)/);
  assert.equal(globalAccessGrant.activeFor("thr_a")!.expiresAt - STEP_START, 4 * 3_600_000);
  const [entry] = auditEntries();
  assert.equal(entry.changedByUser, true);
  assert.equal(entry.hours, 4);
});

test("request: one login request also arms the thread's AI Browser tab with the TOTP (no second request)", async () => {
  at(STEP_START + 25_000);
  const h = harness(() => approveItem(), (method, input) => {
    if (method === "status") return { active: true, tabId: "thr_a:tab-7" };
    if (method === "armTotp") return { tabId: input.tabId, totp: { state: "armed", expiresAt: new Date(STEP_START + 25_000 + 600_000).toISOString() } };
    throw new Error(`unexpected ${method}`);
  });
  const res = await h.cli.run(["request", "https://accounts.example.com", "Sign in with 2FA", "--type", "login"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 0, res.stderr);
  const out = JSON.parse(res.stdout!);
  assert.equal(out.password, ITEM.login.password);
  assert.deepEqual(out.totpLive, { tabId: "thr_a:tab-7", armedUntil: new Date(STEP_START + 625_000).toISOString(), secret: "totp_code" });
  assert.deepEqual(h.rpcs.map((r) => r.method), ["status", "armTotp"]);
  assert.deepEqual(h.rpcs[0]!.input, { threadId: "thr_a" });
  assert.equal(h.rpcs[1]!.input.ttlSeconds, 600);
  assert.equal(h.rpcs[1]!.input.seed, SEED, "the seed goes only to the AI Browser");
  assert.match(JSON.stringify(h.cards[0]!.payload), /TOTP goes to this thread's AI Browser for 10 min/);
  assertNoSecrets(res.stdout!, []);
  const [entry] = auditEntries();
  assert.equal(entry.totpTabId, "thr_a:tab-7");
  assertNoSecrets(readFileSync(AUDIT_LOG, "utf8"), [codeAt(STEP), codeAt(STEP + 1)]);
  assertNoSecrets(h.logs.join("\n"), [codeAt(STEP), codeAt(STEP + 1)]);
});

test("request: without an AI Browser tab nothing is armed and no tab is opened", async () => {
  at(STEP_START + 5_000);
  const h = harness(() => approveItem(), (method) => (method === "status" ? { active: false } : assert.fail(`unexpected ${method}`)));
  const out = JSON.parse((await h.cli.run(["request", "https://accounts.example.com", "2FA", "--type", "login"], { threadId: "thr_a" })).stdout!);
  assert.equal(out.totpLive, undefined);
  assert.equal(out.totp, codeAt(STEP));
  assert.deepEqual(h.rpcs.map((r) => r.method), ["status"]);
});

test("request-access: grants are per thread; a second thread's grant leaves the first one running", async () => {
  at(STEP_START);
  const h = harness(() => ({ approved: true, hours: 4 }));
  assert.equal((await h.cli.run(["request-access", "--hours", "4", "Gemini key"], { threadId: "thr_gemini" })).exitCode, 0);
  mock.timers.setTime(STEP_START + 3_600_000);
  const h2 = harness(() => ({ approved: true, hours: 1 }));
  assert.equal((await h2.cli.run(["request-access", "--hours", "1", "Key vault"], { threadId: "thr_keyvault" })).exitCode, 0);

  assert.equal(globalAccessGrant.activeFor("thr_gemini")!.expiresAt, STEP_START + 4 * 3_600_000);
  assert.equal(globalAccessGrant.activeFor("thr_keyvault")!.expiresAt, STEP_START + 2 * 3_600_000);
  // The vault session follows the longest grant, not the newest one.
  assert.equal(globalSessionStore.getRemainingTtlMs(), 3 * 3_600_000);
  assert.deepEqual(auditEntries().filter((e) => e.event === "grant_started").map((e) => e.threadId), ["thr_gemini", "thr_keyvault"]);

  // Revoking in one thread ends only that thread's grant.
  const res = await h2.cli.run(["revoke"], { threadId: "thr_keyvault" });
  assert.match(res.stdout!, /revoked for thr_keyvault\./);
  assert.equal(globalAccessGrant.activeFor("thr_keyvault"), null);
  assert.ok(globalAccessGrant.activeFor("thr_gemini"));
});

test("session: another thread's per-item request never shortens the vault session below a live grant", async () => {
  at(STEP_START);
  globalAccessGrant.start("thr_gemini", 4, "Gemini key");
  const h = harness(() => approveItem());
  mock.timers.setTime(STEP_START + 600_000);
  assert.equal((await h.cli.run(["request", "https://accounts.example.com", "login", "--type", "login"], { threadId: "thr_other" })).exitCode, 0);
  assert.equal(h.cards.length, 1, "thr_other has no grant, so it still gets a card");
  assert.equal(globalSessionStore.getRemainingTtlMs(), 4 * 3_600_000 - 600_000);
  mock.timers.setTime(STEP_START + 3 * 3_600_000);
  assert.ok(globalSessionStore.getSession(), "vault still unlocked 3 h in, inside thr_gemini's grant");
});

test("request-passkey: the per-item card names the asking thread and stays up for a day, also under a grant", async () => {
  at(STEP_START);
  globalAccessGrant.start("thr_a", 24, "test");
  const h = harness(() => ({ selectedItemId: ITEM.id, approved: false }));
  const res = await h.cli.run(["request-passkey", "https://accounts.example.com", "sign in"], { threadId: "thr_a" });
  assert.equal(res.exitCode, 1);
  assert.equal(h.cards.length, 1);
  assert.equal(h.cards[0]!.timeoutMs, 24 * 3_600_000);
  assert.equal((h.cards[0]!.payload as { threadId: string }).threadId, "thr_a");
});

test("cards: unlock, grant and item cards stay up for a day so a thread can post once and wait", async () => {
  at(STEP_START);
  globalSessionStore.lock();
  const h = harness((rendererId) => {
    if (rendererId === "bitwarden-unlock") {
      globalSessionStore.setSession("session-token"); // what a submitted unlock does, without a real `bw unlock`
      return WITHDRAWN;
    }
    return rendererId === "bitwarden-grant" ? { approved: true, hours: 4 } : approveItem();
  });
  assert.equal((await h.cli.run(["request-access", "--hours", "4", "test"], { threadId: "thr_a" })).exitCode, 0);
  globalAccessGrant.revokeAll();
  assert.equal((await h.cli.run(["request", "https://accounts.example.com", "login", "--type", "login"], { threadId: "thr_a" })).exitCode, 0);
  assert.deepEqual(h.cards.map((c) => c.rendererId), ["bitwarden-unlock", "bitwarden-grant", "bitwarden-select-item"]);
  for (const card of h.cards) assert.equal(card.timeoutMs, 24 * 3_600_000, card.rendererId);
});

test("unlock: when another thread unlocks the vault, this thread's pending unlock card is withdrawn and the request goes on", async () => {
  at(STEP_START);
  globalSessionStore.lock();
  const cardUp = Promise.withResolvers<AbortSignal>();
  const h = harness((rendererId, signal) => {
    if (rendererId !== "bitwarden-unlock") return approveItem();
    cardUp.resolve(signal!);
    const withdrawn = Promise.withResolvers<symbol>();
    signal!.addEventListener("abort", () => withdrawn.resolve(WITHDRAWN), { once: true });
    return withdrawn.promise;
  });
  const pending = h.cli.run(["request", "https://accounts.example.com", "login", "--type", "login"], { threadId: "thr_b" });
  const signal = await cardUp.promise;
  assert.equal(signal.aborted, false);
  globalSessionStore.setSession("unlocked-by-thr_a"); // thr_a's unlock card was submitted
  const res = await pending;
  assert.equal(res.exitCode, 0, res.stderr);
  assert.equal(signal.aborted, true, "thr_b's unlock card was withdrawn");
  assert.equal(JSON.parse(res.stdout!).username, ITEM.login.username);
  assert.deepEqual(h.cards.map((c) => c.rendererId), ["bitwarden-unlock", "bitwarden-select-item"]);
});
