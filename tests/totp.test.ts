import test from "node:test";
import assert from "node:assert/strict";
import { freshTotp, MIN_VALID_MS, parseTotpSeed, totpCodeAt, totpWindow, type TotpConfig } from "../lib/totp.ts";

const SEED = "otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example";
// Start of a 30 s step, so offsets below are seconds into that step.
const STEP_START = 30_000 * 59_833_334;
const STEP = STEP_START / 30_000;

for (const [algorithm, key, expected] of [
  ["sha1", "12345678901234567890", "94287082"],
  ["sha256", "12345678901234567890123456789012", "46119246"],
  ["sha512", "1234567890123456789012345678901234567890123456789012345678901234", "90693936"],
] as const) {
  test(`totp: RFC 6238 ${algorithm} vector at T=59`, () => {
    const config: TotpConfig = { key: Buffer.from(key), algorithm, digits: 8, period: 30, steam: false };
    assert.equal(totpCodeAt(config, 1), expected);
  });
}

test("totp: parses bare base32, otpauth parameters and steam seeds", () => {
  const bare = parseTotpSeed("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ");
  assert.deepEqual(bare.key, Buffer.from("12345678901234567890"));
  assert.equal(totpCodeAt({ ...bare, digits: 8 }, 1), "94287082");

  const uri = parseTotpSeed("otpauth://totp/X?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60");
  assert.equal(uri.algorithm, "sha256");
  assert.equal(uri.digits, 8);
  assert.equal(uri.period, 60);

  const steam = parseTotpSeed("steam://JBSWY3DPEHPK3PXP");
  assert.match(totpCodeAt(steam, STEP), /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
});

test("totp: an invalid seed fails without echoing it", () => {
  const bad = "otpauth://totp/X?secret=NOT*BASE32*SECRET";
  assert.throws(() => parseTotpSeed(bad), (err: Error) => !err.message.includes("NOT*BASE32*SECRET"));
});

test("totp: the code is valid for the whole step and expiresAt is the step end", () => {
  const config = parseTotpSeed(SEED);
  const w = totpWindow(config, STEP_START + 5_000);
  assert.equal(w.expiresAt, new Date(STEP_START + 30_000).toISOString());
  assert.equal(w.code, totpCodeAt(config, STEP));
  // Same code at the first and last millisecond of the step.
  assert.equal(totpWindow(config, STEP_START).code, w.code);
  assert.equal(totpWindow(config, STEP_START + 29_999).code, w.code);
  assert.notEqual(totpWindow(config, STEP_START + 30_000).code, w.code);
  assert.equal(w.next, undefined);
});

test("totp: the next step's code is added when fewer than 10 s remain", () => {
  const config = parseTotpSeed(SEED);
  // Exactly 10 s left: current code alone is good enough.
  assert.equal(totpWindow(config, STEP_START + 30_000 - MIN_VALID_MS).next, undefined);
  // 9.999 s and 1 ms left: next code included, valid from the current step's end.
  for (const offset of [30_000 - MIN_VALID_MS + 1, 29_999]) {
    const w = totpWindow(config, STEP_START + offset);
    assert.equal(w.code, totpCodeAt(config, STEP));
    assert.deepEqual(w.next, {
      code: totpCodeAt(config, STEP + 1),
      validFrom: new Date(STEP_START + 30_000).toISOString(),
      expiresAt: new Date(STEP_START + 60_000).toISOString(),
    });
    assert.equal(totpWindow(config, STEP_START + 30_000).code, w.next?.code);
  }
});

test("totp: freshTotp returns at once with >= 10 s left", async () => {
  const config = parseTotpSeed(SEED);
  const sleeps: number[] = [];
  const w = await freshTotp(config, { now: () => STEP_START + 20_000, sleep: async (ms) => { sleeps.push(ms); } });
  assert.deepEqual(sleeps, []);
  assert.equal(w.code, totpCodeAt(config, STEP));
  assert.equal(Date.parse(w.expiresAt) - (STEP_START + 20_000), 10_000);
});

test("totp: freshTotp waits out the step end and returns a full-step code", async () => {
  const config = parseTotpSeed(SEED);
  let clock = STEP_START + 25_000;
  const sleeps: number[] = [];
  const w = await freshTotp(config, { now: () => clock, sleep: async (ms) => { sleeps.push(ms); clock += ms; } });
  assert.equal(sleeps.length, 1);
  assert.ok(sleeps[0]! >= 5_000 && sleeps[0]! < 6_000);
  assert.equal(w.code, totpCodeAt(config, STEP + 1));
  assert.equal(w.expiresAt, new Date(STEP_START + 60_000).toISOString());
  assert.ok(Date.parse(w.expiresAt) - clock >= 29_000);
  assert.equal(w.next, undefined);
});
