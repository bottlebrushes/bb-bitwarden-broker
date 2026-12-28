import test from "node:test";
import assert from "node:assert/strict";
import { normalizeOrigin, isValidOrigin, isOriginMatch } from "../lib/origin-validator.ts";

test("normalizeOrigin: accepts valid HTTPS origins", () => {
  assert.strictEqual(normalizeOrigin("https://us.posthog.com"), "https://us.posthog.com");
  assert.strictEqual(normalizeOrigin("https://us.posthog.com/"), "https://us.posthog.com");
  assert.strictEqual(normalizeOrigin("https://localhost:8443"), "https://localhost:8443");
});

test("normalizeOrigin: rejects invalid origins", () => {
  assert.throws(() => normalizeOrigin("http://insecure.com"), /Only https: origins/);
  assert.throws(() => normalizeOrigin("ftp://example.com"), /Only https: origins/);
  assert.throws(() => normalizeOrigin("javascript:alert(1)"), /Invalid protocol/);
  assert.throws(() => normalizeOrigin("not-a-url"), /Invalid URL/);
  assert.throws(() => normalizeOrigin(""), /non-empty string/);
  assert.throws(() => normalizeOrigin("https://user:pass@example.com"), /embedded credentials/);
  assert.throws(() => normalizeOrigin("https://example.com/path/to/page"), /Supply only the origin root/);
  assert.throws(() => normalizeOrigin("https://example.com?query=1"), /search query/);
  assert.throws(() => normalizeOrigin("https://example.com#section"), /search query/);
});

test("isValidOrigin: checks validity boolean", () => {
  assert.strictEqual(isValidOrigin("https://example.com"), true);
  assert.strictEqual(isValidOrigin("http://example.com"), false);
  assert.strictEqual(isValidOrigin("https://example.com/subpath"), false);
});

test("isOriginMatch: matches domains and subdomains", () => {
  assert.strictEqual(isOriginMatch("https://us.posthog.com/login", "https://us.posthog.com"), true);
  assert.strictEqual(isOriginMatch("us.posthog.com", "https://us.posthog.com"), true);
  assert.strictEqual(isOriginMatch("posthog.com", "https://us.posthog.com"), true);
  assert.strictEqual(isOriginMatch("https://posthog.com", "https://us.posthog.com"), true);
  assert.strictEqual(isOriginMatch("https://app.posthog.com", "https://us.posthog.com"), true);
  assert.strictEqual(isOriginMatch("https://github.com", "https://us.posthog.com"), false);
  assert.strictEqual(isOriginMatch("malicious-posthog.com", "https://us.posthog.com"), false);
});
