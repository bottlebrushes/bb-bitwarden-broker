import test from "node:test";
import assert from "node:assert/strict";
import { BitwardenRunner, splitSessionArg, type BwExecutor } from "../lib/bw-runner.ts";

class MockBwExecutor implements BwExecutor {
  calls: Array<{ args: string[]; input?: string }> = [];
  responses: Array<{ stdout: string; stderr: string; exitCode: number }> = [];

  pushResponse(res: { stdout?: string; stderr?: string; exitCode?: number }) {
    this.responses.push({
      stdout: res.stdout || "",
      stderr: res.stderr || "",
      exitCode: res.exitCode ?? 0,
    });
  }

  async exec(args: string[], input?: string) {
    this.calls.push({ args, input });
    const next = this.responses.shift();
    if (!next) {
      throw new Error(`MockBwExecutor: no response queued for args: ${args.join(" ")}`);
    }
    return next;
  }
}

test("BitwardenRunner: generatePassword produces high-entropy strings", () => {
  const runner = new BitwardenRunner(new MockBwExecutor());
  const pass1 = runner.generatePassword(24);
  const pass2 = runner.generatePassword(24);

  assert.strictEqual(pass1.length, 24);
  assert.strictEqual(pass2.length, 24);
  assert.notStrictEqual(pass1, pass2);
  assert.match(pass1, /[A-Za-z0-9!@#$%^&*()-_=+[\]{}]/);
});

test("BitwardenRunner: checkInstalled returns boolean", async () => {
  const mockExec = new MockBwExecutor();
  mockExec.pushResponse({ stdout: "2026.9.0", exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);

  assert.strictEqual(await runner.checkInstalled(), true);
  assert.deepStrictEqual(mockExec.calls[0]?.args, ["--version"]);

  mockExec.pushResponse({ stderr: "not found", exitCode: 127 });
  assert.strictEqual(await runner.checkInstalled(), false);
});

test("BitwardenRunner: getStatus parses status json", async () => {
  const mockExec = new MockBwExecutor();
  mockExec.pushResponse({
    stdout: JSON.stringify({
      serverUrl: "https://vault.bitwarden.com",
      lastSync: "2026-09-18T12:00:00Z",
      status: "unlocked",
    }),
  });
  const runner = new BitwardenRunner(mockExec);
  const status = await runner.getStatus();

  assert.strictEqual(status.status, "unlocked");
  assert.strictEqual(status.serverUrl, "https://vault.bitwarden.com");
  assert.strictEqual(status.lastSync, "2026-09-18T12:00:00Z");
});

test("BitwardenRunner: unlock pipes master password and captures session", async () => {
  const mockExec = new MockBwExecutor();
  mockExec.pushResponse({ stdout: "session_token_xyz123\n", exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);

  const token = await runner.unlock("mySecretMasterPassword");
  assert.strictEqual(token, "session_token_xyz123");
  assert.strictEqual(mockExec.calls[0]?.input, "mySecretMasterPassword\n");
  assert.deepStrictEqual(mockExec.calls[0]?.args, ["unlock", "--raw"]);

  mockExec.pushResponse({ stderr: "Invalid master password.", exitCode: 1 });
  await assert.rejects(() => runner.unlock("wrongPass"), /Invalid master password/);
});

test("BitwardenRunner: listItemsForOrigin parses vault items", async () => {
  const mockExec = new MockBwExecutor();
  const sampleItems = [
    {
      id: "item-1",
      name: "PostHog Main",
      revisionDate: "2026-09-10T10:00:00Z",
      login: {
        username: "khenderson@nationaldeliverysolutions.com",
        uris: [{ uri: "https://us.posthog.com" }],
      },
    },
    {
      id: "item-2",
      name: "PostHog Secondary",
      login: {
        username: "dev@example.com",
      },
    },
  ];
  mockExec.pushResponse({ stdout: JSON.stringify(sampleItems), exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);

  const items = await runner.listItemsForOrigin("https://us.posthog.com", "sess-123");
  assert.strictEqual(items.length, 2);
  assert.strictEqual(items[0]?.id, "item-1");
  assert.strictEqual(items[0]?.username, "khenderson@nationaldeliverysolutions.com");
  assert.strictEqual(items[1]?.username, "dev@example.com");
  assert.deepStrictEqual(items[1]?.uris, []);
});

test("BitwardenRunner: getTotpSeed retrieves login.totp from the item without bw get totp", async () => {
  const mockExec = new MockBwExecutor();
  const seed = "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP";
  mockExec.pushResponse({ stdout: JSON.stringify({ id: "item-1", name: "Test", login: { totp: seed } }), exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);
  const result = await runner.getTotpSeed("item-1", "sess-123");
  assert.equal(result.name, "Test");
  assert.equal(result.totp, seed);
  assert.deepEqual(mockExec.calls.map((call) => call.args.slice(0, 2)), [["get", "item"]]);
});

test("BitwardenRunner: createLoginItem creates base64 item and returns ID", async () => {
  const mockExec = new MockBwExecutor();
  mockExec.pushResponse({
    stdout: JSON.stringify({ id: "new-item-uuid-999" }),
    exitCode: 0,
  });
  const runner = new BitwardenRunner(mockExec);

  const res = await runner.createLoginItem({
    name: "Test Entry",
    origin: "https://example.com",
    username: "newuser@example.com",
    password: "PasswordXYZ!",
    notes: "Staged item note",
  }, "sess-123");

  assert.strictEqual(res.id, "new-item-uuid-999");
  assert.strictEqual(mockExec.calls[0]?.args[0], "create");
  assert.strictEqual(mockExec.calls[0]?.args[1], "item");
  // the base64 payload goes on stdin, never in argv
  assert.deepEqual(mockExec.calls[0]?.args, ["create", "item", "--session", "sess-123"]);
  const b64 = mockExec.calls[0]?.input;
  assert.ok(b64);
  const decoded = JSON.parse(Buffer.from(b64, "base64").toString("utf8"));
  assert.strictEqual(decoded.name, "Test Entry");
  assert.strictEqual(decoded.login.username, "newuser@example.com");
  assert.strictEqual(decoded.login.password, "PasswordXYZ!");
});

test("BitwardenRunner: searchItems lists and filters items by type", async () => {
  const mockExec = new MockBwExecutor();
  const sampleVault = [
    {
      id: "card-1",
      type: 3,
      name: "Business Visa",
      card: {
        cardholderName: "Ada Lovelace",
        brand: "Visa",
        number: "4111222233334444",
        expMonth: "12",
        expYear: "2028",
        code: "999",
      },
    },
    {
      id: "login-1",
      type: 1,
      name: "Air France",
      login: {
        username: "ada@example.com",
        password: "SecretPassword!",
      },
    },
    {
      id: "note-1",
      type: 2,
      name: "Server Backup Keys",
      notes: "backup-ssh-key",
    },
  ];

  mockExec.pushResponse({ stdout: JSON.stringify(sampleVault), exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);

  const allItems = await runner.searchItems("business", "sess-123");
  assert.strictEqual(allItems.length, 3);
  assert.strictEqual(allItems[0]?.type, "card");
  assert.strictEqual(allItems[0]?.subtitle, "•••• 4444 (Visa) — Ada Lovelace");
  assert.strictEqual(allItems[1]?.type, "login");
  assert.strictEqual(allItems[2]?.type, "note");

  // Test with typeFilter = "card"
  mockExec.pushResponse({ stdout: JSON.stringify(sampleVault), exitCode: 0 });
  const cardItems = await runner.searchItems("", "sess-123", "card");
  assert.strictEqual(cardItems.length, 1);
  assert.strictEqual(cardItems[0]?.id, "card-1");
  assert.strictEqual(cardItems[0]?.type, "card");
});

test("BitwardenRunner: getDisclosedItem retrieves full credit card details", async () => {
  const mockExec = new MockBwExecutor();
  const sampleCard = {
    id: "card-1",
    type: 3,
    name: "Business Amex",
    notes: "Corporate card for travel",
    card: {
      cardholderName: "Ada Lovelace",
      brand: "Amex",
      number: "378282246310005",
      expMonth: "08",
      expYear: "2029",
      code: "1234",
    },
    fields: [
      { name: "BillingZip", value: "75001" },
    ],
  };
  mockExec.pushResponse({ stdout: JSON.stringify(sampleCard), exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);

  const disclosed = await runner.getDisclosedItem("card-1", "sess-123");
  assert.strictEqual(disclosed.type, "card");
  assert.strictEqual(disclosed.id, "card-1");
  assert.strictEqual(disclosed.name, "Business Amex");
  assert.strictEqual(disclosed.card?.cardholderName, "Ada Lovelace");
  assert.strictEqual(disclosed.card?.brand, "Amex");
  assert.strictEqual(disclosed.card?.number, "378282246310005");
  assert.strictEqual(disclosed.card?.expMonth, "08");
  assert.strictEqual(disclosed.card?.expYear, "2029");
  assert.strictEqual(disclosed.card?.code, "1234");
  assert.strictEqual(disclosed.notes, "Corporate card for travel");
  assert.deepStrictEqual(disclosed.fields, { BillingZip: "75001" });
});

test("BitwardenRunner: getDisclosedItem retrieves secure note", async () => {
  const mockExec = new MockBwExecutor();
  const sampleNote = {
    id: "note-1",
    type: 2,
    name: "API Secret Key",
    notes: "sk_live_1234567890abcdef",
  };
  mockExec.pushResponse({ stdout: JSON.stringify(sampleNote), exitCode: 0 });
  const runner = new BitwardenRunner(mockExec);

  const disclosed = await runner.getDisclosedItem("note-1", "sess-123");
  assert.strictEqual(disclosed.type, "note");
  assert.strictEqual(disclosed.name, "API Secret Key");
  assert.strictEqual(disclosed.notes, "sk_live_1234567890abcdef");
});

test("splitSessionArg: the session key leaves argv for BW_SESSION", () => {
  assert.deepEqual(splitSessionArg(["get", "item", "x", "--session", "k"]), { argv: ["get", "item", "x"], session: "k" });
  assert.deepEqual(splitSessionArg(["status"]), { argv: ["status"], session: undefined });
});

test("BitwardenRunner: secure-note and note edits send the item on stdin, not argv", async () => {
  const mockExec = new MockBwExecutor();
  mockExec.pushResponse({ stdout: JSON.stringify({ id: "note-1" }) });
  const runner = new BitwardenRunner(mockExec);
  await runner.createSecureNoteItem({ name: "N", notes: "SECRET-NOTE-TEXT" }, "sess");
  const call = mockExec.calls[0]!;
  assert.ok(!call.args.some((a) => a.includes("SECRET") || Buffer.from(a, "base64").toString("utf8").includes("SECRET-NOTE-TEXT")));
  assert.ok(Buffer.from(call.input ?? "", "base64").toString("utf8").includes("SECRET-NOTE-TEXT"));
});
