import test from "node:test";
import assert from "node:assert/strict";
import plugin from "../server.ts";
import { BitwardenRunner, type BwExecutor } from "../lib/bw-runner.ts";
import { BitwardenSessionStore } from "../lib/session-store.ts";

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
      return { stdout: "", stderr: "mock-empty", exitCode: 0 };
    }
    return next;
  }
}

function createMockBbApi() {
  let registeredCli: any = null;
  const mockApi: any = {
    cli: {
      register(def: any) {
        registeredCli = def;
      },
    },
    ui: {
      async requestInput() {
        return { outcome: "submitted", value: { approved: true, selectedItemId: "test-item-1" } };
      },
    },
  };
  plugin(mockApi);
  return { registeredCli };
}

test("server: registers bitwarden command and displays help", async () => {
  const { registeredCli } = createMockBbApi();
  assert.ok(registeredCli);
  assert.strictEqual(registeredCli.name, "bitwarden");

  const res = await registeredCli.run(["--help"], { threadId: "thr_123" });
  assert.strictEqual(res.exitCode, 0);
  assert.match(res.stdout, /Bitwarden Credential Broker/);
  assert.match(res.stdout, /bb bitwarden request/);
  assert.match(res.stdout, /bb bitwarden request-item/);
  assert.match(res.stdout, /bb bitwarden create-account/);
});

test("server: status subcommand checks installation and vault state", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["status"], { threadId: "thr_123" });
  // Should run against the system bw which is installed
  assert.strictEqual(res.exitCode, 0);
  assert.match(res.stdout, /Bitwarden CLI: Installed/);
  assert.match(res.stdout, /Vault State:/);
});

test("server: lock subcommand clears session store", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["lock"], { threadId: "thr_123" });
  assert.strictEqual(res.exitCode, 0);
  assert.match(res.stdout, /Bitwarden vault locked/);
});

test("server: request rejects invalid origin", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["request", "http://insecure.com", "Testing"], { threadId: "thr_123" });
  assert.strictEqual(res.exitCode, 1);
  assert.match(res.stderr, /Only https: origins are supported/);
});

test("server: request requires thread context", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["request", "https://example.com", "Testing"], {});
  assert.strictEqual(res.exitCode, 1);
  assert.match(res.stderr, /Run in a bb thread/);
});

test("server: create-account rejects missing --username flag", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["create-account", "https://example.com", "Register account"], { threadId: "thr_123" });
  assert.strictEqual(res.exitCode, 1);
  assert.match(res.stderr, /Missing required --username flag/);
});

test("server: request-item requires thread context", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["request-item", "business card", "Book flight"], {});
  assert.strictEqual(res.exitCode, 1);
  assert.match(res.stderr, /Run in a bb thread/);
});

test("server: request-item requires purpose", async () => {
  const { registeredCli } = createMockBbApi();
  const res = await registeredCli.run(["request-item"], { threadId: "thr_123" });
  assert.strictEqual(res.exitCode, 1);
  assert.match(res.stderr, /Usage:/);
});
