import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createSign, createVerify, generateKeyPairSync } from "node:crypto";
import { credentialIdBytes, rpIdMatchesHost, toWebAuthnCredential } from "../lib/passkey.ts";
import { formatItemSummary } from "../lib/bw-runner.ts";

function bitwardenPasskey() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    publicKey,
    stored: {
      credentialId: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
      keyType: "public-key",
      keyAlgorithm: "ECDSA",
      keyCurve: "P-256",
      keyValue: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url"),
      rpId: "google.com",
      userHandle: Buffer.from([1, 2, 3, 250, 251, 252]).toString("base64url"),
      userName: "someone@gmail.com",
      counter: "0",
      discoverable: "true",
    },
  };
}

test("passkey: a GUID credential id becomes its 16 bytes in order", () => {
  assert.deepEqual(
    [...credentialIdBytes("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")],
    [0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0],
  );
});

test("passkey: an imported b64. credential id becomes its raw bytes", () => {
  const raw = Buffer.from([0xfb, 0xff, 0x00, 0x10, 0x3e, 0x3f, 0x7e]);
  assert.deepEqual(credentialIdBytes(`b64.${raw.toString("base64url")}`), raw);
  assert.throws(() => credentialIdBytes("not-a-guid"));
});

test("passkey: the converted private key signs for the stored public key", () => {
  const { stored, publicKey } = bitwardenPasskey();
  const cred = toWebAuthnCredential(stored);
  assert.match(cred.privateKey, /^[A-Za-z0-9+/]+=*$/);
  const key = createPrivateKey({ key: Buffer.from(cred.privateKey, "base64"), format: "der", type: "pkcs8" });
  const signature = createSign("SHA256").update("challenge").sign(key);
  assert.ok(createVerify("SHA256").update("challenge").verify(publicKey, signature));
  assert.deepEqual([...Buffer.from(cred.userHandle!, "base64")], [1, 2, 3, 250, 251, 252]);
  assert.equal(Buffer.from(cred.credentialId, "base64").length, 16);
  assert.equal(cred.rpId, "google.com");
  assert.equal(cred.signCount, 0);
  assert.equal(cred.backupEligibility, true);
});

test("passkey: keys other than ECDSA P-256 are refused", () => {
  const { stored } = bitwardenPasskey();
  assert.throws(() => toWebAuthnCredential({ ...stored, keyCurve: "P-384" }), /only ECDSA P-256/);
});

test("passkey: an rpId answers its own host and subdomains, nothing else", () => {
  assert.equal(rpIdMatchesHost("google.com", "accounts.google.com"), true);
  assert.equal(rpIdMatchesHost("google.com", "google.com"), true);
  assert.equal(rpIdMatchesHost("google.com", "evilgoogle.com"), false);
  assert.equal(rpIdMatchesHost("accounts.google.com", "google.com"), false);
  assert.equal(rpIdMatchesHost("com", "google.com"), false);
});

test("passkey: item summaries name a passkey's site and user, never its key", () => {
  const { stored } = bitwardenPasskey();
  const summary = formatItemSummary({ id: "i1", name: "Google", type: 1, login: { username: "someone@gmail.com", fido2Credentials: [stored] } });
  assert.deepEqual(summary.passkeys, [{ rpId: "google.com", userName: "someone@gmail.com" }]);
  assert.ok(!JSON.stringify(summary).includes(stored.keyValue));
});
