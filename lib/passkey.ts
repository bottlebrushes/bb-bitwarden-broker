// Bitwarden passkeys (a login item's fido2Credentials) in the shape a WebAuthn
// virtual authenticator takes: CDP's WebAuthn.Credential, binary fields in
// standard base64. Encodings follow Bitwarden's clients:
// - credentialId: a GUID string for passkeys Bitwarden created (its 16 bytes,
//   in order), or "b64." + base64url of the raw id for imported ones;
// - keyValue: base64url of the PKCS#8 private key (ECDSA P-256);
// - userHandle: base64url; counter: decimal string.

export interface BwFido2Credential {
  credentialId?: string | null;
  keyType?: string | null;
  keyAlgorithm?: string | null;
  keyCurve?: string | null;
  keyValue?: string | null;
  rpId?: string | null;
  userHandle?: string | null;
  userName?: string | null;
  counter?: string | number | null;
  rpName?: string | null;
  userDisplayName?: string | null;
  discoverable?: string | boolean | null;
  creationDate?: string | null;
}

export interface WebAuthnCredential {
  credentialId: string;
  rpId: string;
  privateKey: string;
  userHandle?: string;
  signCount: number;
  userName?: string;
  userDisplayName?: string;
  backupEligibility: boolean;
  backupState: boolean;
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Node's base64 decoder reads both alphabets, padded or not.
function decodeBase64(value: string): Buffer {
  return Buffer.from(value, "base64");
}

export function credentialIdBytes(credentialId: string): Buffer {
  if (credentialId.startsWith("b64.")) {
    const bytes = decodeBase64(credentialId.slice(4));
    if (bytes.length === 0) throw new Error("Passkey credential id is empty");
    return bytes;
  }
  if (GUID.test(credentialId)) return Buffer.from(credentialId.replace(/-/g, ""), "hex");
  throw new Error("Passkey credential id is neither a GUID nor b64.-prefixed");
}

export function toWebAuthnCredential(c: BwFido2Credential): WebAuthnCredential {
  if (!c.credentialId || !c.keyValue || !c.rpId) throw new Error("Passkey is missing its credential id, key, or relying party");
  if ((c.keyAlgorithm && c.keyAlgorithm !== "ECDSA") || (c.keyCurve && c.keyCurve !== "P-256")) {
    throw new Error(`Passkey uses ${c.keyAlgorithm || "?"} ${c.keyCurve || "?"}; only ECDSA P-256 passkeys are supported`);
  }
  const counter = Number(c.counter ?? 0);
  return {
    credentialId: credentialIdBytes(c.credentialId).toString("base64"),
    rpId: c.rpId,
    privateKey: decodeBase64(c.keyValue).toString("base64"),
    ...(c.userHandle ? { userHandle: decodeBase64(c.userHandle).toString("base64") } : {}),
    signCount: Number.isInteger(counter) && counter >= 0 ? counter : 0,
    ...(c.userName ? { userName: c.userName } : {}),
    ...(c.userDisplayName ? { userDisplayName: c.userDisplayName } : {}),
    // Bitwarden's passkeys are synced: backup eligible and backed up.
    backupEligibility: true,
    backupState: true,
  };
}

// Does a passkey for rpId answer a ceremony on host? WebAuthn allows an rpId
// equal to the host or a registrable suffix of it (accounts.google.com -> google.com).
export function rpIdMatchesHost(rpId: string, host: string): boolean {
  const r = rpId.toLowerCase();
  const h = host.toLowerCase().replace(/\.$/, "");
  return h === r || (h.endsWith(`.${r}`) && r.includes("."));
}
