import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { BwFido2Credential } from "./passkey.ts";
import { parseTotpSeed, totpWindow, type TotpWindow } from "./totp.ts";

export type VaultItemType = "login" | "card" | "note" | "identity" | "other";

export interface VaultItemSummary {
  id: string;
  name: string;
  type?: VaultItemType;
  typeId?: number;
  subtitle?: string;
  username: string;
  uris: string[];
  revisionDate?: string;
  /** Login item has a TOTP seed, never the seed itself. */
  hasTotp?: boolean;
  passkeys?: Array<{ rpId: string; userName: string }>;
}

export interface DisclosedCard {
  cardholderName?: string;
  brand?: string;
  number?: string;
  expMonth?: string;
  expYear?: string;
  code?: string;
}

export interface DisclosedVaultItem {
  id: string;
  name: string;
  type: VaultItemType;
  notes?: string;
  fields?: Record<string, string>;
  // For logins:
  username?: string;
  password?: string;
  /** Codes computed from the item's seed at disclosure; never the seed. */
  totp?: TotpWindow;
  /** Why the item's seed could not produce a code. */
  totpError?: string;
  uris?: string[];
  // For cards:
  card?: DisclosedCard;
  // For identities:
  identity?: Record<string, unknown>;
}

export interface RawBwItem {
  id?: string | number;
  name?: string;
  type?: number;
  notes?: string | null;
  revisionDate?: string;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    uris?: Array<{ uri?: string | null } | null> | null;
    fido2Credentials?: BwFido2Credential[] | null;
  } | null;
  card?: {
    cardholderName?: string | null;
    brand?: string | null;
    number?: string | null;
    expMonth?: string | null;
    expYear?: string | null;
    code?: string | null;
  } | null;
  identity?: { firstName?: string | null; lastName?: string | null; [key: string]: unknown } | null;
  fields?: Array<{ name?: string | null; value?: unknown; type?: number } | null> | null;
}

export function formatItemSummary(item: RawBwItem): VaultItemSummary {
  const typeId = item.type ?? 1;
  let type: VaultItemType = "other";
  let subtitle = "";
  const username = item.login?.username || "";
  const uris: string[] = Array.isArray(item.login?.uris)
    ? item.login.uris.map((u) => u?.uri || "").filter(Boolean)
    : [];

  if (typeId === 1) {
    type = "login";
    subtitle = username ? `Username: ${username}` : "(No username)";
  } else if (typeId === 2) {
    type = "note";
    subtitle = "Secure Note";
  } else if (typeId === 3) {
    type = "card";
    const brand = item.card?.brand ? ` (${item.card.brand})` : "";
    const last4 = item.card?.number ? `•••• ${String(item.card.number).slice(-4)}` : "Card";
    const holder = item.card?.cardholderName ? ` — ${item.card.cardholderName}` : "";
    subtitle = `${last4}${brand}${holder}`;
  } else if (typeId === 4) {
    type = "identity";
    const name = [item.identity?.firstName, item.identity?.lastName].filter(Boolean).join(" ");
    subtitle = name ? `Identity: ${name}` : "Identity";
  }

  return {
    id: String(item.id),
    name: String(item.name || "Untitled"),
    type,
    typeId,
    subtitle,
    username,
    uris,
    revisionDate: item.revisionDate,
    ...(item.login?.totp ? { hasTotp: true } : {}),
    ...(Array.isArray(item.login?.fido2Credentials) && item.login.fido2Credentials.length
      ? { passkeys: item.login.fido2Credentials.map((c) => ({ rpId: c?.rpId || "", userName: c?.userName || "" })) }
      : {}),
  };
}

export function formatDisclosedItem(item: RawBwItem, now: number = Date.now()): DisclosedVaultItem {
  const typeId = item.type ?? 1;
  let type: VaultItemType = "other";
  if (typeId === 1) type = "login";
  else if (typeId === 2) type = "note";
  else if (typeId === 3) type = "card";
  else if (typeId === 4) type = "identity";

  const customFields: Record<string, string> = {};
  if (Array.isArray(item.fields)) {
    for (const f of item.fields) {
      if (f && f.name) {
        customFields[f.name] = String(f.value ?? "");
      }
    }
  }

  const disclosed: DisclosedVaultItem = {
    id: String(item.id),
    name: String(item.name || "Untitled"),
    type,
    notes: item.notes || undefined,
    fields: Object.keys(customFields).length > 0 ? customFields : undefined,
  };

  if (type === "login") {
    disclosed.username = item.login?.username || "";
    disclosed.password = item.login?.password || "";
    const seed = item.login?.totp?.trim();
    if (seed) {
      try {
        disclosed.totp = totpWindow(parseTotpSeed(seed), now);
      } catch (err: unknown) {
        disclosed.totpError = err instanceof Error ? err.message : String(err);
      }
    }
    disclosed.uris = Array.isArray(item.login?.uris)
      ? item.login.uris.map((u) => u?.uri || "").filter(Boolean)
      : [];
  } else if (type === "card") {
    disclosed.card = {
      cardholderName: item.card?.cardholderName || undefined,
      brand: item.card?.brand || undefined,
      number: item.card?.number || undefined,
      expMonth: item.card?.expMonth || undefined,
      expYear: item.card?.expYear || undefined,
      code: item.card?.code || undefined,
    };
  } else if (type === "identity") {
    disclosed.identity = item.identity ? { ...item.identity } : undefined;
  }

  return disclosed;
}

export interface BwExecutor {
  exec(args: string[], input?: string): Promise<{ stdout: string; stderr: string; exitCode: number }>;
}

export function resolveBwBinary(): string {
  const candidates = [
    join(homedir(), ".local/bin/bw"),
    "/opt/homebrew/bin/bw",
    "/usr/local/bin/bw",
    "/usr/bin/bw",
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return "bw";
}

export function extractJsonArray(stdout: string): unknown[] {
  const trimmed = stdout.trim();
  try {
    const direct = JSON.parse(trimmed);
    if (Array.isArray(direct)) return direct;
  } catch {
    // `bw` may prefix JSON with a warning; scan for the first valid array.
  }
  for (let start = trimmed.indexOf("["); start !== -1; start = trimmed.indexOf("[", start + 1)) {
    for (let end = trimmed.lastIndexOf("]"); end > start; end = trimmed.lastIndexOf("]", end - 1)) {
      try {
        const parsed = JSON.parse(trimmed.slice(start, end + 1));
        if (Array.isArray(parsed)) return parsed;
      } catch {
        // Keep scanning nested/bracketed warning text for the JSON payload.
      }
    }
  }
  throw new Error("Bitwarden CLI did not return a JSON array");
}

export function extractJsonObject(stdout: string): Record<string, unknown> {
  const trimmed = stdout.trim();
  const start = trimmed.indexOf("{");
  const end = trimmed.lastIndexOf("}");
  if (start !== -1 && end !== -1 && end > start) {
    const jsonStr = trimmed.slice(start, end + 1);
    return JSON.parse(jsonStr);
  }
  return JSON.parse(trimmed);
}

/** Separates `--session <key>` from bw arguments so the key can travel in BW_SESSION instead of argv. */
export function splitSessionArg(args: readonly string[]): { argv: string[]; session?: string } {
  const argv: string[] = [];
  let session: string | undefined;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--session" && i + 1 < args.length) { session = args[++i]; continue; }
    argv.push(args[i]!);
  }
  return { argv, session };
}

export class DefaultBwExecutor implements BwExecutor {
  private readonly binPath: string;

  constructor(binPath?: string) {
    this.binPath = binPath || resolveBwBinary();
  }

  async exec(args: string[], input?: string): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    const { promise, resolve } = Promise.withResolvers<{ stdout: string; stderr: string; exitCode: number }>();
    // The vault session key goes to bw through its environment, never its argv
    // (callers keep passing `--session <key>`; it is lifted out here).
    const { argv, session } = splitSessionArg(args);
    const child = spawn(this.binPath, argv, {
      stdio: ["pipe", "pipe", "pipe"],
      env: session === undefined ? { ...process.env } : { ...process.env, BW_SESSION: session },
    });

    let stdout = "";
    let stderr = "";

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });

    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });

    child.on("error", (err) => {
      resolve({
        stdout: "",
        stderr: `Failed to execute ${this.binPath}: ${err.message}`,
        exitCode: 127,
      });
    });

    child.on("close", (code) => {
      resolve({
        stdout: stdout.trim(),
        stderr: stderr.trim(),
        exitCode: code ?? 1,
      });
    });

    if (input !== undefined) {
      child.stdin.write(input);
      child.stdin.end();
    } else {
      child.stdin.end();
    }

    return promise;
  }
}

export class BitwardenRunner {
  private readonly executor: BwExecutor;

  constructor(executor: BwExecutor = new DefaultBwExecutor()) {
    this.executor = executor;
  }

  async checkInstalled(): Promise<boolean> {
    const res = await this.executor.exec(["--version"]);
    return res.exitCode === 0;
  }

  async getStatus(): Promise<{ status: "unauthenticated" | "locked" | "unlocked"; serverUrl?: string; lastSync?: string }> {
    const res = await this.executor.exec(["status"]);
    if (res.exitCode !== 0) {
      throw new Error(`Failed to get status from Bitwarden CLI: ${res.stderr || "Process exited with error."}`);
    }
    try {
      const data = JSON.parse(res.stdout);
      const status: "unauthenticated" | "locked" | "unlocked" =
        data.status === "unlocked" ? "unlocked" : data.status === "locked" ? "locked" : "unauthenticated";
      return {
        status,
        serverUrl: data.serverUrl || undefined,
        lastSync: data.lastSync || undefined,
      };
    } catch {
      throw new Error(`Failed to parse Bitwarden CLI status JSON: ${res.stdout}`);
    }
  }

  async unlock(password: string): Promise<string> {
    if (!password) {
      throw new Error("Master password cannot be empty.");
    }
    const res = await this.executor.exec(["unlock", "--raw"], `${password}\n`);
    if (res.exitCode !== 0 || !res.stdout) {
      const err = res.stderr.toLowerCase();
      if (err.includes("invalid master password") || err.includes("incorrect")) {
        throw new Error("Invalid master password. Please check your password and try again.");
      }
      throw new Error(`Failed to unlock Bitwarden vault: ${res.stderr || "Unknown error."}`);
    }
    return res.stdout.trim();
  }

  async lock(): Promise<void> {
    await this.executor.exec(["lock"]);
  }

  // The CLI reads a local copy of the vault that only `bw sync` refreshes;
  // without it, items changed elsewhere (e.g. a new password) stay stale.
  async sync(session: string): Promise<void> {
    const res = await this.executor.exec(["sync", "--session", session]);
    if (res.exitCode !== 0) {
      throw new Error(`Bitwarden sync failed: ${res.stderr || "Unknown error"}`);
    }
  }

  async listItemsForOrigin(origin: string, session: string): Promise<VaultItemSummary[]> {
    const res = await this.executor.exec(["list", "items", "--url", origin, "--session", session]);
    if (res.exitCode !== 0) {
      if (res.stderr.includes("Session key is invalid") || res.stderr.includes("Vault is locked")) {
        throw new Error("Bitwarden session expired or invalid. Please unlock your vault.");
      }
      throw new Error(`Bitwarden query failed: ${res.stderr || "Unknown error"}`);
    }
    try {
      const rawItems = extractJsonArray(res.stdout);
      if (!Array.isArray(rawItems)) return [];
      return rawItems.map((item) => formatItemSummary(item as RawBwItem));
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      const trimmed = res.stdout.trim();
      throw new Error(
        `Malformed Bitwarden list-items response (exitCode=${res.exitCode}, stdoutLength=${res.stdout.length}, startsWithArray=${trimmed.startsWith("[")}, detail=${detail.slice(0, 180)})`,
      );
    }
  }

  async searchItems(query: string, session: string, typeFilter?: string): Promise<VaultItemSummary[]> {
    const args = ["list", "items", "--session", session];
    if (query && query.trim()) {
      args.push("--search", query.trim());
    }
    const res = await this.executor.exec(args);
    if (res.exitCode !== 0) {
      if (res.stderr.includes("Session key is invalid") || res.stderr.includes("Vault is locked")) {
        throw new Error("Bitwarden session expired or invalid. Please unlock your vault.");
      }
      throw new Error(`Bitwarden query failed: ${res.stderr || "Unknown error"}`);
    }
    try {
      const rawItems = extractJsonArray(res.stdout);
      if (!Array.isArray(rawItems)) return [];
      let items = rawItems.map((item) => formatItemSummary(item as RawBwItem));

      if (typeFilter && typeFilter !== "any") {
        const tf = typeFilter.toLowerCase();
        items = items.filter((item) => {
          if (tf === "card" || tf === "cards") return item.type === "card";
          if (tf === "login" || tf === "logins") return item.type === "login";
          if (tf === "note" || tf === "notes") return item.type === "note";
          if (tf === "identity" || tf === "identities") return item.type === "identity";
          return true;
        });
      }

      return items;
    } catch {
      throw new Error(`Malformed JSON response from Bitwarden CLI list items.`);
    }
  }

  async getDisclosedItem(itemId: string, session: string, now?: number): Promise<DisclosedVaultItem> {
    const res = await this.executor.exec(["get", "item", itemId, "--session", session]);
    if (res.exitCode !== 0) {
      throw new Error(`Failed to retrieve item ${itemId} from Bitwarden: ${res.stderr || "Unknown error"}`);
    }
    let item: RawBwItem;
    try {
      item = extractJsonObject(res.stdout) as unknown as RawBwItem;
    } catch {
      throw new Error("Failed to parse Bitwarden item JSON.");
    }
    // TOTP codes are computed here at hand-out time (not via `bw get totp`), so
    // the caller gets the expiry and, near a step boundary, the next code too.
    return formatDisclosedItem(item, now);
  }

  /** A login item's passkeys, private keys included: only after the owner approved this item. */
  async getPasskeys(itemId: string, session: string): Promise<{ name: string; passkeys: BwFido2Credential[] }> {
    const res = await this.executor.exec(["get", "item", itemId, "--session", session]);
    if (res.exitCode !== 0) {
      throw new Error(`Failed to retrieve item ${itemId} from Bitwarden: ${res.stderr || "Unknown error"}`);
    }
    let item: RawBwItem;
    try {
      item = extractJsonObject(res.stdout) as unknown as RawBwItem;
    } catch {
      throw new Error("Failed to parse Bitwarden item JSON.");
    }
    const passkeys = Array.isArray(item.login?.fido2Credentials) ? item.login.fido2Credentials : [];
    return { name: String(item.name || "Untitled"), passkeys };
  }

  /** A login item's TOTP seed, only after the owner approved that item. */
  async getTotpSeed(itemId: string, session: string): Promise<{ name: string; totp: string }> {
    const res = await this.executor.exec(["get", "item", itemId, "--session", session]);
    if (res.exitCode !== 0) {
      throw new Error(`Failed to retrieve item ${itemId} from Bitwarden: ${res.stderr || "Unknown error"}`);
    }
    let item: RawBwItem;
    try {
      item = extractJsonObject(res.stdout) as unknown as RawBwItem;
    } catch {
      throw new Error("Failed to parse Bitwarden item JSON.");
    }
    const totp = String(item.login?.totp || "").trim();
    if (!totp) throw new Error(`Item ${itemId} does not contain a TOTP seed.`);
    return { name: String(item.name || "Untitled"), totp };
  }

  generatePassword(length = 24): string {
    const charset = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+[]{}";
    const bytes = randomBytes(length);
    let result = "";
    for (let i = 0; i < length; i++) {
      result += charset[bytes[i]! % charset.length];
    }
    return result;
  }

  async createLoginItem(
    data: { name: string; origin: string; username: string; password: string; notes?: string },
    session: string
  ): Promise<{ id: string }> {
    const itemPayload = {
      type: 1, // Login
      name: data.name,
      notes: data.notes ?? null,
      favorite: false,
      login: {
        uris: [{ match: null, uri: data.origin }],
        username: data.username,
        password: data.password,
        totp: null,
      },
    };

    const encoded = Buffer.from(JSON.stringify(itemPayload), "utf8").toString("base64");
    const res = await this.executor.exec(["create", "item", "--session", session], encoded);
    if (res.exitCode !== 0) {
      throw new Error(`Failed to create item in Bitwarden vault: ${res.stderr || "Unknown error"}`);
    }
    try {
      const created = JSON.parse(res.stdout);
      return { id: String(created.id) };
    } catch {
      throw new Error("Failed to parse created item response from Bitwarden CLI.");
    }
  }

  async createVaultItem(
    itemPayload: Record<string, unknown>,
    session: string
  ): Promise<{ id: string }> {
    const encoded = Buffer.from(JSON.stringify(itemPayload), "utf8").toString("base64");
    const res = await this.executor.exec(["create", "item", "--session", session], encoded);
    if (res.exitCode !== 0) {
      throw new Error(`Failed to create item in Bitwarden vault: ${res.stderr || "Unknown error"}`);
    }
    try {
      const created = JSON.parse(res.stdout);
      return { id: String(created.id) };
    } catch {
      throw new Error("Failed to parse created item response from Bitwarden CLI.");
    }
  }

  async createIdentityItem(
    data: {
      name: string;
      firstName?: string;
      lastName?: string;
      passportNumber?: string;
      dob?: string;
      city?: string;
      state?: string;
      country?: string;
      notes?: string;
    },
    session: string
  ): Promise<{ id: string }> {
    const fields: Array<{ name: string; value: string; type: number }> = [];
    if (data.dob) {
      fields.push({ name: "DateOfBirth", value: data.dob, type: 0 });
    }
    if (data.passportNumber) {
      fields.push({ name: "PassportNumber", value: data.passportNumber, type: 0 });
    }

    const payload: Record<string, unknown> = {
      type: 4, // Identity
      name: data.name,
      notes: data.notes ?? null,
      favorite: false,
      identity: {
        title: null,
        firstName: data.firstName ?? null,
        middleName: null,
        lastName: data.lastName ?? null,
        address1: null,
        address2: null,
        address3: null,
        city: data.city ?? null,
        state: data.state ?? null,
        postalCode: null,
        country: data.country ?? null,
        company: null,
        email: null,
        phone: null,
        ssn: null,
        username: null,
        passportNumber: data.passportNumber ?? null,
        licenseNumber: null,
      },
      fields: fields.length > 0 ? fields : [],
    };

    return this.createVaultItem(payload, session);
  }

  async createSecureNoteItem(
    data: { name: string; notes: string; fields?: Record<string, string> },
    session: string
  ): Promise<{ id: string }> {
    const customFields: Array<{ name: string; value: string; type: number }> = [];
    if (data.fields) {
      for (const [k, v] of Object.entries(data.fields)) {
        customFields.push({ name: k, value: String(v), type: 0 });
      }
    }

    const payload: Record<string, unknown> = {
      type: 2, // SecureNote
      name: data.name,
      notes: data.notes,
      favorite: false,
      secureNote: {
        type: 0,
      },
      fields: customFields,
    };

    return this.createVaultItem(payload, session);
  }

  async updateItemNotes(itemId: string, newNotes: string, session: string): Promise<void> {
    await this.editItemNotes(itemId, () => newNotes, session);
  }

  /** Replace a login TOTP seed, one hidden custom field, and the item's notes. */
  async updateLoginSecrets(
    itemId: string,
    data: { totp: string; fieldName: string; fieldValue: string; notes: string },
    session: string,
  ): Promise<void> {
    const getRes = await this.executor.exec(["get", "item", itemId, "--session", session]);
    if (getRes.exitCode !== 0) {
      throw new Error(`Failed to fetch item for update: ${getRes.stderr || "Unknown error"}`);
    }
    let item: RawBwItem & { [key: string]: unknown };
    try {
      item = JSON.parse(getRes.stdout) as RawBwItem & { [key: string]: unknown };
    } catch {
      throw new Error("Failed to parse item JSON for update.");
    }
    if (item.type !== 1 || !item.login) throw new Error(`Item ${itemId} is not a login.`);
    item.login.totp = data.totp;
    item.notes = data.notes;
    const fields = Array.isArray(item.fields) ? item.fields : [];
    item.fields = [
      ...fields.filter((field) => field?.name !== data.fieldName),
      { name: data.fieldName, value: data.fieldValue, type: 1 },
    ];
    const encoded = Buffer.from(JSON.stringify(item), "utf8").toString("base64");
    const editRes = await this.executor.exec(["edit", "item", itemId, "--session", session], encoded);
    if (editRes.exitCode !== 0) {
      throw new Error(`Failed to edit item ${itemId} in Bitwarden: ${editRes.stderr || "Unknown error"}`);
    }
  }

  /** Adds `text` below the item's existing notes, separated by a blank line. */
  async appendItemNotes(itemId: string, text: string, session: string): Promise<void> {
    await this.editItemNotes(itemId, (current) => (current?.trim() ? `${current.trimEnd()}\n\n${text}` : text), session);
  }

  private async editItemNotes(itemId: string, nextNotes: (current: string | null) => string, session: string): Promise<void> {
    const getRes = await this.executor.exec(["get", "item", itemId, "--session", session]);
    if (getRes.exitCode !== 0) {
      throw new Error(`Failed to fetch item for update: ${getRes.stderr || "Unknown error"}`);
    }
    const item = JSON.parse(getRes.stdout);
    item.notes = nextNotes(typeof item.notes === "string" ? item.notes : null);
    const encoded = Buffer.from(JSON.stringify(item), "utf8").toString("base64");
    const editRes = await this.executor.exec(["edit", "item", itemId, "--session", session], encoded);
    if (editRes.exitCode !== 0) {
      throw new Error(`Failed to edit item ${itemId} in Bitwarden: ${editRes.stderr || "Unknown error"}`);
    }
  }
}

export const globalBwRunner = new BitwardenRunner();
