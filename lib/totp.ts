import { createHmac } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";

/**
 * RFC 6238 codes computed in the broker from an item's seed. The seed never
 * leaves this process through these helpers: callers get codes and windows only.
 */

/** A code handed out must stay valid at least this long; otherwise the next step's code is added. */
export const MIN_VALID_MS = 10_000;

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEAM_CHARS = "23456789BCDFGHJKMNPQRTVWXY";

export interface TotpConfig {
  key: Buffer;
  algorithm: "sha1" | "sha256" | "sha512";
  digits: number;
  period: number;
  steam: boolean;
}

export interface TotpStep {
  code: string;
  validFrom: string;
  expiresAt: string;
}

export interface TotpWindow {
  code: string;
  expiresAt: string;
  period: number;
  /** Present when the current code expires in under MIN_VALID_MS. */
  next?: TotpStep;
}

function decodeBase32(value: string): Buffer {
  const normalized = value.replace(/[\s=-]/g, "").toUpperCase();
  if (!normalized || !/^[A-Z2-7]+$/.test(normalized)) throw new Error("TOTP seed is not valid base32.");
  let bits = 0;
  let buffer = 0;
  const out: number[] = [];
  for (const ch of normalized) {
    buffer = ((buffer << 5) | BASE32.indexOf(ch)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

/** Parses the forms Bitwarden stores: bare base32, otpauth://totp URIs, and steam:// seeds. Errors never echo the seed. */
export function parseTotpSeed(seed: string): TotpConfig {
  const raw = seed.trim();
  if (!raw) throw new Error("TOTP seed is empty.");
  if (/^steam:\/\//i.test(raw)) {
    return { key: decodeBase32(raw.slice("steam://".length)), algorithm: "sha1", digits: 5, period: 30, steam: true };
  }
  if (!/^otpauth:\/\//i.test(raw)) {
    return { key: decodeBase32(raw), algorithm: "sha1", digits: 6, period: 30, steam: false };
  }
  let uri: URL;
  try {
    uri = new URL(raw);
  } catch {
    throw new Error("TOTP seed is not a valid otpauth URI.");
  }
  if (uri.hostname.toLowerCase() !== "totp") throw new Error("Only otpauth://totp seeds are supported.");
  const algorithm = (uri.searchParams.get("algorithm") || "sha1").toLowerCase();
  if (algorithm !== "sha1" && algorithm !== "sha256" && algorithm !== "sha512") {
    throw new Error("TOTP algorithm must be SHA1, SHA256, or SHA512.");
  }
  const digits = Number(uri.searchParams.get("digits") || 6);
  if (!Number.isInteger(digits) || digits < 4 || digits > 10) throw new Error("TOTP digits must be 4-10.");
  const period = Number(uri.searchParams.get("period") || 30);
  if (!Number.isInteger(period) || period < 1 || period > 86_400) throw new Error("TOTP period must be a positive number of seconds.");
  return { key: decodeBase32(uri.searchParams.get("secret") || ""), algorithm, digits, period, steam: false };
}

/** The code for time step `counter` (floor(unixSeconds / period)). */
export function totpCodeAt(config: TotpConfig, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 0x1_0000_0000), 0);
  msg.writeUInt32BE(counter >>> 0, 4);
  const digest = createHmac(config.algorithm, config.key).update(msg).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  let binary = ((digest[offset]! & 0x7f) << 24) | (digest[offset + 1]! << 16) | (digest[offset + 2]! << 8) | digest[offset + 3]!;
  if (config.steam) {
    let code = "";
    for (let i = 0; i < config.digits; i++) {
      code += STEAM_CHARS[binary % STEAM_CHARS.length];
      binary = Math.floor(binary / STEAM_CHARS.length);
    }
    return code;
  }
  return String(binary % 10 ** config.digits).padStart(config.digits, "0");
}

/** The code valid at `now`, its expiry, and the next step's code when fewer than MIN_VALID_MS remain. */
export function totpWindow(config: TotpConfig, now: number = Date.now()): TotpWindow {
  const periodMs = config.period * 1000;
  const counter = Math.floor(now / periodMs);
  const expiresAt = (counter + 1) * periodMs;
  const window: TotpWindow = { code: totpCodeAt(config, counter), expiresAt: new Date(expiresAt).toISOString(), period: config.period };
  if (expiresAt - now < MIN_VALID_MS) {
    window.next = {
      code: totpCodeAt(config, counter + 1),
      validFrom: new Date(expiresAt).toISOString(),
      expiresAt: new Date(expiresAt + periodMs).toISOString(),
    };
  }
  return window;
}

/**
 * A single code that is valid now and for at least MIN_VALID_MS, for typing
 * straight into a page: near a step boundary it waits for the next step.
 */
export async function freshTotp(
  config: TotpConfig,
  clock: { now: () => number; sleep: (ms: number) => Promise<unknown> } = { now: Date.now, sleep },
): Promise<TotpWindow> {
  const periodMs = config.period * 1000;
  const now = clock.now();
  const remaining = periodMs - (now % periodMs);
  if (remaining >= MIN_VALID_MS) return totpWindow(config, now);
  await clock.sleep(remaining + 50);
  const { next: _next, ...current } = totpWindow(config, Math.max(clock.now(), now + remaining));
  return current;
}
