import type { BbPluginApi, PluginInteractionResult } from "@get-bb/plugin-sdk";
import { appendFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { normalizeOrigin, isValidOrigin } from "./lib/origin-validator.ts";
import { globalBwRunner, type VaultItemSummary } from "./lib/bw-runner.ts";
import { rpIdMatchesHost, toWebAuthnCredential } from "./lib/passkey.ts";
import { globalSessionStore } from "./lib/session-store.ts";
import { globalAccessGrant, MAX_GRANT_HOURS } from "./lib/access-grant.ts";
import { freshTotp, parseTotpSeed, totpWindow } from "./lib/totp.ts";

const AUDIT_DIR = join(homedir(), ".bb", "logs");
const AUDIT_LOG = join(AUDIT_DIR, "bitwarden-broker-audit.jsonl");
// `bw` serves items from a local vault copy; refresh it at most this often.
const VAULT_SYNC_INTERVAL_MS = 5 * 60_000;
let lastVaultSyncAt = 0;

/** Append-only record of every item disclosed or created, with or without a grant. No secret values. */
function audit(entry: Record<string, unknown>): void {
  try {
    mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });
    appendFileSync(AUDIT_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + "\n", { mode: 0o600 });
  } catch {
    // Auditing must never break credential delivery.
  }
}

function formatRemaining(ms: number): string {
  const h = Math.floor(ms / 3_600_000);
  const m = Math.floor((ms % 3_600_000) / 60_000);
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

// The vault session lives as long as the longest live grant (whichever thread
// holds it), and at least the 15-minute sliding window. One thread's activity
// must never shorten it below another thread's grant.
const SESSION_SLIDING_MS = 15 * 60_000;
function keepSessionAlive(): void {
  globalSessionStore.touch(Math.max(SESSION_SLIDING_MS, globalAccessGrant.remainingMs()));
}

// Secret text (note contents, passport notes) must never travel in process
// arguments, where `ps` and process-list snapshots can see it. The bb CLI turns
// a piped `--<name>-stdin` into `--<name> <value>` inside the request body, so
// the text reaches this server without touching any argv. That carries one
// line; `--<name>-b64-stdin` carries base64 of multi-line text.
export function decodeB64Text(value: string, flag: string): string {
  const s = value.trim();
  if (s.length === 0 || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) {
    throw new Error(`${flag} must be standard base64 (e.g. \`base64 -w0 <file>\`).`);
  }
  return Buffer.from(s, "base64").toString("utf8");
}

/** Reads `--<name> <text>` or `--<name>-b64 <base64>` at `argv[i]`: the text and the index of its value, or null. */
export function readSecretTextFlag(argv: readonly string[], i: number, name: string): { text: string; next: number } | null {
  const arg = argv[i];
  if (arg === `--${name}`) return { text: argv[i + 1] ?? "", next: i + 1 };
  if (arg === `--${name}-b64`) return { text: decodeB64Text(argv[i + 1] ?? "", `--${name}-b64`), next: i + 1 };
  return null;
}

const PIPE_HINT =
  "Pipe secret text instead of typing it on the command line (the process list shows arguments): " +
  "`printf '%s' \"$TEXT\" | bb bitwarden <cmd> ... --<flag>-stdin` for one line, " +
  "`base64 -w0 <0600-file> | bb bitwarden <cmd> ... --<flag>-b64-stdin` for several lines.";

// Approval cards stay up until the owner acts (or the asking command ends):
// a thread posts once and waits, instead of losing cards while the owner is
// away. bb accepts up to 7 days; a day covers being away overnight.
const CARD_TIMEOUT_MS = 24 * 3_600_000;

const unlockSubmissionSchema = z.object({
  password: z.string().min(1),
}).strict();

const selectLoginSubmissionSchema = z.object({
  selectedItemId: z.string().min(1),
  approved: z.boolean().optional().default(true),
}).strict();

const grantSubmissionSchema = z.object({
  approved: z.literal(true),
  hours: z.number().positive().max(MAX_GRANT_HOURS),
  /** Set by the card when the owner picked a shorter option than requested; absent from older cards. */
  changedByUser: z.boolean().optional(),
}).strict();

export default function plugin(bb: BbPluginApi) {
  const USAGE_STATUS = "bb bitwarden status";
  const USAGE_UNLOCK = "bb bitwarden unlock";
  const USAGE_LOCK = "bb bitwarden lock";
  const USAGE_REQUEST = 'bb bitwarden request <https-origin-or-search> "<purpose>" [--type <login|card|note|identity|any>] [--id <item-id>] [--tab-id <ai-browser-tab>] [--minutes <1-30, default 10>]';
  const USAGE_REQUEST_ITEM = 'bb bitwarden request-item <search-query> "<purpose>" [--type <login|card|note|identity|any>] [--id <item-id>]';
  const USAGE_REQUEST_PASSKEY = 'bb bitwarden request-passkey <https-origin-or-search> "<purpose>" [--id <item-id>] [--tab-id <ai-browser-tab>] [--minutes <1-30>]';
  const USAGE_REQUEST_TOTP = 'bb bitwarden request-totp <https-origin-or-search> "<purpose>" [--id <item-id>] [--tab-id <ai-browser-tab>] [--minutes <1-30, default 5>]';
  const USAGE_REQUEST_ACCESS = `bb bitwarden request-access [--hours <1-${MAX_GRANT_HOURS}>] "<purpose>"`;
  const USAGE_REVOKE = "bb bitwarden revoke [--all]";
  const USAGE_CREATE = 'bb bitwarden create-account <https-origin> --username <email-or-username> "<purpose>" [--name <label>]';
  const USAGE_CONFIRM = "bb bitwarden confirm-account <item-id>";
  const USAGE_SAVE_PASSPORT = "bb bitwarden save-passport <passport-number> [--name <label>] [--dob <dob>] [--first <first>] [--last <last>] [--notes-stdin | --notes-b64-stdin]   (notes piped on stdin)";
  const USAGE_SAVE_NOTE = "bb bitwarden save-note <title> --content-stdin | --content-b64-stdin   (content piped on stdin, never on the command line)";
  const USAGE_APPEND_NOTE = 'bb bitwarden append-note <https-origin-or-search> "<purpose>" --note-stdin | --note-b64-stdin [--type <login|card|note|identity|any>] [--id <item-id>]   (text piped on stdin)';
  const USAGE_UPDATE_ITEM = 'bb bitwarden update-item <https-origin-or-search> "<purpose>" --field-name <name> --payload-stdin | --payload-b64-stdin [--id <item-id>]   (JSON values piped on stdin; payload keys: totp, fieldValue, notes)';
  const fullHelp = [
    "Bitwarden Credential Broker — commands:",
    `  ${USAGE_STATUS}`,
    `  ${USAGE_UNLOCK}`,
    `  ${USAGE_LOCK}`,
    `  ${USAGE_REQUEST}`,
    `  ${USAGE_REQUEST_ITEM}`,
    `  ${USAGE_REQUEST_PASSKEY}`,
    `  ${USAGE_REQUEST_TOTP}`,
    `  ${USAGE_REQUEST_ACCESS}`,
    `  ${USAGE_REVOKE}`,
    `  ${USAGE_CREATE}`,
    `  ${USAGE_CONFIRM}`,
    `  ${USAGE_SAVE_PASSPORT}`,
    `  ${USAGE_SAVE_NOTE}`,
    `  ${USAGE_UPDATE_ITEM}`,
    `  ${USAGE_APPEND_NOTE}`,
  ].join("\n");

  bb.cli.register({
    name: "bitwarden",
    summary: "Brokered Bitwarden vault access with selective approval; never exposes master credentials or full vault data",
    commands: [
      { name: "status", summary: "Check Bitwarden CLI installation, vault lock state, and in-memory session TTL", usage: USAGE_STATUS },
      { name: "unlock", summary: "Prompt user via UI card to unlock Bitwarden; caches session key in volatile memory", usage: USAGE_UNLOCK },
      { name: "lock", summary: "Lock the vault and immediately destroy the in-memory session key", usage: USAGE_LOCK },
      { name: "request-item", summary: "Request any Bitwarden item (credit cards, secure notes, logins, identities) by name or search query", usage: USAGE_REQUEST_ITEM },
      { name: "request-passkey", summary: "Use a login item's passkey once in this thread's bb server AI Browser tab (box tabs are refused; use --where=server for the sign-in goal). Always shows a per-item approval card (also under blanket access); the passkey goes to the browser, never to the agent.", usage: USAGE_REQUEST_PASSKEY },
      { name: "request-totp", summary: "Get a fresh TOTP code for a login item (code + expiresAt, plus the next code near a step boundary; never the seed). With --tab-id the code is armed and typed only in a bb server AI Browser tab (box tabs are refused; use --where=server for the sign-in goal), and the tab keeps the seed for --minutes. Per-item approval card unless blanket access is active.", usage: USAGE_REQUEST_TOTP },
      { name: "request-access", summary: `Request blanket access for this thread (up to ${MAX_GRANT_HOURS}h). The user grants or denies it on an approval card and may shorten the duration; while granted, item requests skip per-item approval.`, usage: USAGE_REQUEST_ACCESS },
      { name: "revoke", summary: "End this thread's blanket access grant now (--all, or run outside a thread, ends every grant)", usage: USAGE_REVOKE },
      { name: "create-account", summary: "Generate secure password and save a new login item in Bitwarden (no approval card; it only creates, never discloses existing items).", usage: USAGE_CREATE },
      { name: "confirm-account", summary: "Confirm successful account registration and mark Bitwarden entry as verified.", usage: USAGE_CONFIRM },
      { name: "save-passport", summary: "Save passport details securely into Bitwarden vault as an Identity and Secure Note", usage: USAGE_SAVE_PASSPORT },
      { name: "save-note", summary: "Save a secure note directly into Bitwarden vault", usage: USAGE_SAVE_NOTE },
      { name: "update-item", summary: "Set a login item's TOTP seed, hidden custom field, and notes. Always shows a per-item approval card; values are piped and never shown or logged.", usage: USAGE_UPDATE_ITEM },
      { name: "append-note", summary: "Add text to an existing item's notes. Always shows a per-item approval card (also under blanket access); the note text is not shown on the card or logged.", usage: USAGE_APPEND_NOTE },
    ],
    async run(argv, ctx) {
      if (argv.length === 0 || argv[0] === "--help" || argv[0] === "help") {
        return { exitCode: 0, stdout: fullHelp };
      }

      const subcmd = argv[0];

      // -------------------------------------------------------------
      // 1. STATUS
      // -------------------------------------------------------------
      if (subcmd === "status") {
        const installed = await globalBwRunner.checkInstalled();
        if (!installed) {
          return {
            exitCode: 1,
            stderr: "Bitwarden CLI ('bw') is not installed or not available in PATH.",
          };
        }

        try {
          const bwStatus = await globalBwRunner.getStatus();
          const session = globalSessionStore.getSession();
          const remainingMs = globalSessionStore.getRemainingTtlMs();
          const remainingMins = Math.floor(remainingMs / 60000);
          const remainingSecs = Math.floor((remainingMs % 60000) / 1000);

          const lines = [
            `Bitwarden CLI: Installed`,
            `Vault State: ${bwStatus.status}`,
            bwStatus.serverUrl ? `Server: ${bwStatus.serverUrl}` : null,
            bwStatus.lastSync ? `Last Sync: ${bwStatus.lastSync}` : null,
            session
              ? `In-Memory Session: Active (Auto-lock in ${remainingMins}m ${remainingSecs}s)`
              : `In-Memory Session: Inactive (Locked)`,
            (() => {
              const grants = globalAccessGrant.list();
              return grants.length
                ? grants.map((g) => `Blanket Access: Active for thread ${g.threadId} (${formatRemaining(g.expiresAt - Date.now())} left) - ${g.purpose}`).join("\n")
                : "Blanket Access: None (per-item approval)";
            })(),
          ].filter(Boolean);

          return { exitCode: 0, stdout: lines.join("\n") };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: `Failed to get status: ${msg}` };
        }
      }

      // -------------------------------------------------------------
      // 2. LOCK
      // -------------------------------------------------------------
      if (subcmd === "lock") {
        globalSessionStore.lock();
        for (const g of globalAccessGrant.revokeAll()) audit({ event: "grant_revoked", threadId: g.threadId, reason: "lock" });
        try {
          await globalBwRunner.lock();
        } catch {
          // bw lock might fail if already locked; that's fine
        }
        return { exitCode: 0, stdout: "Bitwarden vault locked. In-memory session destroyed. All blanket access grants ended." };
      }

      // -------------------------------------------------------------
      // 2b. REVOKE
      // -------------------------------------------------------------
      // In a thread: ends that thread's grant only. `--all` (or no thread,
      // e.g. the owner's terminal) ends every grant.
      if (subcmd === "revoke") {
        const ended = argv.includes("--all") || !ctx.threadId
          ? globalAccessGrant.revokeAll()
          : [globalAccessGrant.revoke(ctx.threadId)].filter((g) => g !== null);
        for (const g of ended) audit({ event: "grant_revoked", threadId: g.threadId });
        if (ended.length && globalSessionStore.getSession()) keepSessionAlive();
        return {
          exitCode: 0,
          stdout: ended.length
            ? `Blanket access revoked for ${ended.map((g) => g.threadId).join(", ")}. Per-item approval is back on there.`
            : "No blanket access grant was active.",
        };
      }

      // Posts this thread's unlock card and waits for it. One unlock serves
      // every thread: if another thread's card unlocks the vault first, this
      // card is withdrawn and the caller carries on with that session.
      const unlockViaCard = async (threadId: string, reason: string): Promise<string> => {
        const card = new AbortController();
        const stopWithCaller = () => card.abort(ctx.signal?.reason);
        ctx.signal?.addEventListener("abort", stopWithCaller, { once: true });
        globalSessionStore.waitForSession(card.signal).then(() => card.abort(new Error("Vault unlocked by another thread.")), () => {});
        let inputRes: PluginInteractionResult;
        try {
          inputRes = await bb.ui.requestInput({
            threadId,
            rendererId: "bitwarden-unlock",
            title: "Unlock Bitwarden Vault",
            payload: { reason },
            timeoutMs: CARD_TIMEOUT_MS,
          }, { signal: card.signal });
        } catch (err) {
          const elsewhere = globalSessionStore.getSession();
          if (elsewhere) return elsewhere;
          throw err;
        } finally {
          ctx.signal?.removeEventListener("abort", stopWithCaller);
          card.abort();
        }
        if (inputRes.outcome !== "submitted") {
          const elsewhere = globalSessionStore.getSession();
          if (elsewhere) return elsewhere;
          throw new Error("Vault unlock cancelled or expired.");
        }
        const parsed = unlockSubmissionSchema.safeParse(inputRes.value);
        if (!parsed.success) throw new Error("Invalid unlock submission.");
        const token = await globalBwRunner.unlock(parsed.data.password);
        globalSessionStore.setSession(token);
        return token;
      };

      // -------------------------------------------------------------
      // 3. UNLOCK
      // -------------------------------------------------------------
      if (subcmd === "unlock") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Must be run inside a BB thread: ${USAGE_UNLOCK}` };
        }

        const existingSession = globalSessionStore.getSession();
        if (existingSession) {
          const remainingMins = Math.floor(globalSessionStore.getRemainingTtlMs() / 60000);
          return { exitCode: 0, stdout: `Vault is already unlocked. In-memory session valid for ${remainingMins} more minutes.` };
        }

        try {
          await unlockViaCard(ctx.threadId, "Unlock vault to authorize agent credential access");
          keepSessionAlive();
          return { exitCode: 0, stdout: "Bitwarden vault unlocked successfully. 15-minute sliding session active." };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: `Unlock failed: ${msg}` };
        }
      }

      // -------------------------------------------------------------
      // HELPER: Ensure Unlocked
      // -------------------------------------------------------------
      const ensureUnlockedSession = async (threadId: string): Promise<string> => {
        // Pull vault changes made elsewhere before answering a request, at most
        // every few minutes; an offline sync falls back to the local copy.
        const freshen = async (token: string) => {
          if (Date.now() - lastVaultSyncAt < VAULT_SYNC_INTERVAL_MS) return;
          try {
            await globalBwRunner.sync(token);
            lastVaultSyncAt = Date.now();
          } catch (err) {
            console.warn(`[bitwarden-broker] ${err instanceof Error ? err.message : String(err)}`);
          }
        };
        const session = globalSessionStore.getSession();
        if (session) {
          keepSessionAlive();
          await freshen(session);
          return session;
        }

        const token = await unlockViaCard(threadId, "Unlock required to access credentials");
        keepSessionAlive();
        await freshen(token);
        return token;
      };

      // The AI Browser tab that should hold a live TOTP: the named one, else the
      // thread's open tab. Never opens a tab; "" when the thread has none.
      const totpTabFor = async (threadId: string, tabId: string): Promise<string> => {
        if (tabId) return tabId;
        const status = await bb.sdk.plugins.callRpc({
          pluginId: "ai-browser", method: "status", input: { threadId },
          outputSchema: z.object({ tabId: z.string().optional() }),
        }).catch(() => null);
        return status?.tabId || "";
      };

      // Puts an approved item's seed in the tab's in-memory TOTP slot (never
      // returned): a goal there types a code computed when it fills `totp_code`.
      const armTotpInTab = (threadId: string, tabId: string, seed: string, minutes: number) =>
        bb.sdk.plugins.callRpc({
          pluginId: "ai-browser", method: "armTotp",
          input: { threadId, tabId, seed, ttlSeconds: minutes * 60 },
          outputSchema: z.object({ tabId: z.string(), totp: z.object({ state: z.literal("armed"), expiresAt: z.string() }) }),
        });

      // -------------------------------------------------------------
      // 3b. REQUEST-ACCESS (agent asks for blanket access; user grants via card)
      // -------------------------------------------------------------
      if (subcmd === "request-access") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_REQUEST_ACCESS}` };
        }
        let hours = MAX_GRANT_HOURS;
        const purposeArgs: string[] = [];
        for (let i = 1; i < argv.length; i++) {
          if (argv[i] === "--hours") hours = Number(argv[++i]);
          else purposeArgs.push(argv[i]!);
        }
        const purpose = purposeArgs.join(" ").trim();
        if (!Number.isFinite(hours) || hours <= 0 || hours > MAX_GRANT_HOURS) {
          return { exitCode: 1, stderr: `--hours must be between 1 and ${MAX_GRANT_HOURS}.` };
        }
        if (!purpose || purpose.length > 300) {
          return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        }
        try {
          await ensureUnlockedSession(ctx.threadId);
          const inputRes = await bb.ui.requestInput({
            threadId: ctx.threadId,
            rendererId: "bitwarden-grant",
            title: "Grant Blanket Bitwarden Access",
            payload: { threadId: ctx.threadId, purpose, hours, maxHours: MAX_GRANT_HOURS },
            timeoutMs: CARD_TIMEOUT_MS,
          }, { signal: ctx.signal });
          if (inputRes.outcome !== "submitted") {
            return { exitCode: 1, stderr: "Blanket access request cancelled or expired." };
          }
          const parsed = grantSubmissionSchema.safeParse(inputRes.value);
          if (!parsed.success) {
            return { exitCode: 1, stderr: "Blanket access not approved." };
          }
          const g = globalAccessGrant.start(ctx.threadId, parsed.data.hours, purpose);
          keepSessionAlive();
          // The card starts on the requested duration and lets the owner shorten it; say so instead of silently granting less than asked.
          const shortened = parsed.data.hours < hours;
          const changedByUser = parsed.data.changedByUser;
          audit({ event: "grant_started", threadId: g.threadId, hours: parsed.data.hours, requestedHours: hours, ...(changedByUser === undefined ? {} : { changedByUser }), purpose });
          const shortenedNote = !shortened ? ""
            : changedByUser ? `; ${hours}h was requested, the owner chose ${parsed.data.hours}h on the approval card`
            : `; ${hours}h was requested, the approval card was submitted with ${parsed.data.hours}h`;
          return {
            exitCode: 0,
            stdout: `Blanket access granted to thread ${g.threadId} until ${new Date(g.expiresAt).toISOString()} (${parsed.data.hours}h${shortenedNote}). Item requests from this thread no longer need per-item approval. End it early with '${USAGE_REVOKE}'. Disclosures are logged to ${AUDIT_LOG}.`,
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: msg || "Access request failed." };
        }
      }

      // -------------------------------------------------------------
      // 4. REQUEST (LOGIN)
      // -------------------------------------------------------------
      if (subcmd === "request" || subcmd === "request-item") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_REQUEST}` };
        }
        if (argv.length < 2) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_REQUEST}` };
        }

        // Parse flags: --type <login|card|note|identity|any>, --card, --login, --note, --identity
        let typeFilter = "any";
        let requestedId = "";
        let totpTabId = "";
        let totpMinutes = 10;
        const positional: string[] = [];

        for (let i = 1; i < argv.length; i++) {
          const arg = argv[i]!;
          if (arg === "--type" || arg === "-t") {
            typeFilter = argv[++i] || "any";
          } else if (arg === "--id") {
            requestedId = argv[++i] || "";
          } else if (arg === "--tab-id") {
            totpTabId = argv[++i] || "";
          } else if (arg === "--minutes") {
            totpMinutes = Number(argv[++i]);
          } else if (arg === "--card") {
            typeFilter = "card";
          } else if (arg === "--login") {
            typeFilter = "login";
          } else if (arg === "--note") {
            typeFilter = "note";
          } else if (arg === "--identity") {
            typeFilter = "identity";
          } else {
            positional.push(arg);
          }
        }

        if (positional.length < 2 && !(positional.length === 1 && typeFilter !== "any")) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_REQUEST}` };
        }

        let target = "";
        let purpose = "";

        if (positional.length === 1 && typeFilter !== "any") {
          target = "";
          purpose = positional[0]!.trim();
        } else {
          target = positional[0]!.trim();
          purpose = positional.slice(1).join(" ").trim();
        }

        if (!purpose || purpose.length > 300) {
          return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        }
        if (!Number.isInteger(totpMinutes) || totpMinutes < 1 || totpMinutes > 30) {
          return { exitCode: 1, stderr: "--minutes must be a whole number from 1 to 30." };
        }

        let isOrigin = false;
        let origin = "";

        // Check if target is a URL
        if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("//")) {
          try {
            origin = normalizeOrigin(target);
            isOrigin = true;
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            return { exitCode: 1, stderr: msg };
          }
        }

        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          let candidateItems: VaultItemSummary[] = [];

          if (isOrigin) {
            candidateItems = await globalBwRunner.listItemsForOrigin(origin, session);
            if (candidateItems.length === 0) {
              const host = new URL(origin).hostname.replace(/^www\./, "");
              const domainParts = host.split(".");
              const query = domainParts.length >= 2 ? domainParts[domainParts.length - 2]! : host;
              candidateItems = await globalBwRunner.searchItems(query, session, typeFilter);
            }
          } else {
            candidateItems = await globalBwRunner.searchItems(target, session, typeFilter);
            if (candidateItems.length === 0 && typeFilter !== "any") {
              candidateItems = await globalBwRunner.searchItems("", session, typeFilter);
            }
          }

          if (candidateItems.length === 0) {
            const hint = isOrigin
              ? `No credentials found in Bitwarden matching origin '${origin}'. Use 'bb bitwarden create-account' to register a new account.`
              : `No items found in Bitwarden matching query '${target}'.`;
            return { exitCode: 1, stderr: hint };
          }

          if (requestedId) {
            // --id pins the request to one item, with or without a grant; never show unrelated matches.
            candidateItems = candidateItems.filter((i) => i.id === requestedId);
            if (candidateItems.length === 0) {
              return { exitCode: 1, stderr: `Item ${requestedId} is not among the matches for this request.` };
            }
          }

          // A login with a TOTP seed also arms this thread's AI Browser tab, so the
          // sign-in goal types a live code (`totp_code`) without a second request.
          const liveTotpTab = candidateItems.some((i) => i.type === "login" && i.hasTotp) ? await totpTabFor(ctx.threadId, totpTabId) : "";

          let selectedItem: VaultItemSummary | undefined;
          const grant = globalAccessGrant.activeFor(ctx.threadId);
          if (grant) {
            // Blanket access: no approval card. Ambiguity is resolved by the agent with --id.
            if (candidateItems.length === 1) {
              selectedItem = candidateItems[0];
            } else {
              return {
                exitCode: 2,
                stderr: `Multiple items match; rerun with --id <item-id>:\n${JSON.stringify(candidateItems.map((i) => ({ id: i.id, name: i.name, username: i.username || "", type: i.type || "other", subtitle: i.subtitle || "" })), null, 2)}`,
              };
            }
          } else {
            const inputRes = await bb.ui.requestInput({
              threadId: ctx.threadId,
              rendererId: "bitwarden-select-item",
              title: typeFilter === "card" ? "Approve Bitwarden Card Share" : "Approve Bitwarden Item Share",
              payload: {
                threadId: ctx.threadId,
                origin: isOrigin ? origin : null,
                target: isOrigin ? origin : (target || `${typeFilter.toUpperCase()} item`),
                purpose,
                items: candidateItems.map((i) => ({
                  id: i.id,
                  name: i.name,
                  username: i.username || "",
                  type: i.type || "other",
                  subtitle: liveTotpTab && i.type === "login" && i.hasTotp
                    ? `${i.subtitle || ""} · TOTP goes to this thread's AI Browser for ${totpMinutes} min`
                    : i.subtitle || "",
                })),
              },
              timeoutMs: CARD_TIMEOUT_MS,
            }, { signal: ctx.signal });

            if (inputRes.outcome !== "submitted") {
              return { exitCode: 1, stderr: "Credential request cancelled or expired." };
            }

            const parsed = selectLoginSubmissionSchema.safeParse(inputRes.value);
            if (!parsed.success) {
              return { exitCode: 1, stderr: "Invalid or unapproved selection." };
            }
            selectedItem = candidateItems.find((i) => i.id === parsed.data.selectedItemId);
          }

          if (!selectedItem) {
            return { exitCode: 1, stderr: "Selected item does not match matching candidates." };
          }

          const disclosed = await globalBwRunner.getDisclosedItem(selectedItem.id, session);
          let totpLive: { tabId: string; armedUntil: string; secret: "totp_code" } | { error: string } | undefined;
          if (disclosed.type === "login" && disclosed.totp && liveTotpTab) {
            try {
              const { totp: seed } = await globalBwRunner.getTotpSeed(selectedItem.id, session);
              const armed = await armTotpInTab(ctx.threadId, liveTotpTab, seed, totpMinutes);
              totpLive = { tabId: armed.tabId, armedUntil: armed.totp.expiresAt, secret: "totp_code" };
            } catch (err: unknown) {
              totpLive = { error: `The AI Browser could not take the TOTP: ${err instanceof Error ? err.message : String(err)}` };
            }
          }
          audit({
            event: "disclosed", threadId: ctx.threadId, itemId: selectedItem.id, itemName: selectedItem.name, approval: grant ? "blanket" : "per-item", purpose,
            ...(disclosed.totp ? { totpExpiresAt: disclosed.totp.expiresAt, totpNext: Boolean(disclosed.totp.next) } : {}),
            ...(totpLive && "tabId" in totpLive ? { totpTabId: totpLive.tabId, totpArmedUntil: totpLive.armedUntil } : {}),
            ...(totpLive && "error" in totpLive ? { totpArmFailed: true } : {}),
          });
          keepSessionAlive();

          if (disclosed.type === "card") {
            return {
              exitCode: 0,
              stdout: JSON.stringify({
                type: "card",
                id: disclosed.id,
                name: disclosed.name,
                card: {
                  cardholderName: disclosed.card?.cardholderName || null,
                  brand: disclosed.card?.brand || null,
                  number: disclosed.card?.number || null,
                  expMonth: disclosed.card?.expMonth || null,
                  expYear: disclosed.card?.expYear || null,
                  code: disclosed.card?.code || null,
                },
                notes: disclosed.notes || null,
                fields: disclosed.fields || null,
              }, null, 2),
            };
          }

          if (disclosed.type === "note") {
            return {
              exitCode: 0,
              stdout: JSON.stringify({
                type: "note",
                id: disclosed.id,
                name: disclosed.name,
                notes: disclosed.notes || null,
                fields: disclosed.fields || null,
              }, null, 2),
            };
          }

          if (disclosed.type === "identity") {
            return {
              exitCode: 0,
              stdout: JSON.stringify({
                type: "identity",
                id: disclosed.id,
                name: disclosed.name,
                identity: disclosed.identity || null,
                notes: disclosed.notes || null,
                fields: disclosed.fields || null,
              }, null, 2),
            };
          }

          return {
            exitCode: 0,
            stdout: JSON.stringify({
              type: "login",
              id: disclosed.id,
              name: disclosed.name,
              origin: isOrigin ? origin : (disclosed.uris?.[0] || null),
              username: disclosed.username || "",
              password: disclosed.password || "",
              // Code valid at hand-out until totpExpiresAt; totpNext is the following
              // step's code, added when fewer than 10 s remain on the current one.
              totp: disclosed.totp?.code ?? null,
              ...(disclosed.totp ? { totpExpiresAt: disclosed.totp.expiresAt } : {}),
              ...(disclosed.totp?.next ? { totpNext: disclosed.totp.next } : {}),
              ...(disclosed.totpError ? { totpError: disclosed.totpError } : {}),
              // The tab holding the seed: an ai_browser_goal there types a code
              // computed at that moment for the `totp_code` secret.
              ...(totpLive ? { totpLive } : {}),
              notes: disclosed.notes || null,
              fields: disclosed.fields || null,
            }),
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: msg || "Item request failed." };
        }
      }

      // -------------------------------------------------------------
      // 4b. REQUEST-TOTP (a fresh code; with --tab-id also typed into that AI Browser tab)
      // -------------------------------------------------------------
      // Returns a code computed now, never the seed. With --tab-id the seed also
      // goes to that tab's in-memory AI Browser slot (so a later goal's
      // `totp_code` secret types a live code) and a fresh code is typed into
      // the page's one-time-code field right away.
      if (subcmd === "request-totp") {
        if (!ctx.threadId) return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_REQUEST_TOTP}` };
        let requestedId = "", tabId = "", minutes = 5;
        const positional: string[] = [];
        for (let i = 1; i < argv.length; i++) {
          const arg = argv[i]!;
          if (arg === "--id") requestedId = argv[++i] || "";
          else if (arg === "--tab-id") tabId = argv[++i] || "";
          else if (arg === "--minutes") minutes = Number(argv[++i]);
          else positional.push(arg);
        }
        if (positional.length < 2) return { exitCode: 1, stderr: `Usage: ${USAGE_REQUEST_TOTP}` };
        const target = positional[0]!.trim();
        const purpose = positional.slice(1).join(" ").trim();
        if (!purpose || purpose.length > 300) return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        if (!Number.isInteger(minutes) || minutes < 1 || minutes > 30) return { exitCode: 1, stderr: "--minutes must be a whole number from 1 to 30." };
        let origin = "", host = "";
        if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("//")) {
          try { origin = normalizeOrigin(target); host = new URL(origin).hostname; }
          catch (err: unknown) { return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) }; }
        }
        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          const found = host
            ? [...(await globalBwRunner.listItemsForOrigin(origin, session)), ...(await globalBwRunner.searchItems(host.split(".").slice(-2, -1)[0] || host, session, "login"))]
            : await globalBwRunner.searchItems(target, session, "login");
          const candidates = [...new Map(found.map((i) => [i.id, i])).values()]
            .filter((i) => (requestedId ? i.id === requestedId : Boolean(i.hasTotp)));
          if (candidates.length === 0) return { exitCode: 1, stderr: requestedId ? `Item ${requestedId} has no TOTP seed.` : `No Bitwarden login item with a TOTP matches ${host ? `'${host}'` : `'${target}'`}.` };

          let selected: VaultItemSummary | undefined;
          const grant = globalAccessGrant.activeFor(ctx.threadId);
          if (grant) {
            // Blanket access: no card, as for `request`. Ambiguity is resolved by the agent with --id.
            if (candidates.length !== 1) {
              return {
                exitCode: 2,
                stderr: `Multiple items with a TOTP match; rerun with --id <item-id>:\n${JSON.stringify(candidates.map((i) => ({ id: i.id, name: i.name, username: i.username || "" })), null, 2)}`,
              };
            }
            selected = candidates[0];
          } else {
            const inputRes = await bb.ui.requestInput({
              threadId: ctx.threadId, rendererId: "bitwarden-select-item", title: "Approve Bitwarden TOTP Use",
              payload: { threadId: ctx.threadId, origin: origin || null, target: `TOTP code ${host ? `for ${host}` : `"${target}"`}${tabId ? ", also typed into this thread's AI Browser" : ""}`, purpose,
                items: candidates.map((i) => ({ id: i.id, name: i.name, username: i.username || "", type: "login", subtitle: "Time-based one-time password" })) },
              timeoutMs: CARD_TIMEOUT_MS,
            }, { signal: ctx.signal });
            if (inputRes.outcome !== "submitted") return { exitCode: 1, stderr: "TOTP request cancelled or expired." };
            const parsed = selectLoginSubmissionSchema.safeParse(inputRes.value);
            if (!parsed.success || !parsed.data.approved) return { exitCode: 1, stderr: "TOTP use not approved." };
            selected = candidates.find((i) => i.id === parsed.data.selectedItemId);
          }
          if (!selected) return { exitCode: 1, stderr: "Selected item does not match the candidates." };

          const { name, totp: seed } = await globalBwRunner.getTotpSeed(selected.id, session);
          const config = parseTotpSeed(seed);
          const uris = selected.uris;
          const outputHost = host || (() => { try { return uris.map((u) => new URL(u).hostname).find(Boolean) || ""; } catch { return ""; } })();
          const auditBase = { threadId: ctx.threadId, itemId: selected.id, itemName: name, host: outputHost, approval: grant ? "blanket" : "per-item", purpose };
          const base = { type: "totp", id: selected.id, name, host: outputHost };

          if (!tabId) {
            const code = totpWindow(config);
            audit({ event: "totp_disclosed", ...auditBase, expiresAt: code.expiresAt, next: Boolean(code.next) });
            keepSessionAlive();
            return {
              exitCode: 0,
              stdout: JSON.stringify({ ...base, code: code.code, expiresAt: code.expiresAt, ...(code.next ? { next: code.next } : {}) }, null, 2),
            };
          }

          const armed = await armTotpInTab(ctx.threadId, tabId, seed, minutes);
          // Waits out the last seconds of a step so the typed code has >= 10 s left.
          const code = await freshTotp(config);
          let fill: { filled: boolean; fields: number; reason?: string };
          try {
            fill = await bb.sdk.plugins.callRpc({
              pluginId: "ai-browser", method: "fillOneTimeCode",
              input: { threadId: ctx.threadId, tabId: armed.tabId, code: code.code },
              outputSchema: z.object({ tabId: z.string(), filled: z.boolean(), fields: z.number(), reason: z.string().optional() }),
            });
          } catch (err: unknown) {
            fill = { filled: false, fields: 0, reason: (err instanceof Error ? err.message : String(err)).split(code.code).join("[code]") };
          }
          audit({ event: "totp_disclosed", ...auditBase, expiresAt: code.expiresAt, tabId: armed.tabId, armedUntil: armed.totp.expiresAt, filled: fill.filled });
          keepSessionAlive();
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              ...base,
              code: code.code,
              expiresAt: code.expiresAt,
              tabId: armed.tabId,
              filled: fill.filled,
              ...(fill.filled ? { fields: fill.fields } : { fillError: fill.reason || "No one-time-code field was filled." }),
              armedUntil: armed.totp.expiresAt,
            }, null, 2),
          };
        } catch (err: unknown) {
          return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
        }
      }

      // -------------------------------------------------------------
      // 4c. APPEND-NOTE (adds text below an existing item's notes)
      // -------------------------------------------------------------
      // This changes an item the owner already has, so it always takes the
      // owner's approval of the item, blanket access or not. The note text
      // may hold a secret: it stays off the card and out of the audit log.
      if (subcmd === "append-note") {
        if (!ctx.threadId) return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_APPEND_NOTE}` };
        let requestedId = "", typeFilter = "any", note = "";
        const positional: string[] = [];
        for (let i = 1; i < argv.length; i++) {
          const arg = argv[i]!;
          let secret: { text: string; next: number } | null;
          try { secret = readSecretTextFlag(argv, i, "note"); }
          catch (err: unknown) { return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) }; }
          if (secret) { note = secret.text.trim(); i = secret.next; }
          else if (arg === "--id") requestedId = argv[++i] || "";
          else if (arg === "--type" || arg === "-t") typeFilter = argv[++i] || "any";
          else positional.push(arg);
        }
        if (positional.length < 2 || !note) return { exitCode: 1, stderr: `Usage: ${USAGE_APPEND_NOTE}` };
        const target = positional[0]!.trim();
        const purpose = positional.slice(1).join(" ").trim();
        if (!purpose || purpose.length > 300) return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        let origin = "";
        if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("//")) {
          try { origin = normalizeOrigin(target); }
          catch (err: unknown) { return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) }; }
        }
        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          let found = origin ? await globalBwRunner.listItemsForOrigin(origin, session) : await globalBwRunner.searchItems(target, session, typeFilter);
          if (found.length === 0 && origin) {
            const host = new URL(origin).hostname.replace(/^www\./, "");
            found = await globalBwRunner.searchItems(host.split(".").slice(-2, -1)[0] || host, session, typeFilter);
          }
          const candidates = requestedId ? found.filter((i) => i.id === requestedId) : found;
          if (candidates.length === 0) {
            return { exitCode: 1, stderr: requestedId ? `Item ${requestedId} is not among the matches for '${target}'.` : `No items found in Bitwarden matching '${target}'.` };
          }
          const inputRes = await bb.ui.requestInput({
            threadId: ctx.threadId, rendererId: "bitwarden-select-item", title: "Approve Bitwarden Note Update",
            payload: { threadId: ctx.threadId, action: "append-note", origin: origin || null, target: origin || target, purpose,
              items: candidates.map((i) => ({ id: i.id, name: i.name, username: i.username || "", type: i.type || "other", subtitle: i.subtitle || "" })) },
            timeoutMs: CARD_TIMEOUT_MS,
          }, { signal: ctx.signal });
          if (inputRes.outcome !== "submitted") return { exitCode: 1, stderr: "Note update cancelled or expired." };
          const parsed = selectLoginSubmissionSchema.safeParse(inputRes.value);
          if (!parsed.success || !parsed.data.approved) return { exitCode: 1, stderr: "Note update not approved." };
          const selected = candidates.find((i) => i.id === parsed.data.selectedItemId);
          if (!selected) return { exitCode: 1, stderr: "Selected item does not match the candidates." };
          await globalBwRunner.appendItemNotes(selected.id, note, session);
          audit({ event: "note_appended", threadId: ctx.threadId, itemId: selected.id, itemName: selected.name, approval: "per-item", purpose, noteChars: note.length });
          keepSessionAlive();
          return { exitCode: 0, stdout: `Note added to Bitwarden item '${selected.name}' (ID: ${selected.id}).` };
        } catch (err: unknown) {
          return { exitCode: 1, stderr: `Failed to add note: ${err instanceof Error ? err.message : String(err)}` };
        }
      }

      // -------------------------------------------------------------
      // 4d. UPDATE-ITEM (replace a login TOTP, hidden custom field, and notes)
      // -------------------------------------------------------------
      // All three values are secret-capable and arrive through stdin flags.
      // They are never included in the approval card, audit record, or output.
      if (subcmd === "update-item") {
        if (!ctx.threadId) return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_UPDATE_ITEM}` };
        let requestedId = "", fieldName = "", totp = "", fieldValue = "", notes = "", payloadText = "";
        const positional: string[] = [];
        for (let i = 1; i < argv.length; i++) {
          const arg = argv[i]!;
          let secret: { text: string; next: number } | null;
          try {
            secret = readSecretTextFlag(argv, i, "payload");
            if (secret) { payloadText = secret.text; i = secret.next; continue; }
            secret = readSecretTextFlag(argv, i, "totp");
            if (secret) { totp = secret.text.trim(); i = secret.next; continue; }
            secret = readSecretTextFlag(argv, i, "field");
            if (secret) { fieldValue = secret.text.trim(); i = secret.next; continue; }
            secret = readSecretTextFlag(argv, i, "notes");
            if (secret) { notes = secret.text.trim(); i = secret.next; continue; }
          } catch (err: unknown) {
            return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
          }
          if (arg === "--id") requestedId = argv[++i] || "";
          else if (arg === "--field-name") fieldName = (argv[++i] || "").trim();
          else positional.push(arg);
        }
        if (payloadText) {
          try {
            const parsed = JSON.parse(payloadText) as { totp?: unknown; fieldValue?: unknown; notes?: unknown };
            if (!parsed || typeof parsed !== "object"
              || typeof parsed.totp !== "string"
              || typeof parsed.fieldValue !== "string"
              || typeof parsed.notes !== "string") {
              return { exitCode: 1, stderr: "Payload must be a JSON object with string keys totp, fieldValue, and notes." };
            }
            totp = parsed.totp.trim();
            fieldValue = parsed.fieldValue.trim();
            notes = parsed.notes.trim();
          } catch {
            return { exitCode: 1, stderr: "Payload must be valid JSON." };
          }
        }
        if (positional.length < 2 || !totp || !fieldName || !fieldValue || !notes) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_UPDATE_ITEM}` };
        }
        if (fieldName.length > 100) return { exitCode: 1, stderr: "Field name must be 1–100 characters." };
        const target = positional[0]!.trim();
        const purpose = positional.slice(1).join(" ").trim();
        if (!purpose || purpose.length > 300) return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        let origin = "";
        if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("//")) {
          try { origin = normalizeOrigin(target); }
          catch (err: unknown) { return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) }; }
        }
        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          let found = origin ? await globalBwRunner.listItemsForOrigin(origin, session) : await globalBwRunner.searchItems(target, session, "login");
          if (found.length === 0 && origin) {
            const host = new URL(origin).hostname.replace(/^www\./, "");
            found = await globalBwRunner.searchItems(host.split(".").slice(-2, -1)[0] || host, session, "login");
          }
          const candidates = (requestedId ? found.filter((i) => i.id === requestedId) : found).filter((i) => i.type === "login");
          if (candidates.length === 0) {
            return { exitCode: 1, stderr: requestedId ? `Login item ${requestedId} is not among the matches for '${target}'.` : `No login items found in Bitwarden matching '${target}'.` };
          }
          const inputRes = await bb.ui.requestInput({
            threadId: ctx.threadId, rendererId: "bitwarden-select-item", title: "Approve Bitwarden Item Update",
            payload: { threadId: ctx.threadId, action: "update-item", origin: origin || null, target: origin || target, purpose,
              items: candidates.map((i) => ({ id: i.id, name: i.name, username: i.username || "", type: "login", subtitle: i.subtitle || "" })) },
            timeoutMs: CARD_TIMEOUT_MS,
          }, { signal: ctx.signal });
          if (inputRes.outcome !== "submitted") return { exitCode: 1, stderr: "Item update cancelled or expired." };
          const parsed = selectLoginSubmissionSchema.safeParse(inputRes.value);
          if (!parsed.success || !parsed.data.approved) return { exitCode: 1, stderr: "Item update not approved." };
          const selected = candidates.find((i) => i.id === parsed.data.selectedItemId);
          if (!selected) return { exitCode: 1, stderr: "Selected item does not match the candidates." };
          await globalBwRunner.updateLoginSecrets(selected.id, { totp, fieldName, fieldValue, notes }, session);
          audit({ event: "item_updated", threadId: ctx.threadId, itemId: selected.id, itemName: selected.name, approval: "per-item", purpose, fieldName, totpChars: totp.length, fieldChars: fieldValue.length, notesChars: notes.length });
          keepSessionAlive();
          return { exitCode: 0, stdout: `Bitwarden login item '${selected.name}' updated (ID: ${selected.id}).` };
        } catch (err: unknown) {
          return { exitCode: 1, stderr: `Failed to update item: ${err instanceof Error ? err.message : String(err)}` };
        }
      }

      // -------------------------------------------------------------
      // 4b. REQUEST-PASSKEY (a passkey for one WebAuthn ceremony in the AI Browser)
      // -------------------------------------------------------------
      // The private key goes from the vault straight into a virtual
      // authenticator on the thread's AI Browser tab (ai-browser plugin RPC
      // armPasskey); stdout only says which passkey is ready where. A passkey
      // signs in as its owner wherever it is used, so it always takes the
      // owner's approval of the item, blanket access or not.
      if (subcmd === "request-passkey") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_REQUEST_PASSKEY}` };
        }
        let requestedId = "";
        let tabId = "";
        let minutes = 10;
        const positional: string[] = [];
        for (let i = 1; i < argv.length; i++) {
          const arg = argv[i]!;
          if (arg === "--id") requestedId = argv[++i] || "";
          else if (arg === "--tab-id") tabId = argv[++i] || "";
          else if (arg === "--minutes") minutes = Number(argv[++i]);
          else positional.push(arg);
        }
        if (positional.length < 2) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_REQUEST_PASSKEY}` };
        }
        const target = positional[0]!.trim();
        const purpose = positional.slice(1).join(" ").trim();
        if (!purpose || purpose.length > 300) {
          return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        }
        if (!Number.isInteger(minutes) || minutes < 1 || minutes > 30) {
          return { exitCode: 1, stderr: "--minutes must be a whole number from 1 to 30." };
        }
        let origin = "";
        let host = "";
        if (target.startsWith("http://") || target.startsWith("https://") || target.startsWith("//")) {
          try {
            origin = normalizeOrigin(target);
            host = new URL(origin).hostname;
          } catch (err: unknown) {
            return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) };
          }
        }
        const forHost = (rpId: string) => !host || rpIdMatchesHost(rpId, host);

        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          const found = host
            ? [
                ...(await globalBwRunner.listItemsForOrigin(origin, session)),
                ...(await globalBwRunner.searchItems(host.split(".").slice(-2, -1)[0] || host, session, "login")),
              ]
            : await globalBwRunner.searchItems(target, session, "login");
          const candidates = [...new Map(found.map((i) => [i.id, i])).values()]
            .filter((i) => i.passkeys?.some((p) => forHost(p.rpId)))
            .filter((i) => !requestedId || i.id === requestedId);
          if (candidates.length === 0) {
            return {
              exitCode: 1,
              stderr: requestedId
                ? `Item ${requestedId} has no passkey matching this request.`
                : `No Bitwarden login item with a passkey matches ${host ? `'${host}'` : `'${target}'`}.`,
            };
          }

          const inputRes = await bb.ui.requestInput({
            threadId: ctx.threadId,
            rendererId: "bitwarden-select-item",
            title: "Approve Bitwarden Passkey Use",
            payload: {
              threadId: ctx.threadId,
              origin: origin || null,
              target: `Passkey ${host ? `for ${host}` : `"${target}"`}, used once in this thread's AI Browser`,
              purpose,
              items: candidates.map((i) => ({
                id: i.id,
                name: i.name,
                username: i.username || "",
                type: "login",
                subtitle: `Passkey: ${(i.passkeys || []).map((p) => `${p.rpId}${p.userName ? ` · ${p.userName}` : ""}`).join(", ")}`,
              })),
            },
            timeoutMs: CARD_TIMEOUT_MS,
          }, { signal: ctx.signal });
          if (inputRes.outcome !== "submitted") {
            return { exitCode: 1, stderr: "Passkey request cancelled or expired." };
          }
          const parsed = selectLoginSubmissionSchema.safeParse(inputRes.value);
          if (!parsed.success || !parsed.data.approved) {
            return { exitCode: 1, stderr: "Passkey use not approved." };
          }
          const selected = candidates.find((i) => i.id === parsed.data.selectedItemId);
          if (!selected) {
            return { exitCode: 1, stderr: "Selected item does not match the candidates." };
          }

          const { name, passkeys } = await globalBwRunner.getPasskeys(selected.id, session);
          const usable = passkeys.filter((p) => p?.rpId && forHost(p.rpId));
          if (usable.length !== 1) {
            return {
              exitCode: 1,
              stderr: usable.length
                ? `Item ${selected.id} holds ${usable.length} passkeys for this request; name the site with an https origin so one matches.`
                : `Item ${selected.id} no longer holds a matching passkey.`,
            };
          }
          const credential = toWebAuthnCredential(usable[0]!);
          const auditBase = { threadId: ctx.threadId, itemId: selected.id, itemName: name, rpId: credential.rpId, approval: "per-item", purpose };
          let armed: { tabId: string; passkey: { rpId: string; userName: string; expiresAt: string } };
          try {
            armed = await bb.sdk.plugins.callRpc({
              pluginId: "ai-browser",
              method: "armPasskey",
              input: { threadId: ctx.threadId, ...(tabId ? { tabId } : {}), credential: { ...credential }, ttlSeconds: minutes * 60 },
              outputSchema: z.object({
                tabId: z.string(),
                passkey: z.object({ rpId: z.string(), userName: z.string(), expiresAt: z.string() }),
              }),
            });
          } catch (err: unknown) {
            audit({ event: "passkey_release_failed", ...auditBase });
            throw new Error(`The AI Browser could not take the passkey: ${err instanceof Error ? err.message : String(err)}`);
          }
          audit({ event: "passkey_released", ...auditBase, tabId: armed.tabId, expiresAt: armed.passkey.expiresAt });
          keepSessionAlive();
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              type: "passkey",
              id: selected.id,
              name,
              rpId: armed.passkey.rpId,
              userName: armed.passkey.userName,
              tabId: armed.tabId,
              expiresAt: armed.passkey.expiresAt,
              usage: `AI Browser tab ${armed.tabId} answers the next passkey prompt for ${armed.passkey.rpId} by itself, then forgets the passkey (also at expiresAt). Run the sign-in as an ai_browser_goal on that tab.`,
            }, null, 2),
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: msg || "Passkey request failed." };
        }
      }

      // -------------------------------------------------------------
      // 5. CREATE-ACCOUNT (SIGNUP)
      // -------------------------------------------------------------
      if (subcmd === "create-account") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_CREATE}` };
        }

        let origin: string;
        try {
          origin = normalizeOrigin(argv[1]!);
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: msg };
        }

        // Parse flags: --username <email>, --name <label>
        let username = "";
        let customName = "";
        let purposeArgs: string[] = [];

        for (let i = 2; i < argv.length; i++) {
          if (argv[i] === "--username" || argv[i] === "-u") {
            username = argv[++i] || "";
          } else if (argv[i] === "--name" || argv[i] === "-n") {
            customName = argv[++i] || "";
          } else {
            purposeArgs.push(argv[i]!);
          }
        }

        const purpose = purposeArgs.join(" ").trim();
        if (!username) {
          return { exitCode: 1, stderr: "Missing required --username flag." };
        }
        if (!purpose || purpose.length > 300) {
          return { exitCode: 1, stderr: "Purpose must be 1–300 characters." };
        }

        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          const generatedPassword = globalBwRunner.generatePassword(24);
          const hostname = new URL(origin).hostname;
          const itemName = customName || `${hostname} (${username})`;

          // Pre-commit item to Bitwarden with Pending status
          const stagedNote = `Created by BB Agent in thread ${ctx.threadId} at ${new Date().toISOString()}.\nStatus: Pending Registration Confirmation.`;
          const createdItem = await globalBwRunner.createLoginItem({
            name: itemName,
            origin,
            username,
            password: generatedPassword,
            notes: stagedNote,
          }, session);

          // No approval card: this only creates a new item holding a freshly
          // generated password; it never discloses an existing vault item.
          const blanket = globalAccessGrant.activeFor(ctx.threadId);
          audit({ event: "account_created", threadId: ctx.threadId, itemId: createdItem.id, itemName, approval: blanket ? "blanket" : "none", origin, username, purpose });

          keepSessionAlive();
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              itemId: createdItem.id,
              origin,
              username,
              password: generatedPassword,
              status: "pending_confirmation",
            }),
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: msg || "Account creation failed." };
        }
      }

      // -------------------------------------------------------------
      // 6. CONFIRM-ACCOUNT
      // -------------------------------------------------------------
      if (subcmd === "confirm-account") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_CONFIRM}` };
        }
        const itemId = argv[1];
        if (!itemId) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_CONFIRM}` };
        }

        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          const confirmedNote = `Created by BB Agent in thread ${ctx.threadId} on ${new Date().toISOString()}.\nVerified and confirmed.`;
          await globalBwRunner.updateItemNotes(itemId, confirmedNote, session);
          keepSessionAlive();
          return {
            exitCode: 0,
            stdout: `Account item ${itemId} confirmed in Bitwarden vault. Status updated to verified.`,
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: `Failed to confirm account: ${msg}` };
        }
      }

      // -------------------------------------------------------------
      // 7. SAVE-PASSPORT
      // -------------------------------------------------------------
      if (subcmd === "save-passport") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_SAVE_PASSPORT}` };
        }
        if (argv.length < 2) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_SAVE_PASSPORT}` };
        }

        const passportNumber = argv[1]!;
        let name = "Passport";
        let first = "";
        let last = "";
        let dob = "";
        let notes = "";

        for (let i = 2; i < argv.length; i++) {
          const arg = argv[i];
          let secret: { text: string; next: number } | null;
          try { secret = readSecretTextFlag(argv, i, "notes"); }
          catch (err: unknown) { return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) }; }
          if (secret) { notes = secret.text || notes; i = secret.next; }
          else if (arg === "--name" || arg === "-n") name = argv[++i] || name;
          else if (arg === "--first") first = argv[++i] || first;
          else if (arg === "--last") last = argv[++i] || last;
          else if (arg === "--dob") dob = argv[++i] || dob;
        }

        const holder = [first, last].filter(Boolean).join(" ");

        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          const fullNotes = [
            `Passport: ${passportNumber}`,
            dob ? `DOB: ${dob}` : null,
            notes || null,
          ].filter(Boolean).join("\n");

          const identityItem = await globalBwRunner.createIdentityItem({
            name: holder ? `${name} (${holder})` : name,
            firstName: first,
            lastName: last,
            passportNumber,
            dob,
            notes: fullNotes,
          }, session);

          const noteItem = await globalBwRunner.createSecureNoteItem({
            name: holder ? `Passport - ${holder}` : name,
            notes: fullNotes,
            fields: {
              PassportNumber: passportNumber,
              DateOfBirth: dob || "",
            },
          }, session);

          keepSessionAlive();
          return {
            exitCode: 0,
            stdout: `Successfully saved the passport to Bitwarden vault (Identity ID: ${identityItem.id}, Secure Note ID: ${noteItem.id}).`,
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: `Failed to save passport: ${msg}` };
        }
      }

      // -------------------------------------------------------------
      // 8. SAVE-NOTE
      // -------------------------------------------------------------
      if (subcmd === "save-note") {
        if (!ctx.threadId) {
          return { exitCode: 1, stderr: `Run in a bb thread: ${USAGE_SAVE_NOTE}` };
        }
        if (argv.length < 3) {
          return { exitCode: 1, stderr: `Usage: ${USAGE_SAVE_NOTE}` };
        }
        const title = argv[1]!;
        let content = "";
        const stray: string[] = [];
        for (let i = 2; i < argv.length; i++) {
          let secret: { text: string; next: number } | null;
          try { secret = readSecretTextFlag(argv, i, "content"); }
          catch (err: unknown) { return { exitCode: 1, stderr: err instanceof Error ? err.message : String(err) }; }
          if (secret) { content = secret.text; i = secret.next; }
          else stray.push(argv[i]!);
        }
        if (stray.length > 0) {
          // The old `save-note <title> "<content>"` form: refuse rather than save text that just sat in argv.
          return { exitCode: 1, stderr: `Note content as a positional argument is no longer accepted. ${PIPE_HINT}\nUsage: ${USAGE_SAVE_NOTE}` };
        }
        if (!content.trim()) {
          return { exitCode: 1, stderr: `Empty note content. Usage: ${USAGE_SAVE_NOTE}` };
        }
        try {
          const session = await ensureUnlockedSession(ctx.threadId);
          const item = await globalBwRunner.createSecureNoteItem({
            name: title,
            notes: content,
          }, session);
          keepSessionAlive();
          return {
            exitCode: 0,
            stdout: `Secure note '${title}' saved to Bitwarden vault (ID: ${item.id}).`,
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          return { exitCode: 1, stderr: `Failed to save note: ${msg}` };
        }
      }

      return {
        exitCode: 1,
        stderr: `Unknown subcommand '${subcmd}'. Available commands:\n${fullHelp}`,
      };
    },
  });
}
