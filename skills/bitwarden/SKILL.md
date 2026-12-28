---
name: bitwarden
description: Brokered Bitwarden credential management. Retrieve logins, credit cards, secure notes, and identities on demand with user approval, save new accounts with generated passwords to Bitwarden (no approval needed), or check vault lock status. Never exposes master passwords or unrestricted vault access.
---

# Bitwarden Credential Broker

Use the `bb bitwarden` CLI to interact with the user's Bitwarden vault securely. Disclosing any existing vault item requires explicit user approval via a UI card; creating a new account item (`create-account`, `confirm-account`) does not. Master passwords, vault sessions, and unapproved items are never exposed to the agent.

## Available Commands

### 1. Check Status
Check if the Bitwarden CLI is installed, whether the vault is locked/unlocked, and remaining session TTL:
```bash
bb bitwarden status
```

### 2. Request Vault Items & Credentials (On-Demand Approval)
Request access to credentials, credit cards, secure notes, or identities from Bitwarden. The user is presented with a private UI card displaying matching candidate items with type badges. The user selects an item and approves disclosure.

**Approval cards wait for the owner.** Every card (unlock, blanket access, item share, TOTP, note update, passkey) stays up for 24 hours, or until the owner acts or the command that posted it ends. Post once and wait: run the command as a long-lived background job, with no short `timeout` wrapper (killing the command withdraws its card). If the vault is locked, one unlock serves every thread: when any thread's unlock card is submitted, the other threads' pending unlock cards are withdrawn and their requests carry on.

```bash
# Request by HTTPS origin:
bb bitwarden request <https-origin> "<purpose>"

# Request any item by name or search query (e.g. credit card, note, login):
bb bitwarden request "<search-query>" "<purpose>" [--type <login|card|note|identity|any>]
bb bitwarden request-item "<search-query>" "<purpose>" [--type <login|card|note|identity|any>]

# Filter specifically for credit cards:
bb bitwarden request --card "<purpose>"
bb bitwarden request-item "business card" "<purpose>" --card
```

#### Output Formats:
* **Credit Card (`type: "card"`)**:
  `{ type: "card", id, name, card: { cardholderName, brand, number, expMonth, expYear, code }, notes, fields }`
* **Login (`type: "login"`)**:
  `{ type: "login", id, name, origin, username, password, totp, totpExpiresAt, totpNext?, totpLive?, notes, fields }`
  **2FA sign-in in the AI Browser needs only this one request.** When the item has a TOTP seed and the thread has an AI Browser tab (or you pass `--tab-id <tab>`), the same request also hands the seed to that tab's in-memory slot for `--minutes` (default 10, max 30) and returns `totpLive: { tabId, armedUntil, secret: "totp_code" }`. Run the sign-in `ai_browser_goal` on that tab with `secrets: { "username": …, "password": …, "totp_code": "live TOTP" }`: the daemon computes the code at the moment it types `totp_code`, so it is never stale, however long the approval or the password step took. Open the AI Browser tab before the request (e.g. a first goal that loads the sign-in page); with no tab nothing is armed and none is opened. `totpLive: { error }` means arming failed (the credentials are still returned).
  `totp` is the code current at hand-out (computed by the broker from the item's seed; the seed is never returned), valid until `totpExpiresAt`; when fewer than 10 s remain, `totpNext: { code, validFrom, expiresAt }` holds the following step's code. Use these only outside the AI Browser, typed right away; `totpError` explains a seed that could not produce a code.
* **Secure Note (`type: "note"`)**:
  `{ type: "note", id, name, notes, fields }`
* **Identity (`type: "identity"`)**:
  `{ type: "identity", id, name, identity, notes, fields }`

Examples:
```bash
bb bitwarden request https://us.posthog.com "Log into PostHog to view session replay"
bb bitwarden request-item "business credit card" "Pay for Air France flight tickets" --card
```

### 2b. Request Blanket Access (one approval, time-boxed)
For multi-step tasks that need several vault items, ask once instead of per item. The user grants or denies on an approval card, which starts on the requested duration and lets them shorten it (max 24h). Each grant covers only the requesting thread; several threads can hold grants at once, each with its own expiry, and a new grant never ends another thread's. A grant ends on expiry, `bb bitwarden revoke` from the same thread, `bb bitwarden revoke --all`, `bb bitwarden lock` (ends every grant), or a bb restart / plugin reload. The vault session stays unlocked as long as the longest live grant. Every disclosure is logged to `~/.bb/logs/bitwarden-broker-audit.jsonl`.
```bash
bb bitwarden request-access --hours 24 "<purpose>"
bb bitwarden revoke          # this thread's grant only
bb bitwarden revoke --all    # every thread's grant
```
While granted, `request`/`request-item`/`request-totp` return without a card. If a search matches several items, the command exits 2 and lists candidates (id, name, username, type; no secrets); rerun with `--id <item-id>`. If the owner shortens the duration, the output says so (`4h; 24h was requested, the owner chose 4h …`) and the audit entry records `hours`, `requestedHours` and `changedByUser`. Passkey and note-update cards still need per-item approval under a grant; they name the asking thread, and the passkey card stays open 15 minutes.
### 2c. Use a Passkey in the AI Browser
A login item's passkey (Bitwarden `fido2Credentials`), for one sign-in in this thread's AI Browser tab:
```bash
bb bitwarden request-passkey <https-origin-or-search> "<purpose>" [--id <item-id>] [--tab-id <ai-browser-tab>] [--minutes <1-30>]
```
Always shows a per-item approval card, also under blanket access. The private key goes straight into a WebAuthn virtual authenticator on the AI Browser tab (default: the thread's active tab); output is `{ type: "passkey", id, name, rpId, userName, tabId, expiresAt, usage }`, never the key. The tab answers the next passkey prompt for that `rpId`, then forgets the passkey (also at `expiresAt`, default 10 minutes). Run the sign-in as an `ai_browser_goal` on that tab. Only ECDSA P-256 passkeys are supported. Releases are logged as `passkey_released` in the audit log.

### 2d. Get a fresh TOTP code on its own (optionally typed into the AI Browser)
Not needed for a normal AI Browser sign-in: the login `request` above already arms the tab. Use this for a code outside the browser, to fill an OTP field without a goal, or to re-arm a tab after `armedUntil`.
```bash
bb bitwarden request-totp <https-origin-or-search> "<purpose>" [--id <item-id>] [--tab-id <ai-browser-tab>] [--minutes <1-30, default 5>]
```
Per-item approval card, or none while blanket access is active for this thread. The broker computes the code at hand-out from the item's seed (`otpauth://` algorithm/digits/period, bare base32, or `steam://`); the seed is never returned. Output: `{ type: "totp", id, name, host, code, expiresAt, next? }`, where `next: { code, validFrom, expiresAt }` appears when fewer than 10 s remain on `code`. Call it right before the code is typed; it is cheap to call again under blanket access.

With `--tab-id` the code also goes into that AI Browser tab: the broker waits out the last seconds of a step (so the code has at least 10 s left), then types it into the page's one-time-code field (an `autocomplete="one-time-code"`/OTP-named field or split digit boxes) with real key events. Output adds `tabId`, `filled` (and `fields`, or `fillError` when no OTP field was found or it did not keep the code), and `armedUntil`: the tab also keeps the seed in memory until then (`--minutes`), so a following `ai_browser_goal` on that tab with `secrets: { "totp_code": "armed TOTP" }` types a live code. Submit promptly after `filled: true`. Every hand-out is logged as `totp_disclosed` (item, approval, expiry, tab, filled; never a code or the seed).
### 3. Automated Account Creation (Signup)
Generate a high-entropy 24-character password and save a new login entry in Bitwarden with status "Pending Registration Confirmation". **No approval card**: the owner has pre-approved saving new accounts, so the command returns immediately (it only creates a new item and never discloses an existing one). If the vault is locked, the unlock card still appears first. Each creation is logged as `account_created` in `~/.bb/logs/bitwarden-broker-audit.jsonl`. Returns `{ itemId, origin, username, password, status }`:
```bash
bb bitwarden create-account <https-origin> --username <email-or-username> "<purpose>" [--name <entry-label>]
```
Example:
```bash
bb bitwarden create-account https://app.supabase.com --username "user@example.com" "Sign up for new Supabase project"
```

### 4. Confirm Account Registration
After successfully submitting the registration form and verifying the account on the target website, mark the Bitwarden item as verified (removes the "Pending Registration" note). No approval card:
```bash
bb bitwarden confirm-account <item-id>
```

### 5. Save Passport or Secure Identity
Save passport details securely into Bitwarden as an Identity item and Secure Note:
```bash
bb bitwarden save-passport <passport-number> [--name <label>] [--dob <dob>] [--first <first>] [--last <last>] [--notes-stdin | --notes-b64-stdin]
```
Example:
```bash
bb bitwarden save-passport "<passport-number>" --first "Ada" --last "Lovelace" --dob "<MM/DD/YYYY>"
```

### 6. Save Secure Note
Save an encrypted secure note directly to the vault. The content is piped on stdin, never typed as an argument (arguments show in the process list and in shell traces):
```bash
printf '%s' "$TEXT" | bb bitwarden save-note "<title>" --content-stdin        # one line
base64 -w0 note | bb bitwarden save-note "<title>" --content-b64-stdin     # several lines; keep note 0600, delete it after
```
Never build the content with `$(...)` or a quoted value on the `bb` command line. The command prints only the title and item ID, never the content.

### 6b. Add a Note to an Existing Item
Add text below an existing item's notes (e.g. an app password on the account's login). The owner always approves the item on a card, blanket access or not; the card and the audit log never show the note text, and nothing is disclosed to the agent:
```bash
printf '%s' "$TEXT" | bb bitwarden append-note <https-origin-or-search> "<purpose>" --note-stdin [--type <login|card|note|identity|any>] [--id <item-id>]
# several lines: base64 -w0 <0600-file> | ... --note-b64-stdin
```

### 6c. Rotate a login TOTP and replace secret fields/notes
Update an existing login item with one owner-approved operation. The command replaces `login.totp`, replaces (or creates) the named hidden custom field (`type: 1`), and replaces the notes. Put the three values in one JSON object and pipe it through stdin; the approval card, audit log, and output contain no secret values:
```bash
chmod 600 update-secrets.json
base64 -w0 update-secrets.json | bb bitwarden update-item https://supabase.com "Rotate Supabase MFA secrets" \
  --field-name recovery_codes --payload-b64-stdin --id <item-id>
rm -f update-secrets.json
```
The JSON object has string keys `totp`, `fieldValue`, and `notes`. Use a 0600 temporary file (and delete it immediately after the command); never put a seed, recovery code, or note content in an argument. The custom field is hidden in Bitwarden and named by `--field-name`.

### 7. Lock Vault
Immediately locks the Bitwarden vault and destroys the in-memory session key:
```bash
bb bitwarden lock
```

### 8. Unlock Vault
Explicitly triggers the master password unlock card if needed ahead of time:
```bash
bb bitwarden unlock
```
