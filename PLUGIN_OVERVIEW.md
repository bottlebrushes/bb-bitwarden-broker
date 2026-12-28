An agent that needs a password asks for it by site or name and says why. You get a card in bb with the matching vault items, pick one, and approve or deny. The agent never sees your master password, the vault session, or items you didn't approve.

## What you get

- Approval cards for logins, payment cards, secure notes, identities, one-time codes and passkeys.
- One-time codes worked out from the item's seed. The seed itself is never handed over.
- Time-limited access for one thread when a task needs several items, up to 24 hours, which you can shorten or revoke.
- New accounts saved to the vault with a generated password. This needs no approval, because nothing existing is disclosed.
- A log of every disclosure in `~/.bb/logs/bitwarden-broker-audit.jsonl`, without the secret values.

## For agents

The `bb bitwarden` command and its bundled skill: `status`, `request`, `request-item`, `request-totp`, `request-passkey`, `request-access`, `create-account`, `save-note` and more.

## Requirements

- A Bitwarden account and the Bitwarden CLI (`bw`), installed and signed in on the computer that runs the bb server. Run `bw login` there once. You unlock the vault from a card in bb.
- Passkeys, and codes typed straight into a page, also need the AI Browser plugin. Everything else works without it.

An approved secret is given to the agent, so it reaches the model provider that agent uses. Approve only what the task needs.
