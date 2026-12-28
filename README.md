# Bitwarden Broker

A [bb](https://github.com/get-bb/bb) plugin that lets agents ask for items in your Bitwarden vault. You approve each request on a card.

## Install

1. Install the [Bitwarden CLI](https://bitwarden.com/help/cli/) on the computer that runs the bb server, and sign in once with `bw login`.
2. Install the plugin:

   ```sh
   bb plugin install bitwarden-broker
   ```

3. Check it: `bb bitwarden status`.

`bb bitwarden --help` lists every command. The skill in `skills/bitwarden/SKILL.md` tells agents how to use them.

## What an agent can and can't see

- It sees an item only after you approve it on a card, or while a time-limited grant you approved is active for its thread.
- It never sees the master password or the vault session. The session key is kept in memory only and is gone after a restart.
- It never sees a one-time code's seed, only a code.
- What you approve is handed to the agent, and so to its model provider.
- Each disclosure is logged to `~/.bb/logs/bitwarden-broker-audit.jsonl` without the secret values.

## Development

```sh
npm install
npm run typecheck
npm test
bb plugin build
```
