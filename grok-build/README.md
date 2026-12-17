# Grok Build

These files lock down [Grok Build](https://docs.grok.com/build/enterprise), which now includes the former Cursor
IDE. Everything in `requirements.toml` is enforced, so user files, `GROK_*` environment variables and flags cannot
override it. Strict also ships a `managed_config.toml` of defaults that a user can still change.

## Pick a tier

- [lenient](lenient/requirements.toml): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/requirements.toml): the one most teams should use. More commands ask first, and known
  exfiltration sites are blocked.
- [strict](strict/): for teams that accept some friction. Shell commands run in a sandbox, every MCP tool call asks,
  and MCP servers, plugins and hooks are limited to the ones you approve.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `requirements.toml` (and `managed_config.toml` for strict) to `/etc/grok/` on macOS and Linux, or set
them in the team admin console. Windows has no enforced system file. See xAI's
[enterprise settings](https://docs.grok.com/build/enterprise) page.

## What your developers will notice

- Always-approve mode is locked off.
- Reading secrets (credential stores, `gh auth token`) is blocked.
- Commands nobody should run, such as disk wipes, are blocked.
- Risky commands ask first. Balanced asks about many more.
- In strict, Grok will not start if the signed requirements cannot be applied. Shell commands run in the workspace sandbox
  (Landlock on Linux 5.13 or later, Seatbelt on macOS), with network open. If the sandbox cannot be applied, Grok
  warns and runs without it.

## Settings to add yourself

To pin sign-in to your team and limit models, add this to the tier's `requirements.toml`:

```toml
[auth]
force_login_team_uuid = "<your-team-uuid>"
disable_api_key_auth = true

[models]
allowed_models = ["grok-*"]
```

On strict, you also need to list your own MCP servers. The snippet is in the breakdown.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
