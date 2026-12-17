# Codex

These files lock down OpenAI Codex: the CLI, the IDE extension and the desktop app. Everything in
`requirements.toml` is enforced, so users, projects and command-line flags cannot override it. Balanced and strict
also ship a `config.toml` of safer defaults that a user can still change.

## Pick a tier

- [lenient](lenient/): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/): the one most teams should use. More commands ask first, and the agent's browser gets tighter limits.
- [strict](strict/): for teams that accept some friction. MCP, plugins, browser use and computer use are off until
  you allow your own.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `requirements.toml` (and `config.toml`, if the tier has one) to `/etc/codex/` on macOS and Linux, or to `%ProgramData%\OpenAI\Codex\` on Windows. See OpenAI's [managed configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration) page.

## What your developers will notice

- Full access mode, which drops the sandbox and approvals, is locked out. `--yolo` no longer switches web search to
  live results; set `web_search = "live"` in `config.toml` for that.
- Commands have no network by default, as in a stock install. In lenient and balanced, approving a command that needs
  the network runs it with network, as it does by default.
- In strict, approving a command does not give it network. To give commands network for a session, pick the
  `baseline-workspace-network` profile, for example with `default_permissions = "baseline-workspace-network"` in
  `config.toml`. Every tier ships this profile; it is the workspace sandbox with network on and no domain filtering.
- Reading secrets with commands like `gh auth token` is blocked.
- Commands nobody should run, such as disk wipes, are blocked.
- Risky commands, such as `sudo`, ask first. A force push asks from balanced.
- In strict, only a person can answer an approval prompt, and secret-looking environment variables are hidden from commands.

## Settings to add yourself

To allow only your workspace's logins, add this to the tier's `requirements.toml`:

```toml
allowed_login_methods = ["chatgpt"]
allowed_chatgpt_workspaces = ["<your-workspace-uuid>"]
```

On strict, you also need to list your own MCP servers and plugin marketplaces. The snippets are in the breakdown.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
