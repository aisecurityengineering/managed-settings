# OpenCode

These files lock down [OpenCode](https://opencode.ai) 2.x: the CLI, the TUI, the server and the desktop app. Each
tier is one `opencode.jsonc`. Its blocks are enforced. Its asks are softer: a user can answer them for good with
"Allow always", and `--auto` answers them all.

## Pick a tier

- [lenient](lenient/opencode.jsonc): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/opencode.jsonc): the one most teams should use. More commands ask first, edits outside the
  project ask first, and known exfiltration sites are blocked.
- [strict](strict/opencode.jsonc): for teams that accept some friction. All inline code asks first, and MCP
  servers, plugins and skills are blocked until you allow your own.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `opencode.jsonc` to:

- macOS: `/Library/Application Support/opencode/`
- Linux: `/etc/opencode/`
- Windows: `%ProgramData%\opencode\`

OpenCode 1.x rejects the file. See OpenCode's [config locations](https://opencode.ai/docs/config/#locations) page.

## What your developers will notice

- Reading secrets, catastrophic deletes and turning off security tools are blocked.
- Plugin code shipped inside a repository is blocked.
- The signed-out free tier is blocked, because its free models may train on prompts.
- A few rare, irreversible actions ask first. Balanced asks about many more.

OpenCode has no sandbox, so treat these rules as a speed bump, not a wall.

## Settings to add yourself

Add entries like these to the `policies` array and replace every `YOUR_...` value. An `allow` only lifts an earlier
deny.

```jsonc
{"action": "provider.use", "resource": "*", "effect": "deny"},
{"action": "provider.use", "resource": "YOUR_PROVIDER_ID", "effect": "allow"},
{"action": "mcp.use", "resource": "YOUR_SERVER_NAME", "effect": "allow"}
```

An invalid entry is dropped without a warning, so check your spelling. More snippets are in the breakdown.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
