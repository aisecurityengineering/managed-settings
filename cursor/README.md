# Cursor (CLI)

Read this first: these are user-level files, not org-enforced settings. They live in each user's home folder, where
the user or a cloned repository can change or delete them. Cursor's real enforcement (run mode, command denylist,
privacy mode) lives in the Cursor admin console. The Cursor IDE now ships as Grok Build, which has enforced files:
see [../grok-build](../grok-build).

Use these files as a sensible starting point for the Cursor CLI (`agent`, formerly `cursor-agent`) on machines you
manage. If a user switches the CLI to the Grok channel, it runs the Grok Build CLI, which reads
`~/.grok/config.toml` instead of these files. Use the [Grok Build](../grok-build) files for those users.

## Pick a tier

- [lenient](lenient/): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/): the one most teams should use. Adds a blocklist of exfiltration sites.
- [strict](strict/): for teams that accept some friction. Reads outside the workspace ask first, sandboxed commands
  see only the workspace, and MCP is off in the CLI. In the Cursor editor, `policy.json` also allows only Cursor's own
  extensions.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy `cli-config.json` and `sandbox.json` (balanced and strict) to `~/.cursor/` for each user. If the user already
has a `cli-config.json`, merge the `permissions.deny` list into it and keep their own settings. See the
[sandbox reference](https://docs.grok.com/build/agents-window/reference/sandbox).

`policy.json` is a device policy for the Cursor editor (workspace trust, updates, extensions). It does nothing for the
CLI, apart from the sign-in setting below. Deliver it as a configuration profile for `com.todesktop.230313mzl4w4u92`
on macOS, through Group Policy on Windows, or as `~/.cursor/policy.json` on Linux.

## What your developers will notice

- Reading secrets, disk wipes and turning off security tools are blocked in the CLI.
- Cursor has no "ask" rule. In the default Allowlist mode, a command that is not blocked either prompts or runs
  inside Cursor's sandbox.
- `--force` and `--yolo` still work. The block rules apply under them, the sandbox does not.

## Settings to add yourself

To allow sign-in to your team only, add this to `policy.json`:

```json
{ "AllowedTeamId": "YOUR_TEAM_ID" }
```

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
