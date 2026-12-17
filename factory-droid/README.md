# Factory Droid

These files lock down Factory's `droid` CLI, `droid exec` and the desktop app. Each tier is one `settings.json`.

## Pick a tier

- [lenient](lenient/settings.json): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/settings.json): the one most teams should use. More commands ask first.
- [strict](strict/settings.json): for teams that accept some friction. Adds a sandbox, so new network hosts need
  approval, sets the most Droid can do without asking to Low, and limits MCP servers, plugins and hooks to the ones
  you approve.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `settings.json` to:

- macOS: `/Library/Application Support/Factory/`
- Linux: `/etc/factory/`
- Windows: `C:\Program Files\Factory\`

You can also paste it into the Factory admin console. On a machine that has the file, it replaces the console's
settings, and an invalid file drops the whole org policy. See Factory's
[hierarchical settings](https://docs.factory.com/enterprise/hierarchical-settings-and-org-control) page.

## What your developers will notice

- Disk formatting and erase tools (`mkfs`, `wipefs`, `diskutil erase`), reading secrets from vaults and keychains,
  and flags that skip approvals are blocked. A command whose danger is its target, such as `rm -rf ~` or
  `dd of=/dev/disk0`, cannot be matched; the breakdown lists what is left out.
- Rare, irreversible actions ask first. Balanced also asks before deploys, cluster changes and package sources.
- Auto-update is locked on, and Droid Shield scans commits and pushes for secrets.
- In strict, package installs and pushes ask first, because autonomy is capped at Low.
- Lenient and balanced leave Droid's sandbox off, so commands, web fetch and web search reach the network as they do
  by default.
- In strict, the sandbox is on. Shell commands, web fetch and web search can reach only Factory, WorkOS and the hosts
  you list. Any other host asks in the TUI (denied after 60 seconds with no answer) and is denied in `droid exec`.
  Where the OS sandbox cannot start, shell commands do not run.

## Settings to add yourself

Strict ships with empty allowlists. Merge these keys into your copy of the file and replace every `YOUR_...` value.
`allowedDomains` is the list of hosts the sandbox lets through without asking:

```json
"mcpPolicy": { "enabled": true, "allowlist": ["mcp.YOUR_DOMAIN.example.com", "YOUR_STDIO_PACKAGE"] },
"sandbox": { "network": { "allowedDomains": ["github.com", "*.github.com", "registry.npmjs.org"] } },
"strictKnownMarketplaces": [{ "source": "github", "repo": "YOUR_ORG/YOUR_PLUGINS" }]
```

Merge the `sandbox` key into the file's existing `sandbox` object rather than replacing it.

Org login, SSO and data retention are set in the Factory admin console, not in this file.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
