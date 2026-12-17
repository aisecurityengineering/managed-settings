# Claude Code

These files lock down Claude Code for your whole organization, including Claude Code sessions inside Claude
Desktop. Developers cannot override them.

## Pick a tier

- [lenient](lenient/managed-settings.json): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/managed-settings.json): the one most teams should use. Asks before more risky commands and
  blocks web fetches to known exfiltration sites.
- [strict](strict/managed-settings.json): for teams that accept some friction. Turns on the sandbox, so new network
  hosts need approval, and MCP servers, plugins and hooks must come from your org.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `managed-settings.json` to:

- macOS: `/Library/Application Support/ClaudeCode/`
- Linux and WSL: `/etc/claude-code/`
- Windows: `C:\Program Files\ClaudeCode\`

Please verify the paths against the provider's [official documentation](https://code.claude.com/docs/en/managed-settings) before deploying across your organization.

You can also push it with your device management (MDM) tool. See Anthropic's [managed settings](https://code.claude.com/docs/en/managed-settings) page for more information.

## What your developers will notice

- Reading secrets (SSH keys, cloud credentials, tokens) is blocked.
- Disk wipes, `rm -rf /` and turning off security tools are blocked.
- Risky but legitimate commands, such as a force push to main, `terraform destroy` or publishing a package, ask first.
- Nobody can switch on the mode that auto approves everything.
- Lenient and balanced leave the sandbox off, so shell commands and web fetches reach the network as they do by
  default.
- In strict, shell commands run in Claude Code's sandbox. The first time a command connects to a new host, the
  developer approves it once for the session; in auto mode a host Claude did not name can be blocked. Plain `ssh`,
  `dig` and most database clients cannot connect from inside the sandbox, so Claude Code asks to retry them outside
  it, and they work once approved. Native Windows has no sandbox, so commands there run without one.
- In strict, only the MCP servers, plugins and hooks you approve will load for the organization.

## Settings to add yourself

Put these in `managed-settings.d/60-org.json` next to the main file. To enforce employees only signing in with organization accounts:

```json
{
  "forceLoginMethod": "claudeai",
  "forceLoginOrgUUID": "YOUR_ORG_UUID",
  "enforceAnthropicSignIn": true
}
```

A wrong value locks everyone out, so test it on one machine first. On strict, you also need to list your own MCP
servers and plugin marketplaces, and you can list the hosts your developers use so the sandbox stops asking about
them. The snippets are in the breakdown.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
