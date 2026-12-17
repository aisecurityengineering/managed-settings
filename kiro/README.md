# Kiro

These files lock down the Kiro IDE and `kiro-cli`. Both read the same device file. An admin deny or ask in it beats
anything a user, workspace or agent allows.

## Pick a tier

- [lenient](lenient/managed-settings.json): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/managed-settings.json): the one most teams should use. More commands ask first, and known
  exfiltration sites are blocked.
- [strict](strict/managed-settings.json): for teams that accept some friction. Every MCP tool call is blocked until
  you add your own servers.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `managed-settings.json` to:

- macOS: `/Library/Application Support/Kiro/`
- Linux: `/etc/kiro/`
- Windows: `C:\ProgramData\Kiro\`

Check that the JSON is valid before you push it. A broken file blocks every tool call. See Kiro's
[admin permission policies](https://kiro.dev/docs/enterprise/governance/permissions) page.

## What your developers will notice

- Reading secrets (credential files, SSH keys, cloud and forge tokens, `.env`) is blocked.
- Disk wipes and turning off security tools are blocked.
- Publishing, granting cloud permissions, downloading and running a script in one step, and running as admin ask
  first.
- The old V2 CLI agent, which ignores these files, is off. `kiro-cli --v2` exits, and headless runs need `--v3`.
- In headless runs, with no one there to answer (`--no-interactive`), anything that would ask is blocked instead.

## Settings to add yourself

To allow only IAM Identity Center sign-in, add this rule to the tier file:

```json
{ "capability": "signin_method", "match": ["*"], "exclude": ["idc"], "effect": "deny" }
```

For strict, the device file cannot turn on the sandbox. Set `sandbox.required` and `sandbox.network_mode: "default_allowed"`
in the Kiro admin console instead. Without the second key the sandbox blocks all outbound network from commands. On strict,
you also need to allow your own MCP servers. The snippets are in the breakdown.

Builder ID and social sign-in users must turn off content sharing with AWS themselves. No device setting does it.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
