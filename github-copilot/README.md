# GitHub Copilot

These files lock down the Copilot CLI, the GitHub Copilot app and VS Code chats that run on the Copilot harness.
Each tier has a `managed-settings.json` for Copilot and a `vscode/policy.json` for VS Code.

## Pick a tier

- [lenient](lenient/): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/): the one most teams should use. Asks before more risky commands.
- [strict](strict/): for teams that accept some friction. Adds the OS sandbox with no escape hatch. MCP servers and
  CLI and app plugins stay closed until you list your own, VS Code plugins are off, and only org-managed hooks run.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `managed-settings.json` to:

- macOS: `/Library/Application Support/GitHubCopilot/`
- Linux: `/etc/github-copilot/`
- Windows: `%ProgramFiles%\GitHubCopilot\`

Deliver `vscode/policy.json` as VS Code device policy through your device management. See GitHub's
[deploy managed settings](https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/deploy-managed-settings)
page. Org and enterprise policies on github.com (models, content exclusion) are set separately in the GitHub admin
settings.

## What your developers will notice

- Reading secrets and running destructive or clearly malicious commands is blocked.
- Rare, irreversible actions ask first.
- Bypass mode, which skips every approval, is off.
- Web fetches ask for approval. In VS Code they ask every time, and saved approvals do not count.
- In VS Code, harnesses that ignore these files are turned off: the Local harness in every tier, and the Claude and
  Codex harnesses from balanced.
- In strict, older clients are refused because the sandbox is on. They need CLI 1.0.93, VS Code 1.141 or
  app 1.1.26 or newer.
- In strict, every ask goes to a person, and browser and computer use are off.

## Settings to add yourself

To require your organization's accounts, add your org login to both files. A typo blocks every sign-in.

```json
"forceLoginOrgs": ["YOUR_ORG_LOGIN"]
```

```json
"ChatApprovedAccountOrganizations": ["YOUR_ORG_LOGIN"]
```

The first goes in `managed-settings.json`, the second in `vscode/policy.json`. On strict, you also need to list your
own MCP servers and plugin marketplaces. The snippets are in the breakdown. Strict's `managed-settings.json` is
already close to the 64 KiB limit, and the CLI refuses a larger file, so check the size after you add them.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
