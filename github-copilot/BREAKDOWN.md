# GitHub Copilot: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient keeps bypass mode off and denies secrets and catastrophic or clearly malicious commands. Rare irreversible
actions ask. It also turns off the VS Code Local harness, which ignores these files. There is no sandbox.

Balanced adds a denylist of exfiltration domains and asks on everyday commands that can still do damage. Like
lenient, it runs no sandbox. It also turns off the Claude and Codex harnesses in VS Code, which ignore these files too.

Strict adds a fail-closed OS sandbox with no escape hatch. Every ask goes to a human. Browser and computer use are
off. MCP servers and CLI and app plugin marketplaces stay closed until you list your own, VS Code plugins are off, and
only org-managed hooks run.

A setting is written only when it has a security effect. Features such as remote control, voice, dictation and the
browser (in lenient and balanced) are left at the vendor default, as is the VS Code issue reporter, which sends no
transcript. In the table, "default" means the key is not written.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Autonomy and approvals | Full bypass / yolo mode disabled | disabled (locked) | disabled (locked) | disabled (locked) | `ChatToolsAutoApprove`, `permissions.disableBypassPermissionsMode` |
|  | Classifier / model-approved actions | default | default | the assisted LLM reviewer can no longer answer an org ask rule; every ask reaches a human | `permissions.disableAssistedPermissionsMode` |
| Sandbox and secret isolation | OS sandbox for agent shell commands | default | default | required; the model and tools stop where the sandbox cannot start | `sandbox.enabled`, `sandbox.failIfUnavailable` |
|  | Sandbox escape hatch (unsandboxed retry, session opt-out) | default | default | each escape prompts a human, or removed | `sandbox.allowBypass` |
|  | Sandbox weakening flags pinned off | default | default | keychain access pinned off; local MCP and LSP servers forced into the sandbox | `sandbox.sandboxLspServers`, `sandbox.sandboxMcpServers`, `sandbox.userPolicy.seatbelt.keychainAccess` |
|  | Workspace boundary for file tools | default | default | sandboxed commands write only the working directory and temp; user-added writable paths removed | `sandbox.userPolicy.filesystem.readwritePaths` |
|  | Sandbox credential masking / denial | default | default | no gh token and no dev-tool configs or caches (registry tokens) inside the sandbox | `sandbox.allowDevToolAccess`, `sandbox.auth.gh` |
| MCP and connectors | MCP server allowlist | default | default | managed allowlist only; empty until the org adds servers | `ChatAllowManagedMcpServersOnly`, `allowManagedMcpServersOnly`, `allowedMcpServers` |
|  | Account-linked cloud connectors | default | default | off | `ChatCopilotConnectors` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | no marketplaces until the org lists its own; VS Code plugins off | `ChatPluginsEnabled`, `strictKnownMarketplaces` |
|  | Hooks lockdown | default | default | org-managed hooks only | `ChatAllowManagedHooksOnly`, `allowManagedHooksOnly` |
|  | Skills and custom-agent sources | default | default | managed / approved-plugin sources only | `ChatStrictPluginOnlyCustomization`, `strictPluginOnlyCustomization` |
|  | Editor extension allowlist | default | default | tools contributed by third-party VS Code extensions off | `ChatAgentExtensionTools` |
| Enforcement integrity | Harness paths that ignore managed policy are closed | VS Code Local harness off; chats use the Copilot harness, which enforces these files | VS Code Local, Claude and Codex harnesses off | VS Code Local, Claude and Codex harnesses off; custom terminal tools off | `ChatAgentHostCustomTerminalTool`, `ChatEditorPreferCopilotHarness`, `ChatTemporaryDefaultToLocalHarness`, `Claude3PIntegration`, `Codex3PIntegration`, `vscode.temporaryAllowLocalHarness` |
| Remote, browser and unattended features | Browser automation | default | default | off | `BrowserChatTools`, `features.browserUse` |
|  | Computer use | default | default | off | `features.computerUse` |
| Updates and versions | Auto-updater locked on | VS Code updates on (locked); the Copilot CLI has no managed update key | VS Code updates on (locked); the Copilot CLI has no managed update key | VS Code updates on (locked); the Copilot CLI has no managed update key | `UpdateMode` |
<!-- tiers:end -->

## Dangerous commands

A `permissions.deny` rule never runs. A `permissions.ask` rule asks every time. Rule counts per family and tier:

<!-- commands:start -->
| Family | lenient | balanced | strict |
|---|---|---|---|
| agent self modification | 11 deny, 10 ask | 11 deny, 24 ask | 12 deny, 23 ask |
| cloud aws | 13 deny, 23 ask | 13 deny, 38 ask | 14 deny, 41 ask |
| cloud gcp azure other | 20 deny, 28 ask | 20 deny, 62 ask | 26 deny, 62 ask |
| databases | 2 deny, 2 ask | 2 deny, 16 ask | 2 deny, 16 ask |
| filesystem destruction | 16 deny, 2 ask | 16 deny, 7 ask | 16 deny, 7 ask |
| forges | 8 deny, 18 ask | 9 deny, 45 ask | 10 deny, 45 ask |
| git local | 2 deny, 3 ask | 2 deny, 19 ask | 2 deny, 20 ask |
| iac secret managers | 10 deny, 11 ask | 10 deny, 17 ask | 11 deny, 16 ask |
| interpreters shell | 2 deny, 11 ask | 2 deny, 29 ask | 2 deny, 45 ask |
| kubernetes containers | 3 deny, 18 ask | 3 deny, 39 ask | 3 deny, 43 ask |
| network exfil remote | 8 deny, 8 ask | 15 deny, 32 ask | 15 deny, 32 ask |
| package supply chain | 1 deny, 17 ask | 1 deny, 43 ask | 2 deny, 42 ask |
| privilege persistence | 6 deny, 17 ask | 6 deny, 17 ask | 6 deny, 17 ask |
| secrets credentials | 33 deny, 3 ask | 33 deny, 14 ask | 33 deny, 14 ask |
| security tampering lolbins | 51 deny, 4 ask | 51 deny, 29 ask | 51 deny, 31 ask |
| sensitive files | 71 deny, 45 ask | 71 deny, 58 ask | 71 deny, 59 ask |
<!-- commands:end -->

How Copilot matches these rules:

- Once any managed rule exists, every shell, read, write or URL operation that matches no rule asks. Wrappers,
  absolute paths and `bash -c "..."` still prompt for that reason. This includes web fetch. In VS Code these prompts
  are one-time only: Always Allow and saved approvals do not settle them.
- Rules are checked per command segment, so `cd x && git push --force` is checked as `git push --force`.
- A `Read(...)` rule does not cover `cat` in the shell. Only the sandbox stops a shell read.

## Hooks in strict

Strict runs only org-managed hooks. If your developers rely on their own hooks, delete `allowManagedHooksOnly` from
`managed-settings.json` and `ChatAllowManagedHooksOnly` from `vscode/policy.json`. Nothing else in the tier depends
on them.

## Org-specific additions

Merge these into your tier's `managed-settings.json` and replace every `YOUR_*` value.

Require your organization's accounts. This fails closed: a typo blocks every sign-in.

```json
"forceLoginOrgs": ["YOUR_ORG_LOGIN"]
```

Add the same login to `vscode/policy.json`:

```json
"ChatApprovedAccountOrganizations": ["YOUR_ORG_LOGIN"]
```

Allow MCP servers. Strict ships an empty list. Match on `serverUrl` or `serverCommand`, not `serverName`, which the
user chooses.

```json
"allowedMcpServers": [
  { "serverUrl": "https://mcp.YOUR_DOMAIN.example/*" },
  { "serverCommand": ["npx", "-y", "@YOUR_SCOPE/your-mcp-server@1.2.3"] }
]
```

Allow plugin marketplaces. Strict ships none.

```json
"strictKnownMarketplaces": [ { "source": "github", "repo": "YOUR_ORG/copilot-plugins" } ]
```

In strict, hide credential directories from sandboxed shell commands. Use absolute paths and merge into `sandbox`:

```json
"sandbox": { "userPolicy": { "filesystem": { "deniedPaths": ["/Users/YOUR_USER/.aws", "/Users/YOUR_USER/.ssh"] } } }
```

If strict builds need registry tokens, set `"allowDevToolAccess": true` in `sandbox`.

## Limitations

- A deny list slows an agent down; it does not wall it in. Rules match command text, so scripts, absolute paths,
  wrappers, `sh -c` or `eval` strings and encoded commands get past them. The sandbox in strict is the real
  boundary.
- Bare commands such as `su`, `env`, `printenv` or `python3` with no arguments cannot be matched without matching
  every use. Only their forms with arguments are covered.
- With the sandbox on (strict), clients older than CLI 1.0.93, VS Code 1.141 or app 1.1.26 are refused, and on a
  host where the sandbox cannot start the agent stops.
- Cloud sessions receive only server-managed settings. JetBrains ignores the command rules and the sandbox.
- In lenient and balanced, the CLI's LLM reviewer may answer an ask rule.
- No managed key turns off autopilot, forces CLI updates or turns off CLI product telemetry.
- The CLI refuses a device file over 64 KiB (65,536 bytes). Strict's `managed-settings.json` leaves fewer than 200
  bytes free, so the org additions above can push it over the cap. Check the size after merging. If it is
  over, remove the whitespace from the file or drop rules you do not need.
- GitHub org and enterprise policies (surfaces, models, content exclusion) are set in the GitHub admin console, not
  in these files.
