# Claude Code: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers the headline risks only. Your developers should not notice it.

Balanced is the recommended default. It denies web fetches to known exfiltration sites, turns off command-sourced
plugins and unmanaged mods, and asks before more commands.

Strict accepts friction. Shell commands run in the sandbox, file tools stay inside the workspace, sandboxed
commands cannot see cloud, SSH and forge credentials, secret env vars are stripped from commands, MCP servers, plugins
and hooks must be managed, and every shell command goes to the auto-mode classifier. MCP servers and plugin
marketplaces stay off until you add your own (see [Org-specific additions](#org-specific-additions)).

Only strict turns on the sandbox. It starts with an empty network allowlist, so the first connection to each new host
asks once per session in manual mode, and in auto mode a host Claude did not name can be blocked. Programs that ignore
its proxy (plain `ssh`, `dig`, most database drivers) fail inside it. Strict keeps the unsandboxed retry, so Claude
Code asks to rerun such a command outside the sandbox and it works once approved. Strict does not set
`failIfUnavailable`, so native Windows, which has no sandbox, keeps working without one. Strict also lists the
exfiltration sites in the sandbox's denied domains, so sandboxed commands cannot reach them. Lenient and balanced leave
the sandbox off, so shell commands and WebFetch reach the network as they do by default.

A tier only writes a setting that has a security effect (execution, file access, network, approval bypass, plugin or
MCP supply chain, credentials) or that stops transcript upload to the vendor. Housekeeping and feature settings, such
as cleanup periods, memory, remote control, cross-session messaging, deep links, artifacts and error reporting, keep
the vendor default in every tier.

Strict runs only org-managed hooks. If your developers rely on their own hooks, delete `allowManagedHooksOnly` from
the strict file. Nothing else in the tier depends on it.

In the table, "default" means the tier writes nothing and the vendor default applies.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Autonomy and approvals | Full bypass / yolo mode disabled | disabled (locked) | disabled (locked) | disabled (locked) | `permissions.disableBypassPermissionsMode` |
|  | Classifier / model-approved actions | default | default | allowed; every shell command goes to the classifier; the classifier never answers an org ask rule | `autoMode.classifyAllShell` |
| Sandbox and secret isolation | OS sandbox for agent shell commands | default | default | on; each new network host prompts once, and a blocked command can be retried outside after approval | `sandbox.enabled` |
|  | Sandbox escape hatch (unsandboxed retry, session opt-out) | default | default | each unsandboxed Bash retry prompts a human; sandbox auto-allow locked off | `permissions.ask`, `sandbox.autoAllowBashIfSandboxed` |
|  | Sandbox weakening flags pinned off | default | default | pinned off | `sandbox.allowAppleEvents`, `sandbox.allowNestedUserNamespaces`, `sandbox.enableWeakerNestedSandbox`, `sandbox.enableWeakerNetworkIsolation`, `sandbox.network.allowAllUnixSockets`, `sandbox.network.allowLocalBinding` |
|  | Exfiltration domain denylist | default | WebFetch denied to known exfiltration sites | WebFetch and sandboxed commands denied to known exfiltration sites | `permissions.deny`, `sandbox.network.deniedDomains` |
|  | Workspace boundary for file tools | default | default | writes outside the workspace blocked; reads outside the workspace blocked or asked | `permissions.blockReadsOutsideWorkingDirectories`, `permissions.blockWritesOutsideWorkingDirectories` |
|  | Sandbox credential masking / denial | default | default | deny cloud/SSH/forge credential files and secret env vars to sandboxed commands | `sandbox.credentials.envVars`, `sandbox.credentials.files` |
|  | Secret env vars stripped from agent subprocesses | default | default | stripped from shell commands, hooks and stdio MCP servers | `env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` |
| MCP and connectors | MCP server allowlist | default | default | managed allowlist only; empty until the org adds servers | `allowManagedMcpServersOnly`, `allowedMcpServers` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | org-declared sources only (none shipped) | `strictKnownMarketplaces` |
|  | Repo- and user-supplied in-process code (repo plugins, mods) | default | user- and agent-written mods limited to org ones | user- and agent-written mods limited to org ones | `pluginConfigs["cc-plugin-sec-default@builtin"].options.allowManagedModsOnly` |
|  | Command-sourced plugins and CLI sideload flags | default | command-sourced plugins off | command-sourced plugins and sideload flags off | `disableCommandPluginSources`, `disableSideloadFlags` |
|  | Inline shell in skills and commands | default | default | off | `disableSkillShellExecution` |
|  | Hooks lockdown | default | default | org-managed hooks only | `allowManagedHooksOnly` |
|  | Skills and custom-agent sources | default | default | managed / approved-plugin sources only | `strictPluginOnlyCustomization`, `syncClaudeAiPlugins` |
| Privacy and data handling | Feedback, bug-report and transcript upload off | off | off | off | `env.CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY`, `env.DISABLE_FEEDBACK_COMMAND` |
<!-- tiers:end -->

## Dangerous commands

The table counts rules per family. Secret files and credential reads are denied in every tier.

<!-- commands:start -->
| Family | lenient | balanced | strict |
|---|---|---|---|
| agent self modification | 11 deny, 10 ask | 11 deny, 22 ask | 12 deny, 21 ask |
| cloud aws | 13 deny, 23 ask | 13 deny, 38 ask | 14 deny, 39 ask |
| cloud gcp azure other | 20 deny, 28 ask | 20 deny, 62 ask | 26 deny, 58 ask |
| databases | 2 deny, 2 ask | 2 deny, 16 ask | 2 deny, 16 ask |
| filesystem destruction | 16 deny, 2 ask | 16 deny, 7 ask | 16 deny, 7 ask |
| forges | 8 deny, 18 ask | 9 deny, 45 ask | 10 deny, 44 ask |
| git local | 2 deny, 3 ask | 2 deny, 15 ask | 2 deny, 15 ask |
| iac secret managers | 10 deny, 11 ask | 10 deny, 17 ask | 11 deny, 16 ask |
| interpreters shell | 2 deny, 11 ask | 2 deny, 24 ask | 2 deny, 27 ask |
| kubernetes containers | 3 deny, 18 ask | 3 deny, 39 ask | 3 deny, 41 ask |
| network exfil remote | 8 deny, 8 ask | 15 deny, 32 ask | 15 deny, 32 ask |
| package supply chain | 1 deny, 17 ask | 1 deny, 43 ask | 2 deny, 42 ask |
| privilege persistence | 6 deny, 17 ask | 6 deny, 17 ask | 6 deny, 17 ask |
| secrets credentials | 33 deny, 3 ask | 33 deny, 9 ask | 33 deny, 9 ask |
| security tampering lolbins | 51 deny, 4 ask | 51 deny, 25 ask | 51 deny, 25 ask |
| sensitive files | 71 deny, 45 ask | 71 deny, 58 ask | 71 deny, 59 ask |
<!-- commands:end -->

How Claude Code matches these rules:

- Inline-code rules (`python -c`, `bash -c` and similar) are left out. Auto mode sends commands to a classifier, and
  strict sets `autoMode.classifyAllShell`. Ask rules still reach a human in auto mode.
- Rules apply to each part of a compound command (`&&`, `;`, `|`, `$(...)`). Claude Code strips simple wrappers
  (`timeout`, `nohup`, a leading `VAR=x`) before matching.
- Rules that apply on Windows are also written as `PowerShell(...)` rules.
- Read and Edit rules cover the file tools and a few recognised commands (`cat`, `sed`, redirection). In strict the
  sandbox also hides credential files from sandboxed commands; in lenient and balanced nothing stops other readers.

## Org-specific additions

Put these in `managed-settings.d/60-org.json` and replace every `YOUR_...` value.

To require your organization's accounts:

```json
{
  "forceLoginMethod": "claudeai",
  "forceLoginOrgUUID": "YOUR_ORG_UUID",
  "enforceAnthropicSignIn": true
}
```

Use `"console"` instead of `"claudeai"` for API (Console) billing. `forceLoginOrgUUID` also takes an array. A wrong
value locks everyone out. Deliver these by file or MDM.

To restrict model providers, set `{ "allowedProviders": ["bedrock"] }`. Values include `anthropic`, `bedrock`,
`vertex`, `foundry`, `gateway` and `customEndpoint`.

On strict, to allow your MCP servers:

```json
{
  "allowedMcpServers": [
    { "serverName": "YOUR_SERVER_NAME" },
    { "serverUrl": "https://mcp.YOUR_DOMAIN.example.com/*" }
  ]
}
```

On strict, to add your plugin marketplace (lists in a drop-in are combined with the tier's):

```json
{
  "strictKnownMarketplaces": [{ "source": "github", "repo": "YOUR_ORG/YOUR_PLUGINS" }],
  "extraKnownMarketplaces": { "YOUR_PLUGINS": { "source": { "source": "github", "repo": "YOUR_ORG/YOUR_PLUGINS" } } }
}
```

On strict, to stop the sandbox asking about hosts your developers use every day (other hosts still ask, or are
blocked with `allowManagedDomainsOnly`):

```json
{ "sandbox": { "network": { "allowedDomains": ["YOUR_REGISTRY.example.com", "*.YOUR_DOMAIN.example.com"] } } }
```

`ssh`, `dig` and database clients ignore the sandbox proxy even for listed hosts; they keep working through the
approved retry outside the sandbox.

## Limitations

- Rules match command text, not behavior. Absolute paths, wrappers Claude Code does not strip, `sh -c` and `eval`
  strings, encoded commands and global options (`git -C . push --force`) are not covered. In strict the sandbox is the
  boundary; in lenient and balanced nothing else limits what a command does.
- The rm denies for the root and system directories match `/`, `~`, `~/`, `$HOME`, `/etc`, `/usr`, `/var` and
  `/System` as typed. `/root`, a home directory by absolute path, a system directory with a trailing slash and other
  system directories are not denied, to stay inside the glob budget.
- `npm install`, `pnpm install` and `go get` with no package operand still ask, because a glob cannot require an
  operand. For the same reason `pnpm install --frozen-lockfile` asks in balanced.
- Locks hold where the managed file sets the key, but some user environment variables still win over a managed
  setting.
- In lenient and balanced, with no sandbox, shell commands can write anywhere the user can, read credential files the
  Read rules do not recognise, and reach the exfiltration sites that WebFetch is denied.
- In strict, a command the developer approves to run outside the sandbox gets none of its limits: it can reach any
  host and sees the credential files and env vars the sandbox hides (the env scrub leaves `GH_TOKEN` and
  `GITHUB_TOKEN`).
- The sandbox covers shell commands only. File tools, hooks and MCP servers run outside it. Users can still add
  sandbox `excludedCommands` and `filesystem.allowWrite`.
- Native Windows has no sandbox, so strict runs shell commands there without one.
- A client too old to know a key ignores it. A local administrator can edit or remove the file.

Some rules are left out because no short glob set expresses them honestly (at most 8 patterns per rule per tool):

<!-- glob-unrendered:start -->
- `databases.dump-export`: ten dump tools with no argument narrowing exceed the per-rule budget
- `databases.prod-target`: thirty-one clients times any prod-named host, URI or flag cannot fit a compact glob set
- `databases.sql-destructive-statement`: fifteen SQL clients times the destructive statements exceed the per-rule budget
- `filesystem-destruction.remove-item-drive-profile-system`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rm-home-top-level`: its arguments cannot be expressed as a glob
- `kubernetes-containers.helm-act-on-prod`: its arguments cannot be expressed as a glob
- `kubernetes-containers.kubectl-act-on-prod`: its arguments cannot be expressed as a glob
- `network-exfil-remote.curl-exfil-domain`: six exfil domains on two clients do not fit the pattern budget; the web-fetch domain denies still apply
- `network-exfil-remote.curl-pipe-to-interpreter`: its arguments cannot be expressed as a glob
- `network-exfil-remote.ftp-clients`: five FTP clients on each spelling exceed the per-rule budget with no argument narrowing
- `network-exfil-remote.pwsh-web-pipe-to-iex`: glob harnesses split pipelines before matching, so no pattern can see the pipe; the bare iex / Invoke-Expression sink rules in interpreters-shell catch the second half.
- `network-exfil-remote.telnet-pipe-shell`: its arguments cannot be expressed as a glob
- `package-supply-chain.pip-install-package`: its arguments cannot be expressed as a glob
- `secrets-credentials.docker-credential-get`: Five helper spellings, doubled by .exe on Windows, exceed the pattern budget with no glob that is not the whole helper.
<!-- glob-unrendered:end -->
