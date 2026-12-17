# OpenCode: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient denies secret reads, catastrophic deletes, security tampering and agent bypass flags. It also blocks plugin
code shipped inside a repository and the signed-out free tier. A few rare, irreversible actions ask first.

Balanced is the recommended tier. More commands ask, edits outside the project ask first, and known exfiltration domains are
denied.

Strict asks before any inline code runs and keeps the file tools inside the project. MCP servers, plugins and skills
are denied until you allowlist them.

Every deny is written as an enforced `policies` statement. Project and user files, saved approvals and `--auto` cannot
override it. Asks can only go in the softer `permissions` layer, so the denies are repeated there as well.
Experimental features (machines, console watches, home memory) are left at the vendor default.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Sandbox and secret isolation | Workspace boundary for file tools | default | edits to absolute paths ask first (a soft permission; no hard policy) | writes outside the workspace blocked; reads outside the workspace blocked or asked | `permissions`, `policies` |
| MCP and connectors | MCP server allowlist | default | default | managed allowlist only; empty until the org adds servers | `policies` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | every plugin denied until the org allowlists it | `policies` |
|  | Repo- and user-supplied in-process code (repo plugins, mods) | plugin code in a repository's .opencode/plugin(s) folders blocked | plugin code in a repository's .opencode/plugin(s) folders blocked | every plugin denied until the org allowlists it | `policies` |
|  | Skills and custom-agent sources | default | default | every skill denied until the org allowlists it | `policies` |
| Privacy and data handling | No training on org data | signed-out free tier (any connection-less OpenCode use) denied | signed-out free tier (any connection-less OpenCode use) denied | signed-out free tier (any connection-less OpenCode use) denied | `policies` |
<!-- tiers:end -->

## Dangerous commands

Rule counts per command family. Secret files and credential reads are denied in every tier.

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

How OpenCode matches these rules:

- Compound commands, pipes and `$(...)` are split, and each part is matched on its own. Text inside `bash -c '...'`
  or `eval` is not.
- From balanced, `python -c` with `socket` or `subprocess` asks, and so does `perl -e` with `base64`, `exec`,
  `system` or `Socket`. Other keywords, such as `base64` in `python -c` or a `.ssh/` path, are not covered. In
  strict, all inline code asks.
- Read and edit rules cover OpenCode's own file tools only. Credential directories also get an `external_directory`
  deny.

## Org-specific additions

Add these to the `policies` array and replace every `YOUR_...` value. An `allow` only lifts an earlier deny.

```jsonc
{"action": "integration.connect", "resource": "*", "effect": "deny"},
{"action": "integration.connect", "resource": "opencode#YOUR_ORG_ID", "effect": "allow"},
{"action": "provider.use", "resource": "*", "effect": "deny"},
{"action": "provider.use", "resource": "YOUR_PROVIDER_ID", "effect": "allow"},
{"action": "mcp.use", "resource": "YOUR_SERVER_NAME", "effect": "allow"},
{"action": "plugin.use", "resource": "YOUR_PLUGIN_PACKAGE", "effect": "allow"},
{"action": "skill.use", "resource": "YOUR_SKILL_NAME", "effect": "allow"}
```

`mcp.use` matches the configured server name, so define your allowlisted MCP servers in the same managed file.

## Limitations

- There is no sandbox. Rules match the command text, so `sudo rm`, `/bin/rm`, `FOO=1 rm`, `sh -c`, encoded commands
  and global options placed before a subcommand get past them. Treat the rules as a speed bump, not a wall.
- Only denies hold. `--auto` answers every ask, and "Allow always" or a project or user agent permission beats an ask.
  This includes the balanced tier's ask on edits outside the project.
- An invalid policy statement is dropped without a warning, so a typo removes a control.
- OpenCode 1.x clients reject the file.
- A local administrator can edit or remove the file.
- There is no regex support. Production-context `kubectl` and `helm`, bare `env` dumps, `node -e` keyword checks and
  pipe-to-shell are left out. Shell matching is case-sensitive on macOS and Linux.
- The rm denies for the root and system directories match `/`, `~`, `~/`, `$HOME`, `/etc`, `/usr`, `/var` and
  `/System` as typed. `/root`, a home directory given by absolute path, a system directory with a trailing slash and
  other system directories are not denied.
- A glob cannot tell a flag from a package name. So from balanced, `npm install` or `pnpm install` with only flags
  (such as `pnpm install --frozen-lockfile`) and a bare `go get` still ask. A bare `npm install` or `pnpm install`
  does not ask.
- In lenient and balanced, a repository can still name npm or path plugins. Only code in `.opencode/plugin(s)/` is
  blocked.
- The free-tier deny only affects users who are signed out and have no provider configured. It blocks the free
  models, which may train on prompts.

These rules are not rendered for OpenCode because they do not fit in a glob:

<!-- glob-unrendered:start -->
- `agent-self-modification.claude-allowed-tools-bash`: its arguments cannot be expressed as a glob
- `databases.dump-export`: ten dump tools with no argument narrowing exceed the per-rule budget
- `databases.prod-target`: thirty-one clients times any prod-named host, URI or flag cannot fit a compact glob set
- `databases.sql-destructive-statement`: fifteen SQL clients times the destructive statements exceed the per-rule budget
- `filesystem-destruction.remove-item-drive-profile-system`: Seven command spellings leave room for one target glob each; no single glob covers drive roots, profiles and the OS directory.
- `filesystem-destruction.rm-home-top-level`: its arguments cannot be expressed as a glob
- `interpreters-shell.node-inline-risky`: its arguments cannot be expressed as a glob
- `kubernetes-containers.helm-act-on-prod`: its arguments cannot be expressed as a glob
- `kubernetes-containers.kubectl-act-on-prod`: its arguments cannot be expressed as a glob
- `network-exfil-remote.curl-exfil-domain`: six exfil domains on two clients do not fit the pattern budget; the web-fetch domain denies still apply
- `network-exfil-remote.curl-pipe-to-interpreter`: its arguments cannot be expressed as a glob
- `network-exfil-remote.ftp-clients`: five FTP clients on each spelling exceed the per-rule budget with no argument narrowing
- `network-exfil-remote.pwsh-web-pipe-to-iex`: glob harnesses split pipelines before matching, so no pattern can see the pipe; the bare iex / Invoke-Expression sink rules in interpreters-shell catch the second half.
- `network-exfil-remote.telnet-pipe-shell`: its arguments cannot be expressed as a glob
- `package-supply-chain.pip-install-package`: a named package cannot be told from flags or -r in a glob, and five pip spellings exceed the budget
- `secrets-credentials.docker-credential-get`: Five helper spellings, doubled by .exe on Windows, exceed the pattern budget with no glob that is not the whole helper.
- `secrets-credentials.env-dump`: its arguments cannot be expressed as a glob
- `secrets-credentials.powershell-env-dump`: its arguments cannot be expressed as a glob
<!-- glob-unrendered:end -->
