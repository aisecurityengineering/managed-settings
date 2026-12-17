# Grok Build: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers the headline risks only. Always-approve and the legacy yolo key are locked off, session trace upload
is off, the updater is locked on, and commands you never want an agent to run are denied.

Balanced is the recommended default. More commands ask before they run, and web fetch to known exfiltration
domains is denied. MCP tool calls keep the vendor default.

Strict accepts some friction. Shell commands run in the workspace sandbox. MCP servers, plugin marketplaces and
hooks are limited to the ones your org declares, and none are shipped. Every MCP tool call asks. Environment
variables with secret-looking names are kept from commands by default. Grok refuses to start if it cannot apply the
signed requirements.

Memory and workspace teleport are left at the vendor default in every tier. In the table below, "default" means the
tier writes nothing for that setting.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Autonomy and approvals | Full bypass / yolo mode disabled | always-approve (--yolo, --always-approve, /always-approve) locked off | always-approve (--yolo, --always-approve, /always-approve) locked off | always-approve (--yolo, --always-approve, /always-approve) locked off | `ui.disable_bypass_permissions_mode` |
| Sandbox and secret isolation | OS sandbox for agent shell commands | default | default | workspace sandbox for shell commands (Landlock on Linux 5.13+, Seatbelt on macOS); network stays open | `sandbox.profile` |
|  | Sandbox escape hatch (unsandboxed retry, session opt-out) | default | default | sandboxed shell commands still prompt (auto-allow pinned off) | `sandbox.auto_allow_bash` |
|  | Secret env vars stripped from agent subprocesses | default | default | default in managed_config.toml: variables named *KEY*, *SECRET*, *TOKEN* are not passed to commands | `shell_environment_policy.ignore_default_excludes` |
| MCP and connectors | MCP server allowlist | default | default | no MCP server runs until the org lists its servers | `allow_managed_mcp_servers_only` |
|  | MCP tool-call approval for unvetted servers | default | default | every MCP tool call asks (and only allowlisted servers run) | `permission.ask` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | no plugin marketplace until the org lists one | `strict_known_marketplaces` |
|  | Hooks lockdown | default | default | only hooks from enforced org sources run (none shipped) | `allow_managed_hooks_only` |
| Enforcement integrity | Harness paths that ignore managed policy are closed | legacy yolo key pinned off as well | legacy yolo key pinned off as well | legacy yolo key pinned off as well; Grok refuses to start if signed requirements cannot be applied | `fail_closed`, `ui.yolo` |
| Privacy and data handling | Feedback, bug-report and transcript upload off | session trace upload to xAI off | session trace upload to xAI off | session trace upload to xAI off | `telemetry.trace_upload` |
| Updates and versions | Auto-updater locked on | auto-update locked on | auto-update locked on | auto-update locked on | `cli.auto_update` |
<!-- tiers:end -->

Every key in `requirements.toml` is a pin. User files, `GROK_*` environment variables and flags cannot override it.
The one exception is `GROK_DISABLE_AUTOUPDATER`, which can still turn the updater off. Values in
`managed_config.toml` (the strict secret-variable stripping) are defaults that a user can change.

### Managed hooks only

Strict runs only hooks from enforced org sources. If your developers rely on their own hooks, delete
`allow_managed_hooks_only` from the strict `requirements.toml`. Nothing else in the tier depends on it.

## Dangerous commands

The table counts deny and ask rules per category. Secret reads, such as credential stores and `gh auth token`, are
denied in every tier.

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

How Grok Build matches these rules:

- A rule is either a raw text prefix with no word boundary, or a glob over the whole command.
- Compound commands (`&&`, `||`, `;`, `|`) are split and each part is checked. Scripts passed to `bash -c` are
  checked too. `timeout`, `nice`, `env` and leading `VAR=x` assignments are stripped before matching.
- A `Read(...)` deny also blocks shell commands that name the same path.

## Org-specific additions

To pin sign-in to your team and limit models, add this to your tier's `requirements.toml`:

```toml
[auth]
force_login_team_uuid = "<your-team-uuid>"
disable_api_key_auth = true

[models]
allowed_models = ["grok-*"]
```

To allow MCP servers in strict, add an `allowed_mcp_servers` list with your servers. Put it above the first
`[table]` in the file:

```toml
allowed_mcp_servers = [
  { server_name = "docs", server_url = "https://mcp.example.com/mcp" },
]
```

## Limitations

- The deny list slows an agent down. It is not a wall. Absolute paths (`/bin/rm`), wrappers that are not stripped
  (`sudo`, `xargs`, `nohup`), different casing, `eval` strings and encoded commands all slip past, and so do options
  placed before a subcommand. In strict, the sandbox is the real boundary.
- Every tier, strict included, runs without the pins if `/etc/grok/requirements.toml` is missing. Lenient and
  balanced also start without them if a signed console copy cannot be verified. In strict, `fail_closed = true` stops
  Grok from starting if a signed console copy is edited or fails verification.
- Strict's sandbox uses Landlock on Linux (kernel 5.13 or later) and Seatbelt on macOS. If it cannot be applied,
  Grok warns and runs without it, so an old kernel leaves shell commands unconfined.
- Prefix rules have no word boundary. Where a rule uses its full budget of 8 patterns, the bare form of a short last
  word is left out (for example `kubectl delete ns` with no name).
- The `rm` denies for the root and system directories match `/`, `~`, `~/`, `$HOME`, `/etc`, `/usr`, `/var` and
  `/System` as typed. `/root`, a home directory given by absolute path, a system directory with a trailing slash and
  other system directories are not denied, because of the pattern budget.
- `npm install`, `pnpm install` and `go get` with no package still ask, since a glob cannot require a package name.
  For the same reason, `pnpm install --frozen-lockfile` asks in balanced.

Some rules are left out because no short set of globs can express them (at most 8 patterns per rule per tool):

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
