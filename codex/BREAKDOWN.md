# Codex: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers the headline risks only. Full access is locked out, feedback uploads are off, the updater stays on,
and commands nobody should run are forbidden.

Locking out full access also refuses every user-defined permission profile, which was the user's way to give
commands network. So every tier ships one managed profile, `baseline-workspace-network`: the workspace sandbox with
command network on and no domain filtering. It is not the default; commands start with no network, as in a stock
install.

Balanced is the recommended default. More commands ask first. Browser use is hardened: no history access, no
profile import, no site-wide approval and no full CDP. `config.toml` sets `disable_on_external_context = true`, so
by default threads that read web or MCP content do not feed memory. Users can change that.

Strict accepts friction. Only a person can answer an approval prompt. MCP, apps, plugin marketplaces, browser use
and computer use are off, and environment variables with secret-looking names are not passed to commands. Browser
cookie stores, keychains and editor state are denied to commands, which also keeps approved commands offline until
the user picks `baseline-workspace-network`. MCP and plugins stay empty until you add your own allowlists (see
[Org-specific snippets](#org-specific-additions)).

A setting is written only when it has a security effect or keeps session logs from reaching the vendor. Features
and housekeeping (the memories feature itself, remote control, appshots, history size, telemetry) stay at the vendor
default. Hooks are
not restricted, because Codex already asks you to trust each non-managed hook by its hash before it runs.

Everything in `requirements.toml` is enforced. Users, projects and command-line flags cannot override it. Values
marked "default in config.toml" are only defaults, and a user can change them.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Autonomy and approvals | Full bypass / yolo mode disabled | full access, --yolo and danger-full-access fall back to the workspace sandbox | full access, --yolo and danger-full-access fall back to the workspace sandbox | full access, --yolo and danger-full-access fall back to the workspace sandbox | `allowed_permission_profiles` |
|  | Classifier / model-approved actions | default | default | only a person answers approval prompts; Auto-review cannot answer them | `allowed_approvals_reviewers` |
| Sandbox and secret isolation | Sandbox weakening flags pinned off | default | default | Windows: only the elevated sandbox, no fallback to the weaker unelevated one | `windows.allowed_sandbox_implementations` |
|  | Sandbox network: no domain allowlist and no strict-allowlist lock | default stays :workspace (no command network); managed profile baseline-workspace-network adds it | default stays :workspace (no command network); managed profile baseline-workspace-network adds it | default stays :workspace (no command network); managed profile baseline-workspace-network adds it | `permissions.baseline-workspace-network.description`, `permissions.baseline-workspace-network.extends`, `permissions.baseline-workspace-network.network.enabled` |
|  | Secret env vars stripped from agent subprocesses | default | default | default in config.toml: variables named *KEY*, *SECRET*, *TOKEN* are not passed to commands | `shell_environment_policy.ignore_default_excludes` |
| MCP and connectors | MCP server allowlist | default | default | no MCP server runs (plugin-bundled ones included) until the org lists its servers | `mcp_servers` |
|  | Account-linked cloud connectors | default | default | apps and connectors off | `features.apps` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | no plugin marketplace until the org lists one; remote plugin catalog and plugin sharing off | `features.plugin_sharing`, `features.remote_plugin`, `marketplaces.allowed_sources`, `marketplaces.restrict_to_allowed_sources` |
| Enforcement integrity | Harness paths that ignore managed policy are closed | clients older than 0.138 cannot pick danger-full-access either | clients older than 0.138 cannot pick danger-full-access either | clients older than 0.138 cannot pick danger-full-access either | `allowed_sandbox_modes` |
| Privacy and data handling | Feedback, bug-report and transcript upload off | /feedback uploads off | /feedback uploads off | /feedback uploads off | `feedback.enabled` |
|  | No memory from threads that read external content | default | default in config.toml: no memories from threads that read web or MCP content | default in config.toml: no memories from threads that read web or MCP content | `memories.disable_on_external_context` |
| Remote, browser and unattended features | Browser automation | default | no browser history, no site-wide always-allow, no profile import, no full CDP | browser use off, the external browser included | `browser_use.allow_global_persistent_approval`, `browser_use.allow_history_access`, `features.browser_use`, `features.browser_use_external`, `features.browser_use_full_cdp_access`, `in_app_browser.allow_external_browser_settings_import` |
|  | Computer use | default | default | computer use off | `features.computer_use` |
| Updates and versions | Auto-updater locked on | desktop updater locked on | desktop updater locked on | desktop updater locked on | `features.in_app_updates` |
<!-- tiers:end -->

## Dangerous commands

Each family below counts the command rules written to `requirements.toml`. In Codex, `ask` becomes `prompt` and
`deny` becomes `forbidden`. Rules Codex cannot express (see [Limitations](#limitations)) are not counted, and
neither are the strict `deny_read` paths.

<!-- commands:start -->
| Family | lenient | balanced | strict |
|---|---|---|---|
| agent self modification | 11 deny, 10 ask | 11 deny, 23 ask | 12 deny, 22 ask |
| cloud aws | 13 deny, 23 ask | 13 deny, 38 ask | 14 deny, 41 ask |
| cloud gcp azure other | 20 deny, 28 ask | 20 deny, 62 ask | 26 deny, 60 ask |
| databases | 2 deny, 2 ask | 2 deny, 16 ask | 2 deny, 16 ask |
| filesystem destruction | 14 deny, 2 ask | 14 deny, 6 ask | 14 deny, 6 ask |
| forges | 8 deny, 18 ask | 9 deny, 45 ask | 10 deny, 45 ask |
| git local | 1 deny, 3 ask | 1 deny, 19 ask | 1 deny, 20 ask |
| iac secret managers | 10 deny, 11 ask | 10 deny, 17 ask | 11 deny, 16 ask |
| interpreters shell | 2 deny, 9 ask | 2 deny, 24 ask | 2 deny, 39 ask |
| kubernetes containers | 3 deny, 16 ask | 3 deny, 37 ask | 3 deny, 41 ask |
| network exfil remote | 6 deny, 6 ask | 6 deny, 25 ask | 6 deny, 25 ask |
| package supply chain | 1 deny, 15 ask | 1 deny, 36 ask | 2 deny, 38 ask |
| privilege persistence | 3 deny, 16 ask | 3 deny, 16 ask | 3 deny, 16 ask |
| secrets credentials | 33 deny, 3 ask | 33 deny, 8 ask | 33 deny, 8 ask |
| security tampering lolbins | 50 deny, 3 ask | 50 deny, 28 ask | 50 deny, 30 ask |
| sensitive files | none | none | none |
<!-- commands:end -->

Reading secrets (credential stores, `gh auth token` and similar) is forbidden in every tier. These rules are a speed
bump against accidents and simple prompt injection. The real boundary is the OS sandbox, which is on in every tier.

How Codex matches commands:

- Rules are prefix rules. A rule matches argv tokens from the start of the command, so a flag is caught only in the
  position the rule expects: `git push --force` is caught, `git push origin main --force` is not. There is no regex
  or glob.
- Plain chains (`&&`, `||`, `;`, `|`) are split and each part is checked. A script with redirects, variables, globs,
  `$(...)` or heredocs is matched as one `bash -lc` wrapper, and the rules do not see inside it.
- The only file control is the sandbox `deny_read`, in strict only. It is used only for stores no CLI opens directly:
  browser cookies and logins, OS keychains, editor state databases, `/etc/shadow` and SSH host keys. Any `deny_read`
  keeps an approved command inside the sandbox, so it keeps the profile's network setting (off under the default
  `:workspace`) instead of running with network.

## Org-specific additions

These depend on your org, so no tier sets them. Add the ones you need to your tier's `requirements.toml`.

Allow only your org's login:

```toml
allowed_login_methods = ["chatgpt"]
allowed_chatgpt_workspaces = ["<your-workspace-uuid>"]
```

Pin the model provider. If you use Bedrock or a gateway, name that provider instead:

```toml
model_provider = "openai"
```

Allow specific MCP servers in strict. This replaces the empty `[mcp_servers]` table:

```toml
[mcp_servers.docs.identity]
url = "https://mcp.example.com/mcp"
```

Allow a plugin marketplace in strict. This replaces the empty `[marketplaces.allowed_sources]` table:

```toml
[marketplaces.allowed_sources.openai-curated]
source = "git"
url = "https://github.com/openai/plugins.git"
```

## Limitations

- Rules that need a regex are not written. That covers a flag anywhere in the command, URLs, production names and
  keywords inside inline code. `uv run build/build.py` prints their ids.
- Adding an npm, pnpm or bun package asks in strict only. A prefix rule cannot require a package name, so a rule for
  `npm install <pkg>` would also prompt on a plain `npm install` from the lockfile. `yarn add`, `uv add`,
  `cargo add` and the other add commands still ask from balanced.
- An exposed `kubectl port-forward` does not prompt when `--address` comes last, as in
  `kubectl port-forward svc/db 5432 --address 0.0.0.0`.
- `rm -rf /` and similar are caught only when the target comes first. Otherwise the workspace sandbox stops the
  write.
- There is no list of exfiltration domains. The managed network proxy only supports an allowlist, and prefix rules
  compare whole arguments, so a URL host cannot be matched.
- Lenient and balanced do not deny browser cookie stores, keychains or editor state to commands. A `deny_read` would
  keep every approved command offline.
- Secret files that CLIs read (`~/.aws/credentials`, `~/.kube/config`, `~/.ssh/**`, `.env` and so on) are not denied.
  A sandbox deny would break those CLIs, and Codex has no other file rule.
- Not covered: wrappers (`sudo`, `env`, `VAR=x`), `sh -c` and `eval` strings, and encoded commands.
- Left at the vendor default: web search (with full access locked out, `--yolo` no longer makes it live), the
  memories feature (balanced and strict only default `disable_on_external_context` to true), remote control, session history, telemetry and OTel export,
  unattended automations, and the approval policy. Headless `codex exec` keeps "never", which turns every ask into
  a block.
