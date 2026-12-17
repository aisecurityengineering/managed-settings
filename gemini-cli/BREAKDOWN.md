# Gemini CLI: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers the headline risks only: secrets, destructive deletes, publishing, IAM grants, fetch-and-run,
persistence and elevation. Developers should not notice it.

Balanced is the recommended tier. It adds asks for risky commands, ignores project `.env` files, hardens the
browser agent (isolated profile, sensitive actions confirmed, no uploads) and denies known exfiltration domains.

Strict turns on the tool sandbox, strips secret env vars from commands and asks on all inline code. It also turns
off MCP, extensions and the browser agent until you allow your own (see the snippets below).

Only strict turns on the tool sandbox. It runs every shell command with no network, and a command that needs it
brings up a Sandbox Expansion Request; once approved, that run gets network. No admin setting keeps the sandbox with
network on, so this is strict's accepted friction. Web fetch and web search run outside it and keep the vendor
default. Lenient and balanced leave the sandbox off, so commands reach the network as they do by default.

A setting is written only when it has a security effect. Usage statistics, session retention and memory stay at
the vendor default. In the table, "default" means the tier writes nothing and the vendor default applies.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Autonomy and approvals | Full bypass / yolo mode disabled | disabled (locked) | disabled (locked) | disabled (locked) | `security.disableYoloMode` |
| Repository trust | Repository / folder trust gate | on (locked where possible) | on (locked where possible) | on (locked where possible) | `security.folderTrust.enabled` |
|  | Repo-supplied environment files ignored | default | ignored | ignored | `advanced.ignoreLocalEnv` |
| Sandbox and secret isolation | OS sandbox for agent shell commands | default | default | on; commands start with no network, and each needs an approved Sandbox Expansion Request to reach it | `security.toolSandboxing` |
|  | Secret env vars stripped from agent subprocesses | default | default | secret-looking variables stripped from commands; REQUESTS_CA_BUNDLE kept | `security.environmentVariableRedaction.allowed`, `security.environmentVariableRedaction.enabled` |
| MCP and connectors | MCP server allowlist | default | default | no MCP servers until the org adds its own (every MCP tool denied) | `mcp-servers`, `mcp.allowed` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | no extensions until the org allows its own | `security.allowedExtensions`, `security.blockGitExtensions` |
| Remote, browser and unattended features | Browser automation | default | isolated profile, sensitive actions confirmed, no file uploads | browser agent denied | `agents.browser.blockFileUploads`, `agents.browser.confirmSensitiveActions`, `agents.browser.sessionMode`, `browser_agent` |
| Updates and versions | Auto-updater locked on | on (locked) | on (locked) | on (locked) | `general.enableAutoUpdate`, `general.enableAutoUpdateNotification` |
<!-- tiers:end -->

## Dangerous commands

Rule counts per family:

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

Every tier denies reading secrets, wiping disks, deleting `/` or home, reverse shells, disabling security tools and
launching another agent with approvals bypassed. It asks on fetch-and-run, persistence, elevation, publishing,
making things public, IAM grants and irreversible cloud deletes. Balanced adds asks for remote shells, uploads and
inline code with risky keywords. Strict asks on all inline code and turns more of the balanced asks into denies.

How Gemini CLI applies the rules:

- They are admin policy rules. They outrank user, project and extension rules and any "always allow", in every
  approval mode, YOLO included.
- Ask means deny in headless runs (`gemini -p`).
- File rules cover shell commands, the read tools and the write tools. Write rules look only at `file_path`.

## Org-specific additions

Add keys to the tier's `settings.json`. Add rules to your own file in the policy directory, for example `org.toml`.

To require a sign-in method:

```json
{ "security": { "auth": { "enforcedType": "oauth-personal" } } }
```

On strict, to allow your MCP servers, add the server to settings and give it an ask rule:

```json
{ "mcp": { "allowed": ["YOUR_SERVER"] } }
```

```toml
[[rule]]
toolName = "*"
mcpName = "YOUR_SERVER"
decision = "ask_user"
priority = 950
```

On strict, to allow your extensions:

```json
{ "security": { "allowedExtensions": ["^https://github\\.com/YOUR_ORG/"] } }
```

On strict, to keep a variable that redaction would strip, list it here. The tier already allows
`REQUESTS_CA_BUNDLE`, so keep it in the list:

```json
{ "security": { "environmentVariableRedaction": { "allowed": ["REQUESTS_CA_BUNDLE", "SSH_AUTH_SOCK"] } } }
```

## Hooks

Hooks stay on in every tier. Gemini CLI has no org-hooks-only mode, only an all-or-nothing switch, and repository
hooks already run only in trusted folders.

## Limitations

- These rules are a speed bump, not a wall. They match how a command is spelled, not what it does. Command paths
  (`/bin/rm`), wrappers (`sudo`, `env`, `VAR=x`), `eval` strings, encoded commands and scripts the agent writes and
  then runs are not covered by design. Only the tool sandbox (strict) limits what a command actually does.
- Files in an insecure location (not root-owned, or group- or world-writable) are ignored with only
  a warning.
- Strict's tool sandbox asks for every command that needs the network, one run at a time, and a headless run
  (`gemini -p`) cannot approve it, so those commands fail there. It has no fallback: on Linux without `bwrap` every
  shell command fails.
- In lenient and balanced, with no sandbox, shell commands are not confined to the workspace for writes.
- Strict's env redaction matches by name substring, so `SSH_AUTH_SOCK`, `gh` tokens and cloud credentials are
  stripped too. Git over SSH and cloud CLIs fail until you allow those variables. Names containing `CERT`
  (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`) and proxy URLs with a user and password are stripped even when listed, so
  behind TLS inspection or a credentialed proxy, commands such as `npm` and `curl` may fail.
- Web fetch has no domain setting. The exfiltration denylist is a pattern over the URL text.
- Shell writes to protected paths (`echo x >> ~/.bashrc`) are not covered. Only the write tools are.
- The hard locks are the system settings and admin policies. Env vars and flags (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`,
  `--skip-trust`) bypass them, and a local administrator can edit or remove the files.

Rules left out of the files:

<!-- glob-unrendered:start -->
- none
<!-- glob-unrendered:end -->
