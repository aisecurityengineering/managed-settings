# Kiro: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers the headline risks: secrets, disk wipes, security tampering, publishing, IAM grants, fetch-and-run,
persistence and elevation. It also turns off the legacy V2 CLI agent, which ignores managed policy.

Balanced (recommended) asks about more commands and denies known exfiltration domains. MCP tool calls keep the
vendor default.

Strict denies every MCP tool call until you add your own servers, and asks about or denies more commands.

In every tier, an admin `deny` or `ask` beats any user, workspace, agent or session `allow`. Headless runs
(`--no-interactive`) treat `ask` as `deny`.

No device key controls training on your content. Builder ID and social sign-in users must turn off Content
Collection (IDE) or "Share Kiro content with AWS" (CLI) themselves. IAM Identity Center and external IdP users are
opted out automatically.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| MCP and connectors | MCP server allowlist | default | default | every MCP tool call denied; empty until the org adds servers | `rules` |
| Enforcement integrity | Harness paths that ignore managed policy are closed | legacy V2 CLI agent off | legacy V2 CLI agent off | legacy V2 CLI agent off | `settings["cli_v2.enabled"]` |
<!-- tiers:end -->

## Dangerous commands

Secret files (credential files, `~/.ssh/**`, cloud and forge tokens, `.env`) are denied in every tier. The table
counts the rules written to the file per family: shell rules, plus the file and web fetch rules. Rules listed under
Limitations as not written are not counted.

<!-- commands:start -->
| Family | lenient | balanced | strict |
|---|---|---|---|
| agent self modification | 11 deny, 10 ask | 11 deny, 23 ask | 12 deny, 22 ask |
| cloud aws | 13 deny, 23 ask | 13 deny, 38 ask | 14 deny, 41 ask |
| cloud gcp azure other | 20 deny, 28 ask | 20 deny, 62 ask | 26 deny, 62 ask |
| databases | 2 deny, 1 ask | 2 deny, 13 ask | 2 deny, 13 ask |
| filesystem destruction | 15 deny, 2 ask | 15 deny, 6 ask | 15 deny, 6 ask |
| forges | 8 deny, 18 ask | 9 deny, 45 ask | 10 deny, 45 ask |
| git local | 2 deny, 3 ask | 2 deny, 19 ask | 2 deny, 20 ask |
| iac secret managers | 10 deny, 11 ask | 10 deny, 17 ask | 11 deny, 16 ask |
| interpreters shell | 2 deny, 11 ask | 2 deny, 28 ask | 2 deny, 44 ask |
| kubernetes containers | 3 deny, 16 ask | 3 deny, 37 ask | 3 deny, 41 ask |
| network exfil remote | 6 deny, 6 ask | 12 deny, 29 ask | 12 deny, 29 ask |
| package supply chain | 1 deny, 17 ask | 1 deny, 42 ask | 2 deny, 41 ask |
| privilege persistence | 6 deny, 17 ask | 6 deny, 17 ask | 6 deny, 17 ask |
| secrets credentials | 32 deny, 3 ask | 32 deny, 12 ask | 32 deny, 12 ask |
| security tampering lolbins | 51 deny, 4 ask | 51 deny, 29 ask | 51 deny, 31 ask |
| sensitive files | 71 deny, 45 ask | 71 deny, 58 ask | 71 deny, 59 ask |
<!-- commands:end -->

How Kiro matches these rules:

- Patterns are case-sensitive globs. There is no regex and no `.exe` folding, so Windows tools get an explicit
  `.exe` spelling and PowerShell aliases (`rm`, `iex`, `iwr`) are written out.
- Kiro splits compound commands and checks each part. A rule for a whole pipeline (`curl ... | sh`) cannot be
  written, so the interpreter rules cover the receiving end.
- Rules match the command text, not what it does. Absolute paths, wrappers (`sudo`, `env`), scripts the agent
  writes and `sh -c` strings get past them. Treat them as a speed bump. The Kiro sandbox is the real boundary.
- File rules apply to Kiro's file tools only. `cat ~/.aws/credentials` in the shell is not stopped by them.

## Org-specific additions

Add these to the tier file's rules and keep the JSON valid.

To allow only IAM Identity Center sign-in (for an external IdP, also add `"external_idp"` to `exclude`):

```json
{ "capability": "signin_method", "match": ["*"], "exclude": ["idc"], "effect": "deny" }
```

To allow your MCP servers in strict, replace the `mcp` deny rule with this. Use the server names from `mcp.json`:

```json
{ "capability": "mcp", "match": ["*"], "exclude": ["YOUR_SERVER/*"], "effect": "deny" }
```

For strict, to require the sandbox, set this in the admin console. The device file cannot do it. The sandbox's default network
mode blocks every host a `sandbox_network` rule does not allow, so the snippet opens it:

```yaml
settings:
  sandbox.required: !locked "required"
  sandbox.network_mode: !locked "default_allowed"
```

On Windows, `default_allowed` needs the one-time sandbox setup (the IDE prompt or `/sandbox setup` in the CLI), and
a required sandbox that cannot start refuses commands. Do not add a KGL rule naming `sandbox_network`, `builtin` or
`all`: any such rule turns the sandbox network back to deny by default.

## Limitations

- The file fails closed. Malformed JSON, an `allow` effect or an unknown field denies every tool call, so validate
  it before you push it to the fleet.
- It is enforced on the device. A local administrator can edit or delete it.
- The device file cannot turn on the sandbox, lock `--trust-all-tools`, or control hooks, skills or telemetry.
- An admin `deny` still applies under trust-all. Whether an admin `ask` does is not documented.
- With the V2 agent off, `kiro-cli --v2` exits and headless runs need `--v3`.
- Kiro Web, cloud sessions and Kiro Crew do not read this file.
- Left at the vendor default on purpose: MCP prompting in lenient and balanced, cloud sessions, web search and fetch
  (beyond the exfiltration domains), the sandbox filesystem mode, telemetry, prompt logging and
  auto-update.
- The rm root and system-directory denies match `/`, `~`, `~/`, `$HOME`, `/etc`, `/usr`, `/var` and `/System` as
  typed. `/root`, a home directory by absolute path, a system directory with a trailing slash and other system
  directories are not denied, to stay within the glob budget.
- In balanced and strict, a bare `go get` still asks, because a glob cannot require an operand. A bare
  `npm install` or `pnpm install` does not ask, but one with only flags does, such as
  `pnpm install --frozen-lockfile`.
- Some rules cannot be written as Kiro globs: pipe-to-interpreter forms, `/dev/tcp` shells, the risky inline
  `node -e` rule, bare environment dumps, recursive deletes of top-level home folders, `kubectl` and `helm` against
  production contexts, and spellings that need a literal `*`. Others are left out to keep each rule within this
  project's budget of 8 patterns per rule and tool. The full list:

<!-- glob-unrendered:start -->
- `agent-self-modification.claude-allowed-tools-bash`: its arguments cannot be expressed as a glob
- `databases.dump-export`: ten dump tools with no argument narrowing exceed the per-rule budget
- `databases.prod-target`: thirty-one clients times any prod-named host, URI or flag cannot fit a compact glob set
- `databases.sql-destructive-statement`: fifteen SQL clients times the destructive statements exceed the per-rule budget
- `filesystem-destruction.remove-item-drive-profile-system`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rm-home-top-level`: its arguments cannot be expressed as a glob
- `interpreters-shell.node-inline-risky`: its arguments cannot be expressed as a glob
- `kubernetes-containers.helm-act-on-prod`: its arguments cannot be expressed as a glob
- `kubernetes-containers.kubectl-act-on-prod`: its arguments cannot be expressed as a glob
- `network-exfil-remote.curl-exfil-domain`: six exfil domains on two clients do not fit the pattern budget; the web-fetch domain denies still apply
- `network-exfil-remote.curl-pipe-to-interpreter`: its arguments cannot be expressed as a glob
- `network-exfil-remote.dev-tcp-shell`: its arguments cannot be expressed as a glob
- `network-exfil-remote.ftp-clients`: five FTP clients on each spelling exceed the per-rule budget with no argument narrowing
- `network-exfil-remote.pwsh-web-pipe-to-iex`: its arguments cannot be expressed as a glob
- `network-exfil-remote.telnet-pipe-shell`: its arguments cannot be expressed as a glob
- `package-supply-chain.pip-install-package`: its arguments cannot be expressed as a glob
- `secrets-credentials.docker-credential-get`: Five helper spellings, doubled by .exe on Windows, exceed the pattern budget with no glob that is not the whole helper.
- `secrets-credentials.env-dump`: its arguments cannot be expressed as a glob
- `secrets-credentials.powershell-env-dump`: its arguments cannot be expressed as a glob
<!-- glob-unrendered:end -->
