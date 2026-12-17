# Cursor (CLI): technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers the headline risks: secrets, disk wipes, security tampering and full-bypass flags. Balanced adds a
deny list of exfiltration domains. Strict adds a workspace read boundary and denies MCP in the CLI.

The `policy.json` rows (repository trust, the extension allowlist and the auto-updater) are editor device policies.
They act on the Cursor editor, not the CLI.

In the table, "default" means the tier writes nothing and the vendor default applies.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Repository trust | Repository / folder trust gate | on (locked where possible) | on (locked where possible) | on (locked where possible) | `WorkspaceTrustEnabled` |
| Sandbox and secret isolation | Workspace boundary for file tools | default | default | reads outside the workspace ask first; sandboxed commands see only the workspace | `readBoundary` |
| MCP and connectors | MCP server allowlist | default | default | every MCP tool denied in the CLI until the org allows its servers | `permissions.deny` |
| Plugins, hooks, skills, extensions | Editor extension allowlist | default | default | Cursor's own extensions only | `AllowedExtensions` |
| Updates and versions | Auto-updater locked on | on (locked) | on (locked) | on (locked) | `UpdateMode` |
<!-- tiers:end -->

Every tier also writes the CLI deny list (`permissions.deny`) from the command rules below. Balanced and strict deny
the exfiltration domains twice: as `WebFetch(...)` rules and in `sandbox.json` `networkPolicy.deny`.

`cli-config.json` also holds `version`, `editor.vimMode` and an empty `permissions.allow`. The CLI requires these
fields, but they have no security effect. When you deploy, merge the deny list into the user's existing file and keep
their `editor` block and allow entries.

## Dangerous commands

Cursor has no ask verb, so only the deny counts in this table are written. In the default Allowlist mode, a
command that is not denied either prompts or runs inside Cursor's sandbox. Secrets are denied in every tier.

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

How Cursor matches these rules:

- Matching is plain text and case-sensitive. `Shell(git)` misses `GIT` and `/usr/bin/git`, which is why `.exe`
  spellings and PowerShell aliases are added.
- Each part of a compound command is matched. Cursor unwraps `env`, `timeout`, `nice`, `nohup`, `xargs` and similar,
  but not `sudo`, `bash -c`, `ssh host`, `docker exec`, `find -exec` or `eval`.
- Options before a subcommand, as in `git -C repo push --force`, are not caught.
- Read and Write rules cover the CLI's file tools, not `cat` in a shell. The read boundary covers sandboxed reads.

## Org-specific additions

To allow sign-in to your team only, add this to `policy.json` in any tier. Separate several team IDs with commas.

```json
{ "AllowedTeamId": "YOUR_TEAM_ID" }
```

Strict allows only Cursor's own extension publisher. To allow yours too:

```json
{ "AllowedExtensions": "{\"anysphere\": true, \"YOUR_PUBLISHER\": true}" }
```

To allow a site or an MCP server in the CLI, add entries such as `"WebFetch(docs.example.com)"` or
`"Mcp(your-server:*)"` to `permissions.allow` in `cli-config.json`. In strict, first remove `"Mcp(*:*)"` from
`deny`, because a deny always beats an allow.

## Limitations

- Every file here is user-writable, and a repo can ship its own `.cursor/sandbox.json` and `.cursor/cli.json`.
  The enforced controls (run mode, command denylist, privacy mode, shared transcripts off) live in Cursor's admin
  console.
- Deny rules are a speed bump, not a wall. Quoting, absolute paths, wrappers, `sh -c` or `eval` strings and scripts
  the agent writes all get past them. The sandbox is the boundary.
- A corrupt `cli-config.json` is silently replaced with defaults, which drops the deny list.
- `--force` and `--yolo` cannot be disabled by a file. CLI denies still apply under them; the sandbox does not.
- WebFetch denies are not a hard block in Auto-review. `networkPolicy.deny` is what blocks sandboxed commands.
- The Linux sandbox needs Landlock (kernel 6.2+) and unprivileged user namespaces.
- The rm denies for the root and system directories match `/`, `~`, `~/`, `$HOME`, `/etc`, `/usr`, `/var` and
  `/System` as typed. `/root`, a home directory by absolute path, a system directory with a trailing slash and other
  system directories are not denied, to stay within the glob budget.

Rules left out because no short set of globs expresses them honestly:

<!-- glob-unrendered:start -->
- `filesystem-destruction.remove-item-drive-profile-system`: Seven command spellings leave room for one target glob each; no single glob covers drive roots, profiles and the OS directory.
- `network-exfil-remote.curl-exfil-domain`: six exfil domains on two clients do not fit the pattern budget; the web-fetch domain denies still apply
- `network-exfil-remote.telnet-pipe-shell`: its arguments cannot be expressed as a glob
- `secrets-credentials.docker-credential-get`: Five helper spellings, doubled by .exe on Windows, exceed the pattern budget with no glob that is not the whole helper.
<!-- glob-unrendered:end -->
