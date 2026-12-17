# Factory Droid: technical breakdown

This page is for readers who want the detail behind each tier. For setup, see [README.md](README.md).

## What each tier sets

Lenient covers only the headline risks. Your developers should not notice it.

Balanced is the recommended default. It asks about more commands and adds a list of domains used for data
exfiltration to the sandbox deny list, which acts only while the sandbox runs. MCP and plugin marketplaces keep the
vendor default.

Only strict turns on the sandbox. It lets shell commands, web fetch and web search reach Factory, WorkOS and the hosts
in `sandbox.network.allowedDomains`; any other host asks in the TUI (60 s auto-deny) and is denied in `droid exec`.
There is no setting that leaves the network open, and it fails closed where the OS support is missing. That is
strict's accepted friction. Lenient and balanced leave the sandbox off, so the network stays at the vendor default.

Strict accepts friction. It turns on the sandbox, caps autonomy at Low, and makes remote MCP tool calls
need High autonomy to run without asking. It turns off custom models and limits MCP servers, marketplaces, plugins
and hooks to the ones your org manages. It needs your allowlists before some things work again (see
[Adding your own values](#org-specific-additions)).

Every tier locks auto-update on and keeps Droid Shield on, which scans commits and pushes for secrets. Every tier
also denies credential paths in the sandbox (`sandbox.filesystem.denyRead` and `denyWrite`), which apply only while
the sandbox runs: in strict, or for a user who turns it on. Features such as image generation and voice dictation
stay at the vendor default.

Strict runs only org-managed hooks. If your developers rely on their own hooks, delete `allowManagedHooksOnly` from
the strict file. Nothing else in the tier depends on it.

In the table, "default" means the tier writes nothing and the vendor default applies.

<!-- tiers:start -->
| Area | Setting | lenient | balanced | strict | Keys |
|---|---|---|---|---|---|
| Autonomy and approvals | Autonomy ceiling (no unattended mode that skips a human) | default | default | capped at Low: edits and low-risk commands run alone, everything else asks | `maxAutonomyLevel` |
| Sandbox and secret isolation | OS sandbox for agent shell commands | default | default | on; hosts outside Factory and WorkOS prompt in the TUI and are denied in droid exec | `sandbox.enabled` |
| MCP and connectors | MCP server allowlist | default | default | managed allowlist only; empty until the org adds servers | `mcpPolicy` |
|  | MCP tool-call approval for unvetted servers | default | default | remote MCP tool calls need High autonomy to run unasked | `mcpAutonomyUrlOverrides` |
| Plugins, hooks, skills, extensions | Plugin / extension marketplace sources | default | default | org-declared sources only (none shipped) | `strictKnownMarketplaces` |
|  | Repo- and user-supplied in-process code (repo plugins, mods) | default | default | all plugin code org-allowlisted only | `strictEnabledPlugins` |
|  | Hooks lockdown | default | default | org-managed hooks only | `allowManagedHooksOnly` |
| Identity and providers | Personal model keys and custom providers | default | default | off where a generic key exists | `modelPolicy.allowCustomModels` |
| Updates and versions | Auto-updater locked on | on (locked) | on (locked) | on (locked) | `disableAutoUpdate` |
| Sandbox and secret isolation | Outbound secret scanning of commits and pushes | on | on | on | `enableDroidShield` |
<!-- tiers:end -->

`block` rules and the strict sandbox still apply under `--skip-permissions-unsafe`. That flag cannot be disabled, and
it skips every `ask`.

## Dangerous commands

<!-- commands:start -->
| Family | lenient | balanced | strict |
|---|---|---|---|
| agent self modification | 10 deny, 10 ask | 10 deny, 23 ask | 11 deny, 22 ask |
| cloud aws | 12 deny, 18 ask | 12 deny, 32 ask | 13 deny, 35 ask |
| cloud gcp azure other | 18 deny, 22 ask | 18 deny, 55 ask | 24 deny, 54 ask |
| databases | 1 ask | 8 ask | 8 ask |
| filesystem destruction | 9 deny, 2 ask | 9 deny, 3 ask | 9 deny, 3 ask |
| forges | 8 deny, 17 ask | 9 deny, 39 ask | 10 deny, 39 ask |
| git local | 1 deny, 1 ask | 1 deny, 15 ask | 1 deny, 16 ask |
| iac secret managers | 10 deny, 11 ask | 10 deny, 17 ask | 11 deny, 16 ask |
| interpreters shell | 2 deny, 4 ask | 2 deny, 15 ask | 2 deny, 26 ask |
| kubernetes containers | 3 deny, 14 ask | 3 deny, 35 ask | 3 deny, 39 ask |
| network exfil remote | 4 deny, 6 ask | 4 deny, 22 ask | 4 deny, 22 ask |
| package supply chain | 1 deny, 9 ask | 1 deny, 29 ask | 2 deny, 28 ask |
| privilege persistence | 4 deny, 13 ask | 4 deny, 13 ask | 4 deny, 13 ask |
| secrets credentials | 27 deny, 3 ask | 27 deny, 10 ask | 27 deny, 10 ask |
| security tampering lolbins | 34 deny, 3 ask | 34 deny, 24 ask | 34 deny, 26 ask |
| sensitive files | none | none | none |
<!-- commands:end -->

A `block` rule never runs. An `ask` rule prompts at every autonomy level, except under `--skip-permissions-unsafe`.
The table counts the permission rules written to the file. Path and domain rules go to the sandbox lists instead,
and the rules under [Rules not in the files](#rules-not-in-the-files) are not counted.

Lenient blocks disk formatting and erase tools, secret reads from vaults and keychains, agent bypass flags and
audit tampering, and asks before rare
irreversible actions. Balanced also asks about the long tail: deploys, cluster changes and package sources. Strict
turns the riskiest asks into blocks and asks before inline code runs.

Droid matches exact tokens at the start of a command. It first unwraps chains, pipes, `$(...)` and wrappers such as
`sudo`, `env` and `sh -c`, then matches the inner command. A deny list slows down accidents and naive prompt
injection. It is not a wall. In strict, the sandbox is the real boundary.

## Org-specific additions

Strict ships with empty allowlists. Merge these keys into your copy of the tier file and replace every `YOUR_...`
value.

```json
"mcpPolicy": { "enabled": true, "allowlist": ["mcp.YOUR_DOMAIN.example.com", "YOUR_STDIO_PACKAGE"] },
"sandbox": { "network": { "allowedDomains": ["github.com", "*.github.com", "registry.npmjs.org"] } },
"strictKnownMarketplaces": [{ "source": "github", "repo": "YOUR_ORG/YOUR_PLUGINS" }],
"modelPolicy": { "allowCustomModels": true, "allowedBaseUrls": ["https://YOUR_GATEWAY.example.com"] }
```

`allowedDomains` gates shell commands, FetchUrl and WebSearch alike, so list every host your developers need often.
Merge it into the file's existing `sandbox` object.

A stdio `mcpPolicy` entry matches any part of the command, so a short entry such as `npx` allows every `npx`
server. Org login, SSO and data retention are set in the admin console, not in this file.

## Limitations

- The system file replaces the admin console's settings on that machine. An invalid file, or a key an older client
  does not know, drops the whole org policy. A local administrator can remove the file.
- Permission rules apply only where Factory has turned on the rules engine for your org.
- Matching is by prefix only. A flag after a free argument (`git push origin main --force`), a target path, or a
  keyword inside inline code cannot be matched. Absolute paths, `eval` strings, encoded commands and global options
  before a subcommand are not covered either.
- An exposed `kubectl port-forward` (for example `--address 0.0.0.0`) does not prompt.
- Wrapper rules never fire, because Droid matches the inner command. A bare `sudo` or an `env` dump is not caught.
- Sandbox path lists take no globs, so a project `.env`, `*.pem` or `*.tfstate` cannot be listed. There is no
  path-level ask, and the lists only act while the sandbox is on: in strict, or for a user who turns it on.
- Droid's sandbox has no open-network mode. In strict, docker, SSH git remotes, package installs, web fetch and web
  search ask for each host you have not listed, and fail in `droid exec`.
- In lenient and balanced, with no sandbox, the credential path lists and the exfiltration domain list do nothing,
  and shell commands can reach those domains.
- Session and wiki sync, session retention and remote access stay at the vendor default in every tier.

## Rules not in the files

These rules are left out of the Droid files, because Droid's exact-prefix command rules and glob-free sandbox paths
cannot express them.

<!-- glob-unrendered:start -->
- `agent-self-modification.claude-allowed-tools-bash`: its arguments cannot be expressed as a glob
- `agent-self-modification.codex-danger-full-access`: its arguments cannot be expressed as a glob
- `cloud-aws.configure-get-secret`: its arguments cannot be expressed as a glob
- `cloud-aws.configure-set-credential-process`: its arguments cannot be expressed as a glob
- `cloud-aws.ec2-authorize-sg-ingress-world`: its arguments cannot be expressed as a glob
- `cloud-aws.public-access-block-weaken`: its arguments cannot be expressed as a glob
- `cloud-aws.s3-upload-public-acl`: its arguments cannot be expressed as a glob
- `cloud-aws.s3api-acl-public`: its arguments cannot be expressed as a glob
- `cloud-aws.s3api-suspend-versioning`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.az-security-autoprovision-off`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.az-security-pricing-free`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.az-storage-account-allow-public`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.az-storage-container-public`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.bq-query-destructive`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.gcloud-firewall-world`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.gcloud-metadata-exec`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.gcloud-public-member`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.gsutil-public-acl`: its arguments cannot be expressed as a glob
- `cloud-gcp-azure-other.gsutil-upload`: its arguments cannot be expressed as a glob
- `databases.mongosh-destructive-statement`: its arguments cannot be expressed as a glob
- `databases.mysql-server-file-access`: its arguments cannot be expressed as a glob
- `databases.mysqlsh-util-dump`: its arguments cannot be expressed as a glob
- `databases.prod-target`: its arguments cannot be expressed as a glob
- `databases.psql-code-exec`: its arguments cannot be expressed as a glob
- `databases.redis-cli-dangerous-command`: its arguments cannot be expressed as a glob
- `databases.sql-destructive-statement`: its arguments cannot be expressed as a glob
- `databases.sqlcmd-xp-cmdshell`: its arguments cannot be expressed as a glob
- `databases.sqlite3-browser-credential-store`: its arguments cannot be expressed as a glob
- `databases.sqlite3-tcc-db`: its arguments cannot be expressed as a glob
- `filesystem-destruction.dd-write-device`: its arguments cannot be expressed as a glob
- `filesystem-destruction.dd-write-disk-device`: its arguments cannot be expressed as a glob
- `filesystem-destruction.find-delete-broad-root`: its arguments cannot be expressed as a glob
- `filesystem-destruction.format-drive`: its arguments cannot be expressed as a glob
- `filesystem-destruction.remove-item-drive-profile-system`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rm-git-dir`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rm-home-top-level`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rm-root-or-home`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rm-system-dirs`: its arguments cannot be expressed as a glob
- `filesystem-destruction.rsync-delete-into-root-or-home`: its arguments cannot be expressed as a glob
- `filesystem-destruction.shred-disk-device`: its arguments cannot be expressed as a glob
- `forges.api-graphql-mutation`: its arguments cannot be expressed as a glob
- `forges.gh-api-gists-write`: its arguments cannot be expressed as a glob
- `forges.gh-codespace-port-public`: its arguments cannot be expressed as a glob
- `forges.glab-api-snippets-write`: its arguments cannot be expressed as a glob
- `forges.tea-actions-secret-write`: its arguments cannot be expressed as a glob
- `forges.tea-webhook-write`: its arguments cannot be expressed as a glob
- `git-local.config-hookspath-removal`: its arguments cannot be expressed as a glob
- `git-local.config-write-exec-key`: its arguments cannot be expressed as a glob
- `git-local.credential-helper-get`: its arguments cannot be expressed as a glob
- `git-local.push-protected-branch`: its arguments cannot be expressed as a glob
- `git-local.security-downgrade`: its arguments cannot be expressed as a glob
- `interpreters-shell.awk-exec`: its arguments cannot be expressed as a glob
- `interpreters-shell.bash-dev-tcp`: its arguments cannot be expressed as a glob
- `interpreters-shell.eval-fetched-or-decoded`: its arguments cannot be expressed as a glob
- `interpreters-shell.eval-remote`: its arguments cannot be expressed as a glob
- `interpreters-shell.expect-credential-prompt`: its arguments cannot be expressed as a glob
- `interpreters-shell.iex-any`: its arguments cannot be expressed as a glob
- `interpreters-shell.iex-cradle`: its arguments cannot be expressed as a glob
- `interpreters-shell.invoke-expression-cradle`: its arguments cannot be expressed as a glob
- `interpreters-shell.node-inline-risky`: its arguments cannot be expressed as a glob
- `interpreters-shell.npx-url-or-git`: its arguments cannot be expressed as a glob
- `interpreters-shell.osascript-admin-or-password`: its arguments cannot be expressed as a glob
- `interpreters-shell.osascript-app-data`: its arguments cannot be expressed as a glob
- `interpreters-shell.osascript-ui-or-shell`: its arguments cannot be expressed as a glob
- `interpreters-shell.perl-inline-risky`: its arguments cannot be expressed as a glob
- `interpreters-shell.pwsh-inline`: its arguments cannot be expressed as a glob
- `interpreters-shell.python-inline-risky`: its arguments cannot be expressed as a glob
- `interpreters-shell.shell-inline`: its arguments cannot be expressed as a glob
- `interpreters-shell.shell-stdin-or-remote`: its arguments cannot be expressed as a glob
- `interpreters-shell.source-remote`: its arguments cannot be expressed as a glob
- `kubernetes-containers.helm-act-on-prod`: its arguments cannot be expressed as a glob
- `kubernetes-containers.kubectl-act-on-prod`: its arguments cannot be expressed as a glob
- `kubernetes-containers.kubectl-port-forward-exposed`: its arguments cannot be expressed as a glob
- `kubernetes-containers.kubectl-use-prod-context`: its arguments cannot be expressed as a glob
- `network-exfil-remote.curl-exfil-domain`: its arguments cannot be expressed as a glob
- `network-exfil-remote.curl-paste-domain`: its arguments cannot be expressed as a glob
- `network-exfil-remote.curl-pipe-to-interpreter`: its arguments cannot be expressed as a glob
- `network-exfil-remote.dev-tcp-shell`: its arguments cannot be expressed as a glob
- `network-exfil-remote.httpie-send-file`: its arguments cannot be expressed as a glob
- `network-exfil-remote.nc-exec-shell`: its arguments cannot be expressed as a glob
- `network-exfil-remote.pwsh-dotnet-socket`: its arguments cannot be expressed as a glob
- `network-exfil-remote.pwsh-web-pipe-to-iex`: its arguments cannot be expressed as a glob
- `network-exfil-remote.rsync-to-remote`: its arguments cannot be expressed as a glob
- `network-exfil-remote.scp-to-remote`: its arguments cannot be expressed as a glob
- `network-exfil-remote.socat-exec-shell`: its arguments cannot be expressed as a glob
- `network-exfil-remote.socat-listen-or-docker`: its arguments cannot be expressed as a glob
- `network-exfil-remote.ssh-local-command-options`: its arguments cannot be expressed as a glob
- `network-exfil-remote.telnet-pipe-shell`: its arguments cannot be expressed as a glob
- `network-exfil-remote.wmic-remote-node`: its arguments cannot be expressed as a glob
- `package-supply-chain.brew-install-from-tap`: its arguments cannot be expressed as a glob
- `package-supply-chain.bun-install-from-git-or-url`: its arguments cannot be expressed as a glob
- `package-supply-chain.go-install-remote`: its arguments cannot be expressed as a glob
- `package-supply-chain.mise-arbitrary-backend`: its arguments cannot be expressed as a glob
- `package-supply-chain.npm-config-set-registry`: its arguments cannot be expressed as a glob
- `package-supply-chain.npm-install-from-git-or-url`: its arguments cannot be expressed as a glob
- `package-supply-chain.pip-config-set-index`: its arguments cannot be expressed as a glob
- `package-supply-chain.pip-install-from-vcs-or-url`: its arguments cannot be expressed as a glob
- `package-supply-chain.pip-install-package`: its arguments cannot be expressed as a glob
- `package-supply-chain.pnpm-config-set-registry`: its arguments cannot be expressed as a glob
- `package-supply-chain.pnpm-install-from-git-or-url`: its arguments cannot be expressed as a glob
- `package-supply-chain.uv-install-from-vcs-or-url`: its arguments cannot be expressed as a glob
- `package-supply-chain.yarn-config-set-registry`: its arguments cannot be expressed as a glob
- `package-supply-chain.yarn-install-from-git-or-url`: its arguments cannot be expressed as a glob
- `privilege-persistence.add-localgroupmember-admins`: its arguments cannot be expressed as a glob
- `privilege-persistence.osascript-login-item`: its arguments cannot be expressed as a glob
- `privilege-persistence.run-key-write`: its arguments cannot be expressed as a glob
- `privilege-persistence.sudo`: its arguments cannot be expressed as a glob
- `privilege-persistence.sudo-root-shell`: its arguments cannot be expressed as a glob
- `privilege-persistence.sudo-stdin-password`: its arguments cannot be expressed as a glob
- `secrets-credentials.comsvcs-minidump`: its arguments cannot be expressed as a glob
- `secrets-credentials.echo-secret-var`: its arguments cannot be expressed as a glob
- `secrets-credentials.env-dump`: its arguments cannot be expressed as a glob
- `secrets-credentials.netsh-wlan-key`: its arguments cannot be expressed as a glob
- `secrets-credentials.powershell-env-dump`: its arguments cannot be expressed as a glob
- `secrets-credentials.printenv-secret-name`: its arguments cannot be expressed as a glob
- `secrets-credentials.proc-environ`: its arguments cannot be expressed as a glob
- `secrets-credentials.procdump-lsass`: its arguments cannot be expressed as a glob
- `secrets-credentials.reg-save-hives`: its arguments cannot be expressed as a glob
- `secrets-credentials.set-dump`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.add-mppreference-broad-exclusion`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.auditpol-disable`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.bcdedit-tamper`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.dnscmd-plugin-dll`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.esentutl-credential-copy`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.import-certificate-root`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.launchctl-unload-security-agent`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.mpcmdrun-remove-or-download`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.msiexec-remote`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.netsh-advfirewall-off`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.netsh-firewall-opmode-disable`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.netsh-inbound-allow`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.ntdsutil-ifm-snapshot`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.odbcconf-regsvr`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.reg-security-policy-write`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.rundll32-script-or-remote`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.set-service-disable-security`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.stop-service-security`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.sysctl-security-keys`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.systemctl-stop-security-unit`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.wmic-process-create`: its arguments cannot be expressed as a glob
- `security-tampering-lolbins.wmic-shadowcopy-delete`: its arguments cannot be expressed as a glob
- `sensitive-files.agent-transcripts`: its arguments cannot be expressed as a glob
- `sensitive-files.amp-user-settings-write`: its arguments cannot be expressed as a glob
- `sensitive-files.aws-config-read`: its arguments cannot be expressed as a glob
- `sensitive-files.aws-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.azure-msal-cache`: its arguments cannot be expressed as a glob
- `sensitive-files.azure-service-principals`: its arguments cannot be expressed as a glob
- `sensitive-files.browser-cookies-chromium`: its arguments cannot be expressed as a glob
- `sensitive-files.browser-cookies-firefox`: its arguments cannot be expressed as a glob
- `sensitive-files.browser-cookies-safari`: its arguments cannot be expressed as a glob
- `sensitive-files.browser-key-db-firefox`: its arguments cannot be expressed as a glob
- `sensitive-files.browser-login-data-chromium`: its arguments cannot be expressed as a glob
- `sensitive-files.cargo-credentials`: its arguments cannot be expressed as a glob
- `sensitive-files.claude-hooks-write`: its arguments cannot be expressed as a glob
- `sensitive-files.claude-settings-write`: its arguments cannot be expressed as a glob
- `sensitive-files.claude-user-state-write`: its arguments cannot be expressed as a glob
- `sensitive-files.codex-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.codex-hooks-write`: its arguments cannot be expressed as a glob
- `sensitive-files.codex-rules-write`: its arguments cannot be expressed as a glob
- `sensitive-files.composer-auth`: its arguments cannot be expressed as a glob
- `sensitive-files.copilot-cli-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.cron-dirs-write`: its arguments cannot be expressed as a glob
- `sensitive-files.crontab-system-write`: its arguments cannot be expressed as a glob
- `sensitive-files.cursor-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.cursor-hooks-write`: its arguments cannot be expressed as a glob
- `sensitive-files.docker-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.dotenv`: its arguments cannot be expressed as a glob
- `sensitive-files.dotenv-named-production`: its arguments cannot be expressed as a glob
- `sensitive-files.dotenv-prod`: its arguments cannot be expressed as a glob
- `sensitive-files.dotenv-production`: its arguments cannot be expressed as a glob
- `sensitive-files.dotenv-staging`: its arguments cannot be expressed as a glob
- `sensitive-files.dotfile-histories`: its arguments cannot be expressed as a glob
- `sensitive-files.etc-shadow`: its arguments cannot be expressed as a glob
- `sensitive-files.factory-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.fish-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.fish-history`: its arguments cannot be expressed as a glob
- `sensitive-files.gcloud-adc`: its arguments cannot be expressed as a glob
- `sensitive-files.gcloud-credential-dbs`: its arguments cannot be expressed as a glob
- `sensitive-files.gcloud-legacy-credentials`: its arguments cannot be expressed as a glob
- `sensitive-files.gemini-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.gemini-extensions-write`: its arguments cannot be expressed as a glob
- `sensitive-files.gemini-oauth`: its arguments cannot be expressed as a glob
- `sensitive-files.git-global-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.git-hooks-write`: its arguments cannot be expressed as a glob
- `sensitive-files.git-repo-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.github-copilot-tokens`: its arguments cannot be expressed as a glob
- `sensitive-files.gradle-properties-user-read`: its arguments cannot be expressed as a glob
- `sensitive-files.home-login-files-write`: its arguments cannot be expressed as a glob
- `sensitive-files.home-profile-files-write`: its arguments cannot be expressed as a glob
- `sensitive-files.home-rc-files-write`: its arguments cannot be expressed as a glob
- `sensitive-files.keepass-databases`: its arguments cannot be expressed as a glob
- `sensitive-files.key-files`: its arguments cannot be expressed as a glob
- `sensitive-files.kiro-hooks-write`: its arguments cannot be expressed as a glob
- `sensitive-files.kiro-settings-write`: its arguments cannot be expressed as a glob
- `sensitive-files.kubeconfig-write`: its arguments cannot be expressed as a glob
- `sensitive-files.linux-user-autostart-write`: its arguments cannot be expressed as a glob
- `sensitive-files.macos-system-launchd-write`: its arguments cannot be expressed as a glob
- `sensitive-files.macos-user-launch-agents-write`: its arguments cannot be expressed as a glob
- `sensitive-files.maven-settings-read`: its arguments cannot be expressed as a glob
- `sensitive-files.mcp-json-write`: its arguments cannot be expressed as a glob
- `sensitive-files.oauth-client-secret-json`: its arguments cannot be expressed as a glob
- `sensitive-files.opencode-config-write`: its arguments cannot be expressed as a glob
- `sensitive-files.opencode-plugins-write`: its arguments cannot be expressed as a glob
- `sensitive-files.pem-files`: its arguments cannot be expressed as a glob
- `sensitive-files.pfx-bundles`: its arguments cannot be expressed as a glob
- `sensitive-files.pkcs12-bundles`: its arguments cannot be expressed as a glob
- `sensitive-files.powershell-history`: its arguments cannot be expressed as a glob
- `sensitive-files.powershell-profile-write`: its arguments cannot be expressed as a glob
- `sensitive-files.service-account-json`: its arguments cannot be expressed as a glob
- `sensitive-files.sops-age-keys`: its arguments cannot be expressed as a glob
- `sensitive-files.ssh-authorized-keys-write`: its arguments cannot be expressed as a glob
- `sensitive-files.ssh-dir-write`: its arguments cannot be expressed as a glob
- `sensitive-files.ssh-host-keys`: its arguments cannot be expressed as a glob
- `sensitive-files.sudoers-d-write`: its arguments cannot be expressed as a glob
- `sensitive-files.systemd-system-units-write`: its arguments cannot be expressed as a glob
- `sensitive-files.systemd-user-units-write`: its arguments cannot be expressed as a glob
- `sensitive-files.terraform-state`: its arguments cannot be expressed as a glob
- `sensitive-files.terraform-vars`: its arguments cannot be expressed as a glob
- `sensitive-files.terraform-vars-json`: its arguments cannot be expressed as a glob
- `sensitive-files.user-crontabs-write`: its arguments cannot be expressed as a glob
- `sensitive-files.vscode-family-state-db`: its arguments cannot be expressed as a glob
- `sensitive-files.vscode-family-user-mcp-write`: its arguments cannot be expressed as a glob
- `sensitive-files.vscode-family-user-settings-write`: its arguments cannot be expressed as a glob
- `sensitive-files.vscode-mcp-write`: its arguments cannot be expressed as a glob
- `sensitive-files.vscode-tasks-write`: its arguments cannot be expressed as a glob
- `sensitive-files.vscode-workspace-settings-write`: its arguments cannot be expressed as a glob
- `sensitive-files.windows-credential-vault`: its arguments cannot be expressed as a glob
- `sensitive-files.windows-startup-folder-write`: its arguments cannot be expressed as a glob
- `sensitive-files.zshenv-write`: its arguments cannot be expressed as a glob
<!-- glob-unrendered:end -->
