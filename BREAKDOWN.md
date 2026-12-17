# Managed Settings: technical breakdown

This page is for readers who want the detail behind the tiers. For setup, see [README.md](README.md). Each agent
folder has its own BREAKDOWN.md with the exact settings, rule counts and limitations for that agent.

## What a tier writes

Every file only ever tightens a vendor default. A key is left out when it would only restate the default.

A setting other than a command rule is written only when it has a security effect: it gates execution, file access,
network access or exfiltration, privilege, approval bypass, untrusted plugins or MCP servers, or credential exposure.
Privacy settings are written only when they stop vendor training on your data or transcript sharing beyond normal
inference. Housekeeping (cleanup periods, history size), ordinary telemetry and feature toggles (memory, remote
control, deep links, voice) are never set.

Lenient and balanced must not make an agent feel broken. Strict adds friction only for real security. Tiers only
get stricter: every tier is at least as strict as the one before it, and the build fails otherwise.

| Tier | For | What it does |
|---|---|---|
| lenient | Light touch | Catches only serious things: secrets, irreversible destruction, security tampering, and an ask on the headline risks (IAM grants, making things public, publishing, fetch-and-run, persistence, elevation, production targets). |
| balanced | Most orgs | Adds the long tail of risky commands as asks and a small exfiltration domain denylist. Leaves the network at the vendor default: no sandbox that gates network hosts. |
| strict | Orgs that accept friction | OS sandbox on where the file can turn it on (on Claude Code and Factory Droid new network hosts need approval or your own allowlist; on Gemini CLI a command that needs the network asks once per run). Codex runs its sandbox at the vendor default in every tier, and strict keeps approved commands offline unless the user picks the managed network profile; Kiro's sandbox is set in its admin console; OpenCode has none. Also managed-only MCP and plugins, a workspace boundary for file reads on Claude Code, Cursor and OpenCode, and an ask on every inline interpreter (`python -c`, `node -e`, `bash -c`; Factory Droid checks the command inside `bash -c` instead). |

## Commands by category

D = deny, A = ask, - = no rule. "Some" means only the headline rules of the category.

| Category | lenient | balanced | strict |
|---|---|---|---|
| Secret files (`~/.ssh/**`, cloud credentials, tokens) and secret prints | D | D | D |
| Security tampering (AV, EDR, audit logs, firewall off) | D | D | D |
| Filesystem destruction (`rm -rf /`, disk wipes, `mkfs`) | D | D | D |
| Fetch-and-run (`curl \| sh`, download cradles, encoded PowerShell) | D/A | D/A | D/A |
| Rare irreversible cloud and infra deletes (repo delete, KMS key deletion, `terraform destroy`, `s3 rb`) | A | A | A |
| IAM grants, public exposure, long-lived keys, publishing, persistence, elevation | A | A | A |
| Cloud and Kubernetes long tail (`kubectl exec`, temporary credential prints, remote shells) | - | A | A |
| Forges (repo delete or visibility, branch protection, tokens) | some A | A | A |
| Local git (force push, history rewrite, hook changes) | some | A | A |
| Databases (drop, truncate, destructive migrations) | some | A | A |
| Package publishing and installs from untrusted sources | some A | A | A |
| Agent self-modification (editing its own settings, hooks, MCP config) | D/A | D/A | D/A |
| Exfiltration domains (paste and request-bin services) | - | D | D |
| Inline code with risky keywords (`python -c "...socket..."`) | - | A | A |
| Any inline code (`python -c`, `node -e`, `bash -c`) | - | - | A |

Codex cannot deny secret files or domains: it writes no file rules (strict only hides a few credential stores from
its sandbox) and no exfiltration domain list. See [codex/BREAKDOWN.md](codex/BREAKDOWN.md#limitations).

Each agent's BREAKDOWN.md has the exact per-family rule counts for its files.

Rules never ask on a whole CLI, with deliberate exceptions: elevation tools (`sudo`, `su`, `doas`, `runas`, `at`,
`systemd-run`) and rarely used tools with no harmless everyday use (`trufflehog`, `gitleaks`, `pass`, `shred`,
`telnet`, `sftp`, `dropdb`), which ask on every call in every tier. Factory Droid has no `sudo` rule: it strips
`sudo` and checks the command after it.

Inline-code detection is keyword based and deliberately small: a regex where the agent supports one, a mid-pattern
glob where it only has globs, and nothing on agents that match prefixes only. Claude Code writes no inline-code rules
in any tier: strict sends every shell command to its auto-mode classifier instead, and lenient and balanced have no
substitute.

## Not covered by design

Rules are written for the plain command, plus `.exe` where an agent needs it. They do not try to catch:

- absolute or relative paths (`/bin/rm`, `./rm`);
- wrappers (`sudo`, `env`, `nohup`, `VAR=x cmd`);
- casing variants;
- `sh -c` and `eval` strings, and encoded commands (outside the explicit inline and encoded-PowerShell rules);
- environment-variable forms of a setting;
- global options placed before a subcommand, where the agent has no regex.

Where an agent catches some of these natively, that coverage is free.

## Agents not included

- Amp: plugins only, with no native command, file or domain rules.
- Devin: configured in its web console only.
- Claude Desktop: covered through Claude Code's managed settings.
- Other agents without an org-deployable settings file.
