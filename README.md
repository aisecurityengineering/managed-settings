# Managed Settings

<p>Maintained by <a href="https://aisecurityengineering.org/"><img src="assets/aisecurityengineering-logo.svg" alt="AI Security Engineering logo" height="20" align="absmiddle"></a>&nbsp;<a href="https://aisecurityengineering.org/">AI Security Engineering</a> and the community.</p>

<p>Powered by <a href="https://vero.security"><img src="assets/vero-logo.svg" alt="Vero logo" height="20" align="absmiddle"></a>&nbsp;<a href="https://vero.security">Vero Security</a></p>


# What is this?

A collection of ready-made security settings for AI coding agents such as Claude Code, Codex, Copilot and Gemini CLI.  
Security settings are divided into tiers, allowing you to choose between `lenient`, `balanced` and `strict` security and privacy configurations for your organization.
Choose the appropriate file for the harnesses used in your organization and deploy org-wide, preventing agents from reading secrets, wiping disks and running risky commands without asking.

This is for the person who was asked to secure AI use in their organization.  
You do not need to know each agent inside out in order to use this repo, and every file only tightens the vendor's defaults - nothing here turns a protection off.

These settings are a speed bump, not a wall. They catch commands by how they are typed, so a determined agent or
attacker can find a way around them. They do stop most accidents and simple prompt injection (instructions hidden in
a file or web page the agent reads).

## Quick start

1. Open the folder for your agent in the table below.
2. Pick a tier. If you are not sure, pick balanced.
3. Copy that tier's file to the location the agent's README gives you, or push it with your device management (MDM) tool.

## Choosing a tier

Lenient blocks only the serious things: reading secrets, destroying data and turning off security tools. It asks
before a handful of high-risk actions. Your developers should **not** notice it in day-to-day work.

Balanced is the right choice for most teams. It asks before many more risky commands and, on every agent except
Codex, blocks sites that are often used for data exfiltration. It leaves the network alone: a sandbox that would make developers approve new hosts stays
off, so commands and web fetches work as they do by default.

Strict is for teams that accept friction. It turns on the agent's sandbox where the file can (Kiro's sandbox is
turned on in its admin console, and OpenCode has none), only allows the MCP servers (add-ons that give an agent extra
tools) and plugins you approve, and asks before any inline code such as `python -c` runs. Claude Code sends every
shell command to its auto-mode classifier instead of asking on inline code. On
Claude Code and Factory Droid the sandbox also gates the network, so developers approve each new host when asked, or
you add the hosts they need to the sandbox's allowed domains yourself. On Gemini CLI, a command that needs the
network asks once per run. We do not ship a domain
allowlist. Expect more prompts.

Each tier is at least as strict as the one before it.

## Supported agents

| Agent | Enforced (users cannot override) | Folder |
|---|---|---|
| Claude Code (also covers Claude Code in Claude Desktop) | yes | [claude-code](claude-code/) |
| Codex | yes | [codex](codex/) |
| Gemini CLI | yes | [gemini-cli](gemini-cli/) |
| GitHub Copilot | yes | [github-copilot](github-copilot/) |
| Kiro | yes | [kiro](kiro/) |
| Factory Droid | yes | [factory-droid](factory-droid/) |
| OpenCode | blocks only; users can skip the asks | [opencode](opencode/) |
| Grok Build (includes the former Cursor IDE) | yes on macOS and Linux | [grok-build](grok-build/) |
| Cursor CLI | no, user-level files only | [cursor](cursor/) |

Amp and Devin are not included. [BREAKDOWN.md](BREAKDOWN.md#agents-not-included) explains why.

## What it does not cover

The rules match the command as typed. A full path (`/bin/rm`), a wrapper such as `sudo` or `env`, a `sh -c` string
or a script the agent writes first can get past them. A few tools with no harmless everyday use, such as `sudo` and
`shred`, ask every time. Factory Droid is the exception for `sudo`: it checks the command after it instead. [BREAKDOWN.md](BREAKDOWN.md) has the full list, plus a table of what each tier does with
each kind of command.

## Community

This is a best-effort project across many fast-moving tools. It will miss things, and some details will go out of
date. If you spot a gap or a mistake, please open an issue or a pull request.

## For maintainers

The files are programmatically generated. See [build/README.md](build/README.md).

## License

PolyForm Internal Use 1.0.0. See [LICENSE](LICENSE).

In plain words: any organization can use and adapt these files to secure its own machines and developers. You may
not sell them, redistribute them, or package them into a product or service. If you want to use them in something
you offer to others, contact [Vero](https://vero.security).
