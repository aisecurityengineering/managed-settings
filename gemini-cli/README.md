# Gemini CLI

These files lock down Google's Gemini CLI. Each tier is a system `settings.json` plus a `policies/` folder of admin
rules. The admin rules outrank anything a user or project sets, even in YOLO mode, which otherwise approves everything.

## Pick a tier

- [lenient](lenient/): blocks only the serious things. Your developers should not notice it.
- [balanced](balanced/): the one most teams should use. More commands ask first, and the browser agent gets tighter
  limits.
- [strict](strict/): for teams that accept some friction. Adds the tool sandbox, so commands need approval to reach
  the network, and turns off MCP, extensions and the browser agent until you allow your own.

The [main README](../README.md#choosing-a-tier) explains the tiers in more detail.

## Install

Copy the tier's `settings.json` and its `policies/` folder, unchanged, to:

- macOS: `/Library/Application Support/GeminiCli/`
- Linux: `/etc/gemini-cli/`
- Windows: `C:\ProgramData\gemini-cli\`

The folder must be owned by an administrator and not writable by users. Otherwise Gemini CLI skips it with only a
warning. See Google's [enterprise settings](https://geminicli.com/docs/cli/enterprise/) page.

## What your developers will notice

- Reading secrets, wiping disks and turning off security tools are blocked.
- Downloading and running a script in one step, publishing, making things public and granting cloud permissions
  ask first.
- In balanced, project `.env` files are ignored and known exfiltration sites are blocked.
- In strict, all inline code (`python -c` and similar) asks first.
- Lenient and balanced leave the tool sandbox off, so commands reach the network as they do by default.
- In strict, shell commands run in the tool sandbox with no network. A command that needs it (`npm install`,
  `git fetch`, `curl`) brings up a Sandbox Expansion Request, and runs with network once approved, for that run
  only. Headless runs cannot approve it, so those commands fail there. On Linux, the sandbox needs `bwrap`; without
  it every shell command fails.
- In strict, secret-looking environment variables are stripped from commands. Git over SSH and cloud CLIs fail
  until you allow the variables they need. Behind TLS inspection or a proxy that needs a password, commands such as
  `npm` and `curl` may fail, because Gemini CLI also strips `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and proxy URLs
  with credentials, even when allowed.
- In headless runs, with no one there to answer (`gemini -p`), anything that would ask is blocked instead.

## Settings to add yourself

To require a sign-in method, add this to the tier's `settings.json`:

```json
{ "security": { "auth": { "enforcedType": "oauth-personal" } } }
```

On strict, you also need to allow your own MCP servers and extensions. The snippets are in the breakdown.

## Want the details?

[BREAKDOWN.md](BREAKDOWN.md) shows what each tier sets, how many command rules it has and the known limitations.

Powered by [Vero](https://vero.security).
