"""Renderer registry.

A renderer is a module exposing render(tier, rules, controls) -> {relative path: file content}.
Paths are relative to <harness>/<tier>/. Register a new harness by adding it below.
"""

from harnesses import claude_code, codex, cursor, factory_droid, gemini_cli, github_copilot, grok_build, kiro, opencode

RENDERERS = {
    "github-copilot": github_copilot,
    "claude-code": claude_code,
    "codex": codex,
    "kiro": kiro,
    "factory-droid": factory_droid,
    "opencode": opencode,
    "cursor": cursor,
    "gemini-cli": gemini_cli,
    "grok-build": grok_build,
}
