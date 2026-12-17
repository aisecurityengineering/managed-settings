"""OpenCode (V2): one system opencode.jsonc per tier, deny rules doubled into enforced policies."""

import json
import re

from common import (
    UNRENDERED, arg_globs, budgeted, commands, control_values, glob_forms, exe_variants, is_cmdlet, needs_argument, runs_on_windows,
    select, set_path,
)

HARNESS = "opencode"
SCHEMA = "https://opencode.ai/config.json"
FILE = "opencode.jsonc"

# Outside the project a file resource is the absolute path; these are the home directories per OS:
# https://opencode.ai/docs/permissions/
HOMES = ("/Users/*", "/home/*", "/root", "?:/Users/*")

# OpenCode has no model reviewer, so "no-classifier" rules are kept.
CLASSIFIER = False


def render(tier, rules, controls):
    """Build opencode.jsonc for one tier."""
    found = {"ask": set(), "deny": set()}
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            # Rules match the URL as written, re-checked on every redirect: https://opencode.ai/docs/permissions/
            found[decision].update(("webfetch", f"http*://{h}{match['domain']}*") for h in ("", "*."))
        elif "access" in match:
            found[decision].update(file_entries(rule, decision))
        else:
            patterns = shell_patterns(rule, decision)
            if patterns is None and "glob_unrendered" not in rule:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            found[decision].update(("shell", p) for p in budgeted(HARNESS, tier, rule, patterns or set()) or [])
    found["ask"] -= found["deny"]

    # Permissions are last-match-wins, so every ask goes before every deny:
    # https://opencode.ai/docs/permissions/
    values = control_values(controls, HARNESS, tier)
    # A broad control ask (edits outside the project) goes first, or it would downgrade a later-matching
    # command deny on the same path to a prompt.
    broad_asks = [p for p in values.get("permissions", []) if p["effect"] == "ask"]
    if broad_asks:
        values["permissions"] = [p for p in values["permissions"] if p not in broad_asks]
    permissions = broad_asks + [entry(a, r, e) for e in ("ask", "deny") for a, r in sorted(found[e])]
    # Only a managed tool.use policy cannot be undone by a project file, saved approval or --auto:
    # https://opencode.ai/docs/policies/
    policies = [entry("tool.use", f"{a}:{r}", "deny") for a, r in sorted(found["deny"])]
    doc = {"$schema": SCHEMA, "permissions": permissions, "policies": policies}
    for path, value in values.items():
        set_path(doc, path, value)
    return {FILE: dump(doc)}


def entry(action, resource, effect):
    return {"action": action, "resource": resource, "effect": effect}


def shell_patterns(rule, decision):
    """Shell wildcard patterns for a command rule, or None if its args cannot be globbed.

    OpenCode wildcards have no escape, so a literal "*" becomes "?" (any one character).
    """
    # "X *" also matches bare "X": https://opencode.ai/docs/permissions/
    forms = glob_forms(rule)
    if forms is not None:
        # A whole-command form is matched against the rule's regex without its command words.
        return {form_argument_required(rule, f).replace("\\*", "?") for f in forms}
    globs = arg_globs(rule, bare_trailing_star=True)
    if globs is None:
        return None
    # ".exe" is not stripped before matching (Windows matching is case-insensitive):
    # https://opencode.ai/docs/permissions/
    windows_exe = decision == "deny" and runs_on_windows(rule)
    out = set()
    for cmd in commands(rule):
        for spelling in exe_variants(cmd) if windows_exe and not is_cmdlet(cmd) else [cmd]:
            for g in globs:
                out.add((f"{spelling} {argument_required(rule, g)}" if g else spelling).replace("\\*", "?"))
    return out


def argument_required(rule, glob):
    """Turn a trailing " *" into " ?*" (at least one character) when the rule's args_regex rejects the bare stem.

    OpenCode lets "X *" also match bare "X": https://opencode.ai/docs/permissions/
    """
    return glob[:-2] + " ?*" if needs_argument(rule, glob) else glob


def form_argument_required(rule, form):
    """argument_required for a whole-command glob_form, tested on the text after its command spelling."""
    for cmd in commands(rule):
        if form.startswith(cmd + " "):
            return cmd + " " + argument_required(rule, form[len(cmd) + 1:])
    return form


def file_entries(rule, decision):
    """read / edit (and, for denied credential directories, external_directory) entries for a path rule."""
    match = rule["match"]
    actions = {"read": ["read"], "write": ["edit"], "readwrite": ["read", "edit"]}[match["access"]]
    out = set()
    for path in match.get("path_any") or [match["path"]]:
        resources = path_patterns(path)
        out.update((a, r) for a in actions for r in resources)
        # The grep tool and the shell's cwd check external_directory, not read rules:
        # https://opencode.ai/docs/permissions/
        if decision == "deny" and "read" in actions and path.startswith("~/") and path.endswith("/**"):
            out.update(("external_directory", r[:-2]) for r in resources)
            out.update(("external_directory", r) for r in resources)
    return out


def path_patterns(path):
    """Rewrite a canonical path into OpenCode file resources.

    Inside the project a resource is relative ("apps/.env"), outside it is absolute with "/", "*" spans
    "/", and home paths are written out absolute for each OS home root: https://opencode.ai/docs/permissions/
    """
    path = path.replace("**", "*")
    if path.startswith("~/"):
        rest = path[2:]
        # A home dot-directory ("~/.ssh/x" -> "*.ssh/x") also catches the home-as-project form ".ssh/x".
        if rest.startswith(".") and "/" in rest.split("*")[0]:
            return ["*" + rest]
        return [f"{home}/{rest}" for home in HOMES]
    if path.startswith("*/"):
        rest = path[2:]
        return [rest] if rest.startswith("*") else [rest, path]
    return [path]


def dump(doc):
    """JSON with one permission or policy statement per line, for readable diffs."""
    lines = []
    for key, value in doc.items():
        if isinstance(value, list):
            body = ",\n".join("    " + json.dumps(v, separators=(", ", ": ")) for v in value)
            lines.append(f"  {json.dumps(key)}: [\n{body}\n  ]")
        else:
            lines.append(f"  {json.dumps(key)}: {json.dumps(value, separators=(', ', ': '))}")
    return "{\n" + ",\n".join(lines) + "\n}\n"
