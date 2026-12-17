"""Claude Code: one managed-settings.json per tier."""

import json
import re

from common import (
    POSIX_ONLY, POWERSHELL_ALIASES, UNRENDERED, arg_globs, budgeted, commands, control_values, glob_forms, is_cmdlet,
    runs_on_windows, select, set_path,
)

HARNESS = "claude-code"
SCHEMA = "https://json.schemastore.org/claude-code-settings.json"
# Auto mode reviews commands with a classifier, so rules scoped "no-classifier" are left out:
# https://code.claude.com/docs/en/permission-modes
CLASSIFIER = True


def render(tier, rules, controls):
    """Build managed-settings.json for one tier."""
    lists = {"ask": set(), "deny": set()}
    denied_domains = set()
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            # Apex and subdomains need separate rules: https://code.claude.com/docs/en/permissions#webfetch
            hosts = [match["domain"], "*." + match["domain"]]
            lists[decision].update(f"WebFetch(domain:{h})" for h in hosts)
            if decision == "deny":
                denied_domains.update(hosts)
        elif "access" in match:
            lists[decision].update(file_rules(rule))
        else:
            specifiers = command_specifiers(rule)
            if specifiers is None:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            lists[decision].update(budgeted(HARNESS, tier, rule, specifiers) or [])

    doc = {"$schema": SCHEMA, "permissions": {k: sorted(v) for k, v in lists.items() if v}}
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(doc, path, value)
    # WebFetch runs outside the sandbox, so shell commands get the list through the sandbox, in the tiers
    # that turn it on (controls.yaml C-08): https://code.claude.com/docs/en/sandboxing
    if denied_domains and doc.get("sandbox", {}).get("enabled"):
        set_path(doc, "sandbox.network.deniedDomains", sorted(denied_domains))
    # Deny, then ask, then allow, first match wins, so order is free; sort for stable diffs:
    # https://code.claude.com/docs/en/permissions#manage-permissions
    for key in ("ask", "deny"):
        if key in doc["permissions"]:
            doc["permissions"][key] = sorted(set(doc["permissions"][key]))
    return {"managed-settings.json": json.dumps(doc, indent=2, sort_keys=True) + "\n"}


def command_specifiers(rule):
    """Bash(...) and PowerShell(...) rules for a command rule, or None if its args cannot be globbed.

    No .exe, absolute-path or wrapper variants: Claude Code strips those before matching.
    """
    patterns = glob_forms(rule)
    if patterns is None:
        # Where the bare command must not match, "X 0" is kept beside "X 0 *", which claude_glob
        # then turns into "X 0 **".
        bare = needs_bare(rule)
        globs = arg_globs(rule, bare_trailing_star=bare)
        if globs is None:
            return None
        patterns = [f"{cmd} {g}" if g else cmd for cmd in commands(rule) for g in globs]
    else:
        bare = True
    patterns = merge_bare([claude_glob(p, bare) for p in patterns])
    windows_only = rule["platforms"] == ["windows"]
    out = set()
    # PowerShell rules match case-insensitively, so case variants collapse to one:
    # https://code.claude.com/docs/en/permissions#powershell
    powershell = {}
    for pattern in patterns:
        program, _, args = pattern.partition(" ")
        # Claude Code canonicalizes these aliases to the cmdlet before matching, so one cmdlet rule
        # covers them all: https://code.claude.com/docs/en/permissions#powershell
        alias = POWERSHELL_ALIASES.get(program.lower())
        if not (is_cmdlet(pattern) or (windows_only and alias)):
            out.add(f"Bash({pattern})")
        if powershell_twin(rule, program):
            form = f"{alias or program} {args}".rstrip()
            powershell.setdefault(form.lower(), f"PowerShell({form})")
    return out | set(powershell.values())


def needs_bare(rule):
    """False when the rule's args_regex cannot match an empty argument string, so the bare command is safe."""
    regex = rule["match"].get("args_regex")
    return regex is None or re.search(regex, "") is not None


def merge_bare(patterns):
    """Fold a bare "X" and its "X **" into one "X *", which matches both and nothing more.

    A trailing " *" matches the bare command too, and enforces a word boundary:
    https://code.claude.com/docs/en/permissions#wildcard-patterns
    """
    present = set(patterns)
    out = {}
    for p in patterns:
        if p.endswith(" **") and p[:-3] in present:
            out[p[:-1]] = None
        elif p + " **" not in present:
            out[p] = None
    return list(out)


def claude_glob(pattern, bare):
    """Rewrite a canonical glob into Claude Code's wildcard syntax.

    Claude Code has no single-character wildcard, so "?" (not "\\?") becomes "*". A rule ending ":*"
    is the legacy word-prefix form, checked before wildcards, so ":*" there becomes ":**". A
    pattern whose only "*" is a trailing " *" also matches the bare command; with bare=False it
    becomes " **", which does not: https://code.claude.com/docs/en/permissions#wildcard-patterns
    """
    pattern = re.sub(r"(?<!\\)\?", "*", pattern)
    if pattern.endswith(":*"):
        pattern += "*"
    if not bare and pattern.endswith(" *") and pattern.count("*") == 1:
        pattern += "*"
    return pattern


def powershell_twin(rule, program):
    """True when a pattern also needs a PowerShell(...) form: a cmdlet, or a Windows-reaching program.

    POSIX-only programs get none, and an alias maps onto its cmdlet, which Claude Code matches
    after canonicalizing the alias, so it adds no separate rule.
    """
    # The PowerShell tool has its own rules; Bash rules do not cover it:
    # https://code.claude.com/docs/en/tools-reference#bash-deny-rules-also-turn-off-the-powershell-tool
    return is_cmdlet(program) or (runs_on_windows(rule) and program not in POSIX_ONLY)


def file_rules(rule):
    """Read(...) / Edit(...) rules for a path rule."""
    match = rule["match"]
    tools = {"read": ["Read"], "write": ["Edit"], "readwrite": ["Read", "Edit"]}[match["access"]]
    # A Read rule also blocks Edit and Write but not NotebookEdit, so writes get an Edit rule:
    # https://code.claude.com/docs/en/permissions#what-read-and-edit-rules-cover
    return {f"{tool}({anchor(p)})" for p in match.get("path_any") or [match["path"]] for tool in tools}


def anchor(path):
    """Rewrite a canonical path into Claude Code's anchors.

    "//" is absolute and "/" is relative to the settings file; Windows paths are matched in POSIX
    form (C:/x -> /c/x): https://code.claude.com/docs/en/permissions#how-path-patterns-match
    """
    drive = re.match(r"^([A-Za-z]):/(.*)$", path)
    if drive:
        return f"//{drive[1].lower()}/{drive[2]}"
    if path.startswith("~/"):
        return path
    return "/" + path if path.startswith("/") else "//" + path
