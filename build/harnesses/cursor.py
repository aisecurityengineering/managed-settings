"""Cursor (IDE and CLI): cli-config.json, sandbox.json and policy.json per tier.

Every file is user-level. Only the CLI's permissions.deny can block a tool call, so only deny rules
are rendered; ask rules have no Cursor equivalent and are left out.
"""

import json
import re

from common import (
    MAX_PATTERNS_PER_RULE, POWERSHELL_ALIASES, UNRENDERED, arg_globs, budgeted, commands, control_values, glob_forms, exe_variants, is_cmdlet, runs_on_windows,
    select, set_path,
)

HARNESS = "cursor"
# Auto-review sends commands to a classifier, but strict switches the CLI to Allowlist mode, so
# "no-classifier" rules are kept: https://cursor.com/docs/agent/security/run-modes
CLASSIFIER = False

# cmd.exe built-ins have no .exe file to match.
CMD_BUILTINS = {"del", "erase", "rd", "rmdir", "copy", "start"}

# Programs that run another command after their own options, so a glob derived from their options
# is anchored right after the program: a leading "*" would also hit the inner command's arguments
# ("sudo pacman -S git").
COMMAND_WRAPPERS = {"sudo", "doas"}

# A bare word in an argument glob, not part of a flag, a path or a variable.
_WORD = re.compile(r"(?<![\w$:\\/-])[a-z]{2,}(?![\w-])")


def render(tier, rules, controls):
    """Build cli-config.json, sandbox.json (when it has content) and policy.json for one tier."""
    deny, hosts = set(), set()
    # The CLI has allow and deny only; an unlisted command prompts, runs sandboxed or goes to the
    # classifier: observed in Cursor CLI 2026.11.22.
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        if decision != "deny":
            continue
        match = rule["match"]
        if "domain" in match:
            hosts.update({match["domain"], "*." + match["domain"]})
        elif "access" in match:
            deny.update(path_rules(rule))
        else:
            if "glob_unrendered" in rule:
                budgeted(HARNESS, tier, rule, [])
                continue
            shell = shell_patterns(rule)
            if not shell:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            shell = {drop_trailing_backslash(p) for p in shell}
            deny.update(f"Shell({p})" for p in budgeted(HARNESS, tier, rule, shell) or [])
    # "*.example.com" matches subdomains, "example.com" that exact host:
    # observed in Cursor CLI 2026.11.22
    deny.update(f"WebFetch({h})" for h in hosts)

    # version, editor.vimMode and both permission lists are required fields:
    # observed in Cursor CLI 2026.11.22
    cli = {"version": 1, "editor": {"vimMode": False}, "permissions": {"allow": [], "deny": sorted(deny)}}
    sandbox = {"networkPolicy": {"deny": sorted(hosts)}} if hosts else {}
    policy = {}
    for name, doc in (("cli-config.json", cli), ("sandbox.json", sandbox), ("policy.json", policy)):
        for path, value in control_values(controls, HARNESS, tier, file=name).items():
            set_path(doc, path, value)
    cli["permissions"]["deny"] = sorted(set(cli["permissions"]["deny"]))
    files = {"cli-config.json": cli, "sandbox.json": sandbox, "policy.json": policy}
    return {name: json.dumps(doc, indent=2) + "\n" for name, doc in files.items() if doc}


def shell_patterns(rule):
    """Shell(...) bodies for a command rule, or None when its arguments cannot be globbed."""
    forms = glob_forms(rule)
    if forms is not None:
        return {p for f in forms if "\\*" not in f for p in cover(f)} or None
    globs = arg_globs(rule, bare_trailing_star=True)
    if globs is None:
        return None
    # "*" is the only wildcard and has no escape, and "X" always matches "X <args>" too, so a glob
    # needing a literal star or the bare command alone would widen; drop it:
    # observed in Cursor CLI 2026.11.22
    globs = [g for g in globs if g and "\\*" not in g]
    if {c.split()[0] for c in commands(rule)} & COMMAND_WRAPPERS:
        globs = list(dict.fromkeys(g.lstrip("* ") or g for g in globs))
    if not globs:
        return None
    out = set()
    for cmd in commands(rule):
        program, _, rest = cmd.partition(" ")
        spellings = [cmd]
        if is_cmdlet(cmd):
            # PowerShell aliases are not resolved before matching:
            # https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_aliases
            spellings += [f"{a} {rest}".rstrip() for a, c in POWERSHELL_ALIASES.items() if c == program]
        elif rule["platforms"] == ["windows"] and program not in CMD_BUILTINS | set(POWERSHELL_ALIASES):
            # Matching is case-sensitive text with no .exe folding: observed in Cursor CLI 2026.11.22.
            spellings = exe_variants(cmd)
        for spelling in spellings:
            for glob in globs:
                out.update(cover(spelling if glob == "*" else f"{spelling} {glob}"))
        for spelling in spellings:
            for glob in case_variants(rule, globs):
                if len(out) >= MAX_PATTERNS_PER_RULE:
                    break
                out.update(cover(f"{spelling} {glob}"))
    return out


def case_variants(rule, globs):
    """Capitalized and upper-case spellings of a (?i) args_regex rule's bare argument words.

    The canonical regex ignores case but Cursor globs are case-sensitive, so "setenforce Permissive"
    (the man-page spelling) would slip past "setenforce permissive": observed in Cursor CLI 2026.11.22.
    Hand-written globs are taken as already spelled. The plainest
    globs come first, since the caller stops adding them at MAX_PATTERNS_PER_RULE.
    """
    match = rule["match"]
    if "globs" in match or not match.get("args_regex", "").startswith("(?i)"):
        return []
    variants = []
    for glob in sorted(globs, key=lambda g: (g.startswith("*"), g.count("*"), len(g), g)):
        for fold in (str.capitalize, str.upper):
            variant = _WORD.sub(lambda m: fold(m[0]), glob)
            if variant not in globs and variant not in variants:
                variants.append(variant)
    return variants


def drop_trailing_backslash(pattern):
    """Cursor's tree-sitter parse drops a trailing backslash, so "C:\\" arrives as "C:"."""
    return pattern[:-1] if pattern.endswith("\\") and not pattern.endswith("\\\\") else pattern


def cover(pattern):
    """Spell one glob so it also matches trailing arguments.

    A pattern without "*" matches itself and itself followed by arguments; one with "*" is anchored
    at both ends: observed in Cursor CLI 2026.11.22.
    """
    if pattern.endswith(" *") and "*" not in pattern[:-2]:
        return [pattern[:-2]]
    if "*" in pattern and not pattern.endswith("*"):
        return [pattern, pattern + " *"]
    return [pattern]


def path_rules(rule):
    """Read(...) / Write(...) deny entries for a path rule, in POSIX and Windows forms."""
    match = rule["match"]
    tools = {"read": ["Read"], "write": ["Write"], "readwrite": ["Read", "Write"]}[match["access"]]
    posix = rule["platforms"] != ["windows"]
    patterns = set()
    for path in match.get("path_any") or [match["path"]]:
        if re.match(r"^[A-Za-z]:/", path):
            patterns.add(path.replace("/", "\\"))
            continue
        if posix:
            # Relative patterns are compared with absolute paths, so they need a leading "*/":
            # observed in Cursor CLI 2026.11.22
            patterns.add(path if path[0] in "/~*" else "*/" + path)
            # Write rules match the resolved path, and macOS resolves /etc, /var and /tmp under /private:
            # observed in Cursor CLI 2026.11.22
            if re.match(r"^/(etc|var|tmp)/", path):
                patterns.add("/private" + path)
        if runs_on_windows(rule) and not path.startswith("/"):
            # Windows paths are matched with backslashes; only a leading "~" is expanded:
            # observed in Cursor CLI 2026.11.22
            tail = re.sub(r"^(~|\*\*)/", "", path)
            patterns.add("*\\" + tail.replace("/", "\\"))
    return {f"{tool}({p})" for p in patterns for tool in tools}
