"""Kiro (IDE and CLI): one managed-settings.json per tier."""

import json
import re

from common import (
    MAX_PATTERNS_PER_RULE, RENDERED, UNRENDERED, arg_globs, budgeted, commands, control_values, glob_forms, exe_variants, is_cmdlet,
    needs_argument, runs_on_windows, select, set_path,
)
from harnesses.claude_code import POWERSHELL_ALIASES

HARNESS = "kiro"
# Kiro has no auto-mode classifier, so "no-classifier" rules are kept.
CLASSIFIER = False
CHUNK = 100

# npm-style shims resolve to .cmd/.ps1, so they need no .exe spelling.
SHIMS = {"npm", "npx", "pnpm", "yarn", "az", "gcloud", "firebase", "vercel", "netlify", "claude", "gemini", "codex",
         "copilot", "droid", "opencode"}

# Redirections and pipeline operators never reach a pattern: Kiro matches each subcommand on its own,
# without its redirections: https://kiro.dev/docs/permissions#shell-command-parsing
DEAD = re.compile(r"[|<>;&]")


def render(tier, rules, controls):
    """Build managed-settings.json for one tier."""
    patterns = {(cap, eff): set() for cap in ("shell", "fs_read", "fs_write", "web_fetch") for eff in ("deny", "ask")}
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            # web_fetch matches the hostname; list bare and wildcard:
            # https://kiro.dev/docs/enterprise/enterprise-management/kgl-examples
            patterns["web_fetch", decision].update({match["domain"].lower(), "*." + match["domain"].lower()})
        elif "access" in match:
            caps = {"read": ["fs_read"], "write": ["fs_write"], "readwrite": ["fs_read", "fs_write"]}[match["access"]]
            for cap in caps:
                patterns[cap, decision].update(fs_pattern(p) for p in match.get("path_any") or [match["path"]])
        else:
            shell = shell_patterns(rule)
            if not shell:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            shell = budgeted(HARNESS, tier, rule, shell)
            if not shell:
                continue
            patterns["shell", decision].update(shell)
        RENDERED[HARNESS, tier][rule["id"]] = decision

    # Deny beats ask, so a pattern already denied need not also ask.
    for cap in ("shell", "fs_read", "fs_write", "web_fetch"):
        patterns[cap, "ask"] -= patterns[cap, "deny"]

    # Keep a rule at 100 patterns or fewer:
    # https://kiro.dev/docs/enterprise/enterprise-management/reference#limits
    doc = {"rules": []}
    for (cap, effect), found in patterns.items():
        found = sorted(found)
        for i in range(0, len(found), CHUNK):
            doc["rules"].append({"capability": cap, "match": found[i:i + CHUNK], "effect": effect})
    doc["rules"].sort(key=lambda r: r["effect"] != "deny")
    # A file with "settings" must also carry "rules", even empty, or V3 denies every tool:
    # https://kiro.dev/docs/cli/agent-harness
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(doc, path, value)
    return {"managed-settings.json": json.dumps(doc, indent=2) + "\n"}


def shell_patterns(rule):
    """Kiro shell globs for a command rule, or None when its arguments cannot be globbed."""
    # "git push *" also matches bare "git push": https://kiro.dev/docs/enterprise/enterprise-management/kgl#patterns
    forms = glob_forms(rule)
    if forms is not None:
        # "?" is not a shell wildcard in Kiro, so it becomes "*":
        # https://kiro.dev/docs/permissions#pattern-matching
        forms = {f.replace("?", "*") for f in forms}
        return {f for f in forms if "\\*" not in f and not DEAD.search(f)} or None
    globs = arg_globs(rule, bare_trailing_star=True)
    if globs is None:
        return None
    # Kiro has no escape for a literal "*", so a glob that needs one is dropped, never widened:
    # https://kiro.dev/docs/enterprise/enterprise-management/kgl#patterns
    globs = [argument_required(rule, g) for g in globs if "\\*" not in g]
    if not globs:
        return None
    twins = case_twins(globs) if rule["match"].get("args_regex", "").startswith("(?i)") else []
    base, extra = [], []
    for cmd in commands(rule):
        program = cmd.split()[0]
        spellings = [cmd]
        if is_cmdlet(cmd):
            # No PowerShell alias resolution; one shell capability covers pwsh:
            # https://kiro.dev/docs/permissions#shell-command-parsing
            rest = cmd[len(program):]
            spellings += [a + rest for a, c in POWERSHELL_ALIASES.items() if c == program]
        base += [join(s, g) for s in spellings for g in globs]
        extra += [join(s, g) for s in spellings for g in twins]
        if not is_cmdlet(cmd) and windows_native(rule) and program not in SHIMS and program not in POWERSHELL_ALIASES:
            # Matching is case-sensitive and does not fold .exe, and agents type the bare name for
            # cross-platform CLIs, so only Windows-native tools get the .exe spelling:
            # https://kiro.dev/docs/enterprise/enterprise-management/kgl#patterns
            exe = [v for v in exe_variants(cmd) if v != cmd]
            extra += [join(s, g) for s in exe for g in globs + twins]
    return fill_budget(base, extra)


def argument_required(rule, glob):
    """Spell a trailing " *" as " **" when the rule's args_regex rejects the bare stem.

    Only "X *" with no other wildcard also matches bare "X", so " **" keeps the glob without that
    widening (a plain lockfile "npm install"): https://kiro.dev/docs/enterprise/enterprise-management/kgl#patterns
    """
    if needs_argument(rule, glob) and "*" not in glob[:-2] and "?" not in glob[:-2]:
        return glob + "*"
    return glob


def join(spelling, glob):
    """One shell pattern: a command spelling and its argument glob ("" is the bare command)."""
    return f"{spelling} {glob}" if glob else spelling


def fill_budget(base, extra):
    """The rule's patterns as typed, then case and .exe spellings in order while they fit the budget.

    Case twins and .exe forms are variants of the same command, so they are best effort: a rule
    keeps every form it writes and only drops the rarer spellings that would push it past
    MAX_PATTERNS_PER_RULE.
    """
    out = dict.fromkeys(p for p in base if not DEAD.search(p))
    for p in extra:
        if len(out) >= MAX_PATTERNS_PER_RULE:
            break
        if not DEAD.search(p):
            out[p] = None
    return set(out) or None


def case_twins(globs):
    """The lowercase and Capitalized spellings of a case-insensitive rule's argument globs, minus the globs.

    Kiro glob matching is case-sensitive, so "*FLUSHALL*" misses "flushall" and "permissive" misses
    the man page's "Permissive": https://kiro.dev/docs/enterprise/enterprise-management/kgl#patterns
    A word is capitalized only after a space, "*" or "=", so flag names like "--tier" stay as typed.
    Only an all-lowercase glob gets the Capitalized twin: one the rule already spells with capitals
    ("WinDefend", "FLUSHALL") is in its usual case, and capitalizing it gives forms nobody types.
    """
    out = {}
    for g in globs:
        low = g.lower()
        out[low] = None
        if g == low:
            out[re.sub(r"(^|[ *=])([a-z])", lambda m: m[1] + m[2].upper(), low)] = None
    return [g for g in out if g not in globs]


def windows_native(rule):
    """True for a rule only about Windows tools, whose .exe spelling agents do type."""
    return runs_on_windows(rule) and "all" not in rule["platforms"]


def fs_pattern(path):
    """Rewrite a canonical path for Kiro's file globs.

    "~/" expands on every OS and a pattern without "/" matches that file name at any depth, inside
    or outside the workspace: https://kiro.dev/docs/permissions#pattern-matching
    """
    if path.startswith("**/") and "/" not in path[3:]:
        return path[3:]
    return path

