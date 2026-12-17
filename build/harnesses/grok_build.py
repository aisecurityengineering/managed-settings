"""Grok Build: an enforced requirements.toml per tier, plus a managed_config.toml of defaults where a tier sets any."""

import json
import re

from common import (
    MAX_PATTERNS_PER_RULE, POWERSHELL_ALIASES, UNRENDERED, arg_globs, budgeted, commands, control_values, exe_variants, glob_forms, is_cmdlet,
    NAME, needs_argument, select, set_path,
)
from harnesses.codex import dump

HARNESS = "grok-build"
DOCS = "https://docs.grok.com/build/enterprise"
# Auto mode is not documented as a model reviewer of commands, so "no-classifier" rules are kept.
CLASSIFIER = False

# cmd.exe built-ins have no .exe file to match.
CMD_BUILTINS = {"del", "erase", "rd", "rmdir", "copy", "start"}


def render(tier, rules, controls):
    """Build requirements.toml (and managed_config.toml when the tier writes defaults) for one tier."""
    lists = {"ask": set(), "deny": set()}
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            # domain: covers the host and every subdomain: https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#webfetch-rules
            lists[decision].add(f"WebFetch(domain:{match['domain']})")
        elif "access" in match:
            lists[decision].update(path_rules(rule))
        else:
            if "glob_unrendered" in rule:
                budgeted(HARNESS, tier, rule, [])
                continue
            patterns = bash_patterns(rule)
            if not patterns:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            lists[decision].update(budgeted(HARNESS, tier, rule, patterns) or [])

    requirements = {}
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(requirements, path, value)
    # Rules from every layer merge and deny > ask > allow, so order is free:
    # https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#evaluation-order
    permission = requirements.pop("permission", {})
    body = dump(requirements) + "\n[permission]\n"
    for key in ("deny", "ask"):
        merged = sorted(lists[key] | set(permission.get(key, [])))
        if merged:
            body += f"{key} = [\n" + "".join(f"  {json.dumps(r)},\n" for r in merged) + "]\n"
    out = {"requirements.toml": header(tier, "requirements.toml", "Enforced") + body}

    defaults = {}
    for path, value in control_values(controls, HARNESS, tier, "managed_config.toml").items():
        set_path(defaults, path, value)
    if defaults:
        out["managed_config.toml"] = header(tier, "managed_config.toml", "Defaults (users can change them)") + dump(defaults)
    return out


def bash_patterns(rule):
    """Bash(...) rules for a command rule, or None when its arguments cannot be globbed.

    No absolute-path, wrapper or case variants (by design); .exe and PowerShell aliases only where a
    rule reaches Windows-only programs or cmdlets, since Grok matches the raw command text.
    """
    forms = glob_forms(rule)
    if forms is None:
        globs = arg_globs(rule, bare_trailing_star=True)
        if globs is None:
            return None
        # The exact bare twin is left out where the rule's regex rejects the bare stem ("npm install").
        forms = [(f"{cmd} {g}" if g else cmd, not needs_argument(rule, g)) for cmd in spellings(rule) for g in globs]
    else:
        forms = [(f, True) for f in forms]
    fold = rule["match"].get("args_regex", "").startswith("(?i)")
    out = {f"Bash({fold_case(p, rule) if fold else p})" for f, bare in forms for p in grok_forms(f, bare)}
    if len(out) > MAX_PATTERNS_PER_RULE:
        # Over budget, the exact bare twins of short words go first; the bare command alone is a
        # README limitation.
        out = {f"Bash({fold_case(p, rule) if fold else p})" for f, _ in forms for p in grok_forms(f, bare=False)}
    return out or None


def grok_forms(pattern, bare=True):
    """Spell one glob for Grok, where a rule matches as a raw text prefix OR as a whole-command glob.

    "X *" does not match bare X and a bare prefix has no word boundary (so "git push --force" would
    also hit "--force-with-lease" and "pass" hit "passwd"), so "X *" stays a glob plus an exact "X".
    An exact pattern starts with a one-character class, which only the glob half can match:
    https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#bash-rules
    """
    star = re.compile(r"(?<!\\)\*")
    if pattern.endswith(" *") and not star.search(pattern[:-2]):
        stem = pattern[:-2]
        return [keep_colon(to_glob(pattern)), exact(stem)] if bare else [keep_colon(to_glob(pattern))]
    return [keep_colon(to_glob(pattern)) if star.search(pattern) else exact(pattern)]


def keep_colon(glob):
    """Write a final ":*" as "[:]*", since Grok strips a trailing ":*" from a Bash rule ("rsync *:*"
    would become "rsync *"). Legacy prefix syntax: https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#bash-rules
    """
    return glob[:-2] + "[:]*" if glob.endswith(":*") else glob


def fold_case(glob, rule):
    """Spell every argument letter of a Grok glob as a two-case class, for an (?i) args_regex: globs
    are case-sensitive (glob MatchOptions case_sensitive=true), and "Permissive" is the man-page spelling.
    """
    heads = {h for c in spellings(rule) for h in (to_glob(c), exact(c))}
    head = max((h for h in heads if glob.startswith(h)), key=len, default="")
    rest = glob[len(head):]
    # Letters already inside a class ("[[]" literal brackets, "[:]") are left alone.
    rest = re.sub(r"(\[[^\]]*\])|([A-Za-z])", lambda m: m[1] or f"[{m[2].upper()}{m[2].lower()}]", rest)
    return head + rest


def exact(pattern):
    """A glob matching only this text: its first character as a class defeats the prefix half."""
    out = to_glob(pattern)
    return out if out.startswith("[") else f"[{out[0]}]{out[1:]}"


def spellings(rule):
    """Command spellings matched literally: aliases of cmdlets and .exe forms of Windows-only programs."""
    out = []
    for cmd in commands(rule):
        program, _, rest = cmd.partition(" ")
        out.append(cmd)
        if is_cmdlet(cmd):
            # Aliases are not canonicalized: https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#powershell-execution-policy-on-windows
            out += [f"{a} {rest}".rstrip() for a, c in POWERSHELL_ALIASES.items() if c == program]
        elif rule["platforms"] == ["windows"] and program not in CMD_BUILTINS | set(POWERSHELL_ALIASES):
            out += exe_variants(cmd)[1:]
    return list(dict.fromkeys(out))


def to_glob(pattern):
    """Translate a common glob into the Rust glob crate's syntax.

    "*" crosses spaces and "/" and "?" is one character, as in the rules; a literal "[" or "]" is
    wrapped in a class, and "**" is collapsed because an invalid glob silently falls back to prefix matching:
    https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#bash-rules
    """
    out = re.sub(r"([\[\]])", r"[\1]", pattern)
    out = re.sub(r"(?<!\\)\*+", "*", out)
    return out.replace("\\*", "[*]")


def path_rules(rule):
    """Read(...) / Edit(...) rules for a path rule.

    "~/" is home, "**/" any depth and a bare name is relative to the cwd, so relative paths get "**/";
    "*" stays in one segment: https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md#read-edit-and-grep-rules
    """
    match = rule["match"]
    tools = {"read": ["Read", "Edit"], "write": ["Edit"], "readwrite": ["Read", "Edit"]}[match["access"]]
    out = set()
    for path in match.get("path_any") or [match["path"]]:
        if not re.match(r"^(/|~/|\*\*/|[A-Za-z]:/)", path):
            path = "**/" + path
        out.update(f"{tool}({path})" for tool in tools)
    return out


def header(tier, name, kind):
    return (
        f"# {NAME}: Grok Build, {tier} tier, {name}. {kind}.\n"
        "# Generated by build/build.py from build/rules; edit the rules, not this file.\n"
        f"# Deploy paths and precedence: grok-build/README.md and {DOCS}\n\n"
    )
