"""Factory Droid: one system-level settings.json per tier."""

import json
import re

from common import (
    NAME, POWERSHELL_ALIASES, RENDERED, UNRENDERED, arg_globs, commands, control_values, exe_variants, is_cmdlet, runs_on_windows,
    select, set_path,
)

HARNESS = "factory-droid"
NO_MATCH = f"{NAME}-nomatch"
# Droid has no model classifier on commands (autonomy uses model-assigned risk), so every scope applies:
# https://docs.factory.com/autonomy-and-safety/permission-rules
CLASSIFIER = False
# Droid strips these words and matches the command after them, so a rule on the word never fires
# (wrapper list observed in Droid CLI 1.26.0; the docs only say "supported shell wrappers").
STRIPPED = {"sudo", "env", "nohup", "time", "nice", "timeout", "command", "eval"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "pwsh", "powershell"}
INLINE_FLAG = re.compile(r"^[-/](c|lc|xc|command)$", re.I)
NPM_SHIMS = {"npm", "npx", "pnpm", "yarn"}
# Shell syntax inside a token, and backslashes, which Droid's tokenizer reads as escapes (checked with
# droid rules check, cli 1.26.0), so such a token never equals what the user typed.
SHELL_META = re.compile(r"[;&|<>()`\s'\"\\]")
# Windows-only names that are also everyday POSIX tools (Elixir's iex, the hh history tool). One settings.json
# serves every OS, so a bare prefix on them would ask on those; only their .exe spelling is kept.
POSIX_NAME_CLASH = {"iex", "hh"}
# Bare install verbs reinstall from the lockfile. A prefix always matches the bare form, so one is dropped
# when the rule's regex needs a package after it.
INSTALL_VERBS = {"install", "i"}


def render(tier, rules, controls):
    """Build settings.json for one tier."""
    native, deny_read, deny_write, denied_domains = [], set(), set(), set()
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            # Plain host matches itself only and *.host only subdomains: https://docs.factory.com/autonomy-and-safety/sandbox
            denied_domains.update([match["domain"], "*." + match["domain"]])
        elif "access" in match:
            paths = sandbox_paths(rule) if decision == "deny" else None
            if paths is None:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            if match["access"] in ("read", "readwrite"):
                deny_read.update(paths)
            if match["access"] in ("write", "readwrite"):
                deny_write.update(paths)
        else:
            prefixes = command_prefixes(rule)
            if not prefixes:
                UNRENDERED[HARNESS].add(rule["id"])
                continue
            # Only permission rules are counted; path and domain rules go to the sandbox lists.
            RENDERED[HARNESS, tier][rule["id"]] = decision
            native += native_rules(rule, decision, prefixes)

    doc = {}
    if native:
        # Block beats ask beats allow at every level, so order is free: https://docs.factory.com/autonomy-and-safety/permission-rules
        doc["permissionRules"] = {"version": 1, "rules": sorted(native, key=lambda r: r["id"])}
    # Sandbox path and domain lists only act while the sandbox is on; an org entry is merged into every level,
    # so a user who turns the sandbox on still gets it: https://docs.factory.com/autonomy-and-safety/sandbox
    for key, paths in (("denyRead", deny_read), ("denyWrite", deny_write)):
        # An entry already covers everything below it, so a path under another entry is dropped.
        kept = sorted(p for p in paths if not any(p.startswith(q + "/") for q in paths))
        if kept:
            set_path(doc, f"sandbox.filesystem.{key}", kept)
    if denied_domains:
        set_path(doc, "sandbox.network.deniedDomains", sorted(denied_domains))
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(doc, path, value)
    return {"settings.json": json.dumps(doc, indent=2, sort_keys=True) + "\n"}


def command_prefixes(rule):
    """Token prefixes for a command rule, each a list of alternative sets per position, or [] if none fit.

    Only argument globs that are a fixed run of tokens survive; a glob with a wildcard anywhere but the
    end has no prefix form and is dropped, never widened to the bare command.
    """
    match = rule["match"]
    if "keywords" in match:
        return []
    if "args_any" in match:
        args = [a.split() for a in match["args_any"]]
    else:
        globs = arg_globs(rule, bare_trailing_star=True)
        if globs is None:
            return []
        args = [[]] if globs == ["*"] else [t for t in map(glob_tokens, globs) if t]
        regex = match.get("args_regex")
        if regex:
            args = [a for a in args if not a or a[-1] not in INSTALL_VERBS or re.search(regex, " ".join(a))]
    out = []
    for spelling in commands(rule):
        program = spelling.split()[0]
        if program in STRIPPED:
            continue
        for tokens in ([*spelling.split(), *a] for a in args):
            if program in SHELLS and len(tokens) > 1 and INLINE_FLAG.match(tokens[1]):
                # Droid extracts the inner command of sh -c / cmd /c / pwsh -Command and matches that:
                # https://docs.factory.com/autonomy-and-safety/permission-rules#shell-syntax-and-chained-commands
                continue
            if any(SHELL_META.search(t) for t in tokens):
                continue
            out.append([{t} for t in tokens])
    for prefix in out:
        widen_spellings(rule, prefix)
        if len(prefix) == 1 and set(rule["platforms"]) == {"windows"}:
            prefix[0] -= POSIX_NAME_CLASH
    return merge([p for p in out if p[0]])


def glob_tokens(glob):
    """The literal tokens of an argument glob that has a fixed-prefix form, else None.

    "a b" and "a b *" are taken as they are. "a b*" narrows to the whole token "a b" (a prefix cannot end
    mid-token). "*-x*" and "* -x v*", a flag anywhere, narrow to the flag typed first, the common form; the
    args_any branch renders the same flag rules the same way.
    """
    body = glob[:-2] if glob.endswith(" *") else glob
    if body.endswith("*") and not body.endswith(("\\*", " *")):
        body = body[:-1]
    lead = body.lstrip("* ")
    if lead != body and lead.startswith("-") and body[:len(body) - len(lead)].strip() == "*":
        body = lead
    if not body or re.search(r"(?<!\\)\*", body):
        return None
    return body.replace("\\*", "*").split()


def widen_spellings(rule, prefix):
    """Add the Windows spellings Droid will not normalise, in place.

    Matching is exact and case-sensitive, and .exe is never stripped:
    https://docs.factory.com/autonomy-and-safety/permission-rules#match-command-arguments
    """
    program = next(iter(prefix[0]))
    if is_cmdlet(program):
        # On Windows Execute runs pwsh, which is case-insensitive while the rules are not:
        # https://docs.factory.com/changelog/release-notes
        for alts in prefix:
            alts.update(t.lower() for t in list(alts) if t == program or t.startswith("-"))
    elif runs_on_windows(rule) and program.lower() not in POWERSHELL_ALIASES:
        prefix[0].add(exe_variants(program)[1])
        if program in NPM_SHIMS:
            prefix[0].add(program + ".cmd")


def merge(prefixes):
    """Collapse prefixes that differ at a single position into one prefix with alternatives there."""
    prefixes = [p for i, p in enumerate(prefixes) if p not in prefixes[:i]]
    merged = True
    while merged:
        merged = False
        for i, a in enumerate(prefixes):
            for b in prefixes[i + 1:]:
                diff = [k for k in range(len(a)) if len(a) == len(b) and a[k] != b[k]]
                if len(a) == len(b) and len(diff) == 1:
                    a[diff[0]] |= b[diff[0]]
                    prefixes.remove(b)
                    merged = True
                    break
            if merged:
                break
    return prefixes


def native_rules(rule, decision, prefixes):
    """One Droid permission rule per prefix, with the self-tests every rule must carry.

    A rule whose tests fail is skipped, and duplicate ids skip the whole file:
    https://docs.factory.com/autonomy-and-safety/permission-rules#invalid-rules-and-skipped-sources
    """
    out = []
    for n, prefix in enumerate(prefixes, 1):
        ordered = [sorted(alts) for alts in prefix]
        first = [min(alts, key=len) for alts in ordered]
        out.append({
            "id": f"{NAME}/{rule['id']}" + (f"-{n}" if len(prefixes) > 1 else ""),
            "decision": "block" if decision == "deny" else "ask",
            "reason": " ".join(rule["why"].split()),
            "match": {"prefix": [alts[0] if len(alts) == 1 else alts for alts in ordered]},
            "tests": {"match": [" ".join([*first, "example"])], "noMatch": [NO_MATCH]},
        })
    return out


def sandbox_paths(rule):
    """Plain sandbox paths for a deny path rule, or None when a path needs a glob or is relative.

    Entries cover everything below them, take no globs, and expand ~ on every OS:
    https://docs.factory.com/autonomy-and-safety/sandbox#full-settings-reference
    """
    match = rule["match"]
    out = []
    for path in match.get("path_any") or [match["path"]]:
        path = path.removesuffix("/**")
        if "*" in path or not re.match(r"^(~/|/|[A-Za-z]:/)", path):
            return None
        out.append(path)
    return out

