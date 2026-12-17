"""Codex: an enforced requirements.toml per tier, plus a config.toml of defaults where a tier sets any."""

import functools
import itertools
import json
import re

from common import (
    NAME, POWERSHELL_ALIASES, RENDERED, UNRENDERED, commands, control_values, is_cmdlet, regex_to_globs, runs_on_windows, select,
    set_path,
)

HARNESS = "codex"
DOCS = "https://learn.chatgpt.com/docs/enterprise/managed-configuration"

# Codex has no model reviewer for commands (Auto-review answers prompts, it does not add them), so
# "no-classifier" rules are kept.
CLASSIFIER = False

# Prefix rules cannot require a package name after "npm install", so these add rules would also prompt on a bare
# lockfile install (npm install, pnpm i, bun install); they apply in strict only:
# https://learn.chatgpt.com/docs/agent-configuration/rules
STRICT_ONLY = {"package-supply-chain.npm-add", "package-supply-chain.pnpm-add", "package-supply-chain.bun-add"}

# Prefix rules compare whole argv tokens, so a URL host cannot be matched: their prefixes come out as
# fragments ("://webhook.site") that never equal a real argument (execpolicy-rules/src/rule.rs).
WHOLE_URL = {"network-exfil-remote.curl-exfil-domain", "network-exfil-remote.curl-paste-domain"}

# Shell builtins and the shells Codex itself wraps commands in never get a .exe twin.
BUILTINS = {"eval", "exec", "source", "command", "."}
SHELLS = {"bash", "sh", "zsh", "pwsh", "powershell"}

# deny_read is an OS sandbox rule, so it also blocks every CLI that reads the same file. Only blobs
# no CLI opens directly (browser stores, OS keychains and vaults, editor state) go there; credential
# files a CLI reads (ssh, cloud, pass, agent logins) stay a README limitation.
SANDBOX_DENY = re.compile(
    r"\.(browser-.*|macos-keychains|linux-keyrings|windows-credential-vault|windows-dpapi-master-keys"
    r"|vscode-family-state-db|etc-shadow|ssh-host-keys)$"
)
# Any deny_read keeps an approved command inside the sandbox, so it keeps the profile's network (off
# under :workspace) instead of running with network as it would by default. Only strict accepts that,
# beside the network profile in controls.yaml C-11: DOCS
DENY_READ_TIERS = {"strict"}


def render(tier, rules, controls):
    """Build requirements.toml (and config.toml when the tier writes defaults) for one tier."""
    prefix_rules, deny_read = [], set()
    written = RENDERED[HARNESS, tier]
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if rule["id"] in STRICT_ONLY and tier != "strict":
            continue
        if "domain" in match:
            # Domain denies only act inside the allowlist-based managed proxy, so none are written
            # (controls.yaml C-12): https://learn.chatgpt.com/docs/permissions
            continue
        if "access" in match:
            readable = decision == "deny" and match["access"] != "write"
            if tier in DENY_READ_TIERS and readable and SANDBOX_DENY.search(rule["id"]):
                deny_read.update(sandbox_path(p) for p in match.get("path_any") or [match["path"]])
            continue
        patterns = [] if rule["id"] in WHOLE_URL else argv_patterns(rule)
        if not patterns:
            UNRENDERED[HARNESS].add(rule["id"])
            continue
        written[rule["id"]] = decision
        # requirements rules take prompt or forbidden only: DOCS
        verdict = {"ask": "prompt", "deny": "forbidden"}[decision]
        for pattern in patterns:
            entry = {"pattern": [token(t) for t in pattern], "decision": verdict, "justification": justification(rule)}
            # Case-folded token match (0.167.0+, ignored before), except where a flag's case changes its
            # meaning (git -c vs -C) and the rule's regex is case-sensitive: execpolicy/src/rule.rs canonical_key
            short = any(re.fullmatch(r"-[A-Za-z]", alt) for t in pattern[1:] for alt in alternatives(t))
            if match.get("args_regex", "").startswith("(?i)") or not short:
                entry["canonical_matching"] = True
            prefix_rules.append(entry)

    requirements = {}
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(requirements, path, value)
    if deny_read:
        # deny_read takes absolute or ~/ paths and blocks sandboxed reads and writes: DOCS
        set_path(requirements, "permissions.filesystem.deny_read", sorted(deny_read))
    # Every matching rule from every layer applies and the strictest wins, so order is free:
    # https://learn.chatgpt.com/docs/agent-configuration/rules
    requirements["rules"] = {"prefix_rules": prefix_rules}
    out = {"requirements.toml": header(tier, "requirements.toml", "Enforced") + dump(requirements)}

    defaults = {}
    for path, value in control_values(controls, HARNESS, tier, "config.toml").items():
        set_path(defaults, path, value)
    if defaults:
        out["config.toml"] = header(tier, "config.toml", "Defaults (users can change them)") + dump(defaults)
    return out


def argv_patterns(rule):
    """Positional argv prefixes for a command rule, as lists of tokens (a str or a list of alternatives).

    Returns [] when the rule's arguments are not a fixed prefix: Codex has no regex, glob or "flag
    anywhere" token, so such a rule is dropped rather than widened to its bare command.
    """
    args = arg_prefixes(rule)
    if not args:
        return []
    # Patterns differing only in their last token share one any_of: requirements_exec_policy.rs
    merged = {}
    for a in args:
        merged.setdefault(tuple(a[:-1]), []).append(a[-1] if a else None)
    args = [list(head) + ([sorted(set(tails))] if None not in tails else []) for head, tails in merged.items()]

    patterns = []
    for program, rest in program_groups(rule):
        for a in args:
            if not rest and not a:
                # A bare alias is also a real program elsewhere (iex is the Elixir REPL), and one file
                # serves every OS, so a whole-CLI prompt on it is left out.
                names = [n for n in alternatives(program) if n not in POWERSHELL_ALIASES]
                if not names:
                    continue
                program = names if len(names) > 1 else names[0]
            argv = [program, *rest, *[x[0] if isinstance(x, list) and len(x) == 1 else x for x in a]]
            argv = strip_wrapper(argv)
            if argv:
                patterns.append(argv)
    return patterns


def arg_prefixes(rule):
    """The argument-token prefixes a rule needs after its command ([] for the bare command), or None.

    An args_regex is the rule's meaning, so its prefixes are candidates checked against it
    (verified_prefixes); the other forms are taken token for token, deduplicated as tokens, since
    Codex tokens are exact ("--allow-all" never covers "--allow-all-tools").
    """
    match = rule["match"]
    if "args_regex" in match:
        return verified_prefixes(match["args_regex"], tuple(match.get("globs", [])))
    if "args_any" in match:
        return [[a] for a in dict.fromkeys(match["args_any"])]
    if "globs" in match:
        args = [a for a in (glob_tokens(g) for g in match["globs"]) if a is not None]
        return [list(a) for a in dict.fromkeys(tuple(a) for a in args)] or None
    return [[]]


def glob_tokens(glob):
    """The literal argument tokens a glob starts with, or None when it is not a positional prefix.

    A trailing "*" glued to a long flag ("--force*") is read as that whole flag, which is narrower.
    """
    if glob == "*":
        return []
    if re.fullmatch(r"\*--?[A-Za-z][\w-]+\*", glob):
        # A long flag matched as a substring ("*--force*") is caught right after the command only;
        # patterns are positional: https://learn.chatgpt.com/docs/agent-configuration/rules
        glob = glob[1:]
    if not glob.endswith("*") or glob.endswith("\\*"):
        return None  # an exact glob as a prefix would also match longer commands
    body = glob[:-1].rstrip(" ")
    if not body or re.search(r"(?<!\\)\*", body):
        return None
    if not glob.endswith(" *") and not re.fullmatch(r"--?[A-Za-z][\w-]+", body.split(" ")[-1]):
        return None  # a glued stem ("sd*", "/dev/tcp/*") is not a whole token, so it would never match
    return body.replace("\\*", "*").split(" ")


# Short-flag clusters as people type them; a rule's args_regex keeps only those it means, which is how
# a class like -[a-zA-Z]*f[a-zA-Z]* (glued inside one word, so no glob can carry it) is rendered.
SHORT_CLUSTERS = (
    "-a", "-c", "-e", "-f", "-g", "-i", "-l", "-o", "-r", "-w", "-F", "-R", "-X", "-af", "-fa", "-fd", "-df",
    "-fr", "-rf", "-Rf", "-rF", "-fR", "-fu", "-uf", "-fX", "-ri", "-ir", "-ga", "-gs", "-wa", "-ws", "-vF",
    "-Fv", "-nF", "-lv", "-vl", "-lp", "-lk", "-kl", "-nl", "-ln", "-fdx", "-fxd", "-dfx", "-dxf", "-xdf",
    "-xfd", "-ffd", "-fdX", "-lvp", "-vlp", "-lnp", "-nlp", "-lvn", "-nlv", "-vln", "-ffdx", "-lvnp", "-lnvp",
    "-nlvp", "-vlnp", "-vnlp",
)
# Concrete values for a regex slot that takes any word (\S+), and "--", which ends a command's options.
STAND_INS = ("--", "INPUT", "OUTPUT", "FORWARD", "/bin/sh", "/bin/bash")
# The splitter removes these before matching, so a token holding one can never match.
OPERATORS = re.compile(r"[|;&<>]")


@functools.cache  # every tier asks again
def verified_prefixes(regex, globs):
    """Every candidate token prefix that means the rule whatever operand follows it, shortest form only.

    Candidates come from the words of the hand globs and of the regex's expansion: one token; each
    glob's leading words, with the last swapped for another word seen there, a cluster or a stand-in
    (rm -r -> rm -R); a flag, a STAND_INS value and a deciding word (-P INPUT ACCEPT); and "-- <word>".
    Tokens are those words, SHORT_CLUSTERS and "--flag=value" joins of side-by-side words. A candidate
    counts when the regex matches it followed by an operand and its last token matters to that.
    """
    rx = re.compile(regex)
    hand = {w for g in globs for w in g.replace("*", " ").split()}
    split = [g.replace("\\*", "\x03").replace("*", " ").replace("\x03", "*").split()
             for g in [*globs, *(regex_to_globs(regex) or [])]]
    # A word ending in a separator ("ns/", "--address=") only ever appears glued to more, never whole.
    split = [[w for w in ws if not OPERATORS.search(w) and w not in ",:="
              and (w in hand or not re.search(r".[/,.=:]$", w))] for ws in split]
    words = list(dict.fromkeys(w for ws in split for w in ws))
    # An optional \s* also expands to two words run together ("-StartupTypeDisabled"); only a short
    # flag glued to its value (-tall, -e0) is a real spelling of that.
    glued = {w for w in words if w not in hand for i in range(1, len(w))
             if {w[:i], w[i:].lstrip(",:")} <= set(words) and not (i == 2 and re.match(r"-[A-Za-z]", w))}
    split = [[w for w in ws if w not in glued] for ws in split]
    words = [w for w in words if w not in glued]
    joins = [f"{a}={b}" for ws in split for a, b in itertools.pairwise(ws)
             if re.fullmatch(r"--[A-Za-z][\w-]+", a) and not b.startswith("-")]
    lasts = list(dict.fromkeys([*words, *SHORT_CLUSTERS, *joins, *STAND_INS[1:]]))
    leads = {tuple(ws[:k]) for ws in split for k in range(1, len(ws))}
    # A glob's last word is swapped only for a word seen in that position, a cluster or a stand-in.
    swaps = {}
    for ws in split:
        for k in range(1, len(ws)):
            swaps.setdefault(k, set()).add(ws[k])
    tails = {k: [t for t in lasts if t in swaps[k] or t in SHORT_CLUSTERS or t in STAND_INS] for k in swaps}

    operand_alone = bool(rx.search("x"))  # a bare operand already matches (crontab FILE)

    def holds(seq):
        # The bare command must also hold before a flag, unless the hand globs say any arguments
        # ("*"); else the rule would be a whole-CLI prompt. A longer prefix is taken to hold before
        # an operand, which over-matches a form that needs one, unless an operand alone matches
        # (crontab FILE), where it must hold before a flag too (crontab -l).
        mores = ("x", "-x") if (operand_alone if seq else "*" not in globs) else ("x",)
        return all(rx.search(" ".join([*seq, more])) for more in mores)

    def decides(seq):
        # The last token must matter against a sibling of its kind (npm install INPUT names a
        # package, not a spelling of the rule; crontab -e differs from crontab -l), and a stand-in
        # must fill a slot the rule needs (-e INPUT base64 is junk).
        sibling = "-zq" if seq[-1].startswith("-") else "zq"
        return not all(rx.search(" ".join([*seq[:-1], sibling, more])) for more in ("x", "-x")) and all(
            not holds([*seq[:i], *seq[i + 1:]]) for i, t in enumerate(seq) if t in STAND_INS[1:])

    if holds([]):
        return [[]]
    flags = [w for w in words if re.fullmatch(r"-[A-Za-z].*", w)]
    candidates = itertools.chain(
        ((last,) for last in lasts),
        ((*lead, last) for lead in sorted(leads) for last in tails[len(lead)]),
        ((f, v, w) for f in flags for v in STAND_INS[1:] for w in words),
        (("--", w) for w in words if not w.startswith("-")),
    )
    found = []
    for seq in dict.fromkeys(candidates):
        seq = list(seq)
        if any(seq[:k] in found for k in range(1, len(seq))) or not holds(seq) or not decides(seq):
            continue
        # A prefix whose tail alone already counts is junk (INPUT -F), unless it is how a glob
        # spells it (-m rm -r, global add) or "-- <word>", where the word is an operand however
        # it is spelled.
        if tuple(seq[:-1]) not in leads and seq[0] != "--" and any(holds(seq[k:]) for k in range(1, len(seq))):
            continue
        found.append(seq)
    return found


def program_groups(rule):
    """(first-token alternatives, remaining command tokens) for each spelling with the same tail."""
    groups = {}
    for cmd in commands(rule):
        program, *rest = cmd.split(" ")
        names = groups.setdefault(tuple(rest), [])
        names.append(program)
        if is_cmdlet(program):
            # Codex does not resolve PowerShell aliases: shell-command/src/command_safety/powershell_tree_sitter.rs
            names += [a for a, c in POWERSHELL_ALIASES.items() if c == program]
        elif runs_on_windows(rule) and program not in BUILTINS | SHELLS and program not in POWERSHELL_ALIASES:
            # Bare names are not .exe-stripped, only absolute Windows paths are: execpolicy/src/executable_name.rs
            names.append(f"{program}.exe")
    return [(sorted(set(n)) if len(set(n)) > 1 else n[0], list(rest)) for rest, n in groups.items()]


def strip_wrapper(argv):
    """Drop the spellings of a shell pattern that would also match Codex's own command wrapper.

    Codex runs commands as bash -lc / powershell -NoProfile -Command, and scripts it cannot split are
    matched as that whole argv: https://learn.chatgpt.com/docs/agent-configuration/rules
    Returns None when nothing is left.
    """
    shells = set(alternatives(argv[0]))
    if not shells & SHELLS:
        return argv
    if len(argv) == 1:
        return None
    wrapper = r"-[A-Za-z]*c" if shells & {"bash", "sh", "zsh"} else r"(?i)-(c|command|nologo|noprofile)"
    kept = [a for a in alternatives(argv[1]) if not re.fullmatch(wrapper, a)]
    if not kept:
        return None
    return [argv[0], kept if len(kept) > 1 else kept[0], *argv[2:]]


def alternatives(tok):
    return tok if isinstance(tok, list) else [tok]


def token(tok):
    return {"any_of": tok} if isinstance(tok, list) else {"token": tok}


def justification(rule):
    """The first sentence of the rule's reason, shown in the prompt or the rejection."""
    first = re.split(r"(?<=[.:])\s", " ".join(rule["why"].split()), maxsplit=1)[0]
    return f"{NAME} {rule['id']}: {first.rstrip('.:')}"


def sandbox_path(path):
    """Rewrite a canonical path for deny_read, which takes absolute or ~/ paths only.

    A leading "**/" is scoped to the home directory: the Linux sandbox refuses a glob that starts at the
    filesystem root ("unreadable glob ... use a pattern with a non-root directory prefix", 0.173.0).
    """
    return "~/" + path if path.startswith("**/") else path


def header(tier, name, kind):
    return (
        f"# {NAME}: Codex, {tier} tier, {name}. {kind}.\n"
        "# Generated by build/build.py from build/rules; edit the rules, not this file.\n"
        f"# Deploy paths and precedence: codex/README.md and {DOCS}\n\n"
    )


def dump(doc):
    """TOML for the shapes these files use: nested tables, scalar lists and the prefix_rules array of tables."""
    lines = []

    def emit(table, prefix):
        scalars = {k: v for k, v in table.items() if not isinstance(v, dict) and not is_table_array(v)}
        tables = {k: v for k, v in table.items() if isinstance(v, dict)}
        arrays = {k: v for k, v in table.items() if is_table_array(v)}
        if prefix and (scalars or not tables and not arrays):
            lines.append(f"\n[{prefix}]")
        for key, value in scalars.items():
            lines.append(f"{quote(key)} = {inline(value)}")
        for key, value in tables.items():
            emit(value, f"{prefix}.{quote(key)}" if prefix else quote(key))
        for key, items in arrays.items():
            name = f"{prefix}.{quote(key)}" if prefix else quote(key)
            for item in items:
                lines.append(f"\n[[{name}]]")
                lines.extend(f"{quote(k)} = {inline(v)}" for k, v in item.items())

    emit(doc, "")
    return "\n".join(lines).lstrip("\n") + "\n"


def is_table_array(value):
    return isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)


def quote(key):
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else json.dumps(key)


def inline(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(inline(v) for v in value) + "]"
    return "{ " + ", ".join(f"{quote(k)} = {inline(v)}" for k, v in value.items()) + " }"
