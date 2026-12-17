"""GitHub Copilot: managed-settings.json (Copilot runtime) and vscode/policy.json (VS Code device policy) per tier."""

import json
import re

from common import POWERSHELL_ALIASES, UNRENDERED, commands, control_values, is_cmdlet, runs_on_windows, select, set_path

HARNESS = "github-copilot"
# The assisted reviewer answers ask rules instead of escalating them, so it is no auto-mode classifier
# and "no-classifier" rules are kept: https://docs.github.com/en/copilot/concepts/customizations/allowing-safe-commands
CLASSIFIER = False

# Python-only regex syntax that has no JavaScript equivalent.
_PY_ONLY = re.compile(r"\(\?P|\(\?>|\(\?#|\\[AZ]|\*\+|\+\+|\?\+")
# The CLI refuses a device file larger than this (checked on CLI 1.0.119).
MAX_BYTES = 65536
# Tools whose command identifier includes the first non-option word ("git push"); every other tool
# is identified by its name alone (checked on CLI 1.0.121):
# https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference
SUBCOMMAND_TOOLS = {"git", "gh", "glab", "npm", "pnpm", "yarn", "npx", "cargo", "go", "pip", "mvn",
                    "gradle", "dotnet", "poetry", "conda", "bundle", "composer", "swift"}
# Global options before the subcommand ("kubectl -n prod get", "terraform -chdir=x apply"): flags,
# each optionally with one value. Spelled only for the tools agents habitually call that way, as the
# device file cannot afford it on every program.
# Capturing groups are shorter, and no rule uses a backreference.
_GAP = r"(\s+-\S+(\s+[^-\s]\S*)?)*\s+"
GLOBAL_OPTION_TOOLS = {"kubectl", "oc", "aws", "gcloud", "terraform", "tofu", "helm", "docker", "podman"}
# Text within one shell command: Copilot also tests the whole script, so a span must not cross a
# separator into a later command (checked on CLI 1.0.121).
_SPAN = r"[^;&|\n]*?"


def render(tier, rules, controls):
    """Build managed-settings.json and vscode/policy.json for one tier."""
    lists = {"ask": set(), "deny": set()}
    regexes, prefixes = {}, {}
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            # Domain(*.x) matches x and its subdomains, for web fetch and for URLs detected in shell commands:
            # https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings
            lists[decision].add(f"Domain(*.{match['domain'].lower()})")
        elif "access" in match:
            lists[decision].update(file_rules(rule))
        else:
            selector, spellings = command_spellings(rule)
            # Case-insensitive matching is kept to Windows-native commands, whose flags ignore case too.
            flags = "i" if rule["platforms"] == ["windows"] or any(is_cmdlet(c) for c in spellings) else ""
            if "args_regex" in match or "args_any" in match:
                parsed = js_args(match.get("args_regex") or args_any_regex(match["args_any"]), flags,
                                 bare_safe=all(" " in c and c.split()[0] not in SUBCOMMAND_TOOLS for c in spellings))
                if parsed is None:
                    UNRENDERED[HARNESS].add(rule["id"])
                    continue
                flags, args = parsed
                regexes.setdefault((decision, selector, tuple(sorted(spellings)), flags), set()).add(args)
            else:
                for c in spellings:
                    program, _, rest = c.partition(" ")
                    prefixes.setdefault((decision, selector, program, flags), set()).add(rest)

    # The device file must stay under 64 KiB, so rules are folded into one regex per program, and
    # lone prefixes into one regex per list.
    branches = {}
    for (decision, selector, spellings, flags), args in regexes.items():
        program = sorted(spellings)[0].split()[0]
        branches.setdefault((decision, selector, program, flags), []).append(regex_branch(spellings, sorted(args)))
    for (decision, selector, program, flags), rests in prefixes.items():
        key = (decision, selector, program, flags)
        if key not in branches and ("" in rests or len(rests) == 1):
            key = (decision, selector, None, flags)
        branches.setdefault(key, []).append(prefix_branch(program, rests))
    for (decision, selector, _, flags), parts in branches.items():
        parts = fold_gaps(parts)
        body = parts[0] if len(parts) == 1 else "(?:" + "|".join(sorted(parts)) + ")"
        lists[decision].add(f"{selector}(/^{body}/{flags})")

    # Deny beats ask beats allow whatever the order, and lists are unioned across sources; sort for
    # stable diffs: https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference
    doc = {"permissions": {k: sorted(v) for k, v in lists.items() if v}}
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(doc, path, value)
    policy = control_values(controls, HARNESS, tier, file="policy.json")
    out = {"managed-settings.json": json.dumps(doc, indent=0, sort_keys=True) + "\n"}
    if len(out["managed-settings.json"].encode()) > MAX_BYTES:
        raise ValueError(f"{HARNESS} {tier}: managed-settings.json exceeds {MAX_BYTES} bytes")
    if policy:
        out["vscode/policy.json"] = json.dumps(policy, indent=2, sort_keys=True) + "\n"
    return out


def command_spellings(rule):
    """The selector and every command spelling for a command rule.

    A rule that runs on Windows uses PowerShell(...), whose case-insensitive rules also match bash
    commands (checked on CLI 1.0.119); a POSIX-only rule uses Shell(...):
    https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings
    """
    windows_only = rule["platforms"] == ["windows"]
    cmds = commands(rule)
    if not (runs_on_windows(rule) or any(is_cmdlet(c) for c in cmds)):
        return "Shell", set(cmds)
    spellings = set()
    for cmd in cmds:
        program, _, rest = cmd.partition(" ")
        spellings.update(" ".join([s, rest]).strip() for s in powershell_spellings(program, windows_only))
    return "PowerShell", spellings


def powershell_spellings(program, windows_only):
    """Every PowerShell spelling of a program: a cmdlet with all its aliases, a Windows binary with .exe."""
    # Alias resolution for rules is undocumented, so each alias of a cmdlet is spelled out.
    cmdlet = POWERSHELL_ALIASES.get(program.lower()) or (program if is_cmdlet(program) else None)
    if cmdlet:
        return [cmdlet, *[a for a, c in POWERSHELL_ALIASES.items() if c == cmdlet]]
    # .exe stripping is undocumented, and Windows-native tools are often typed with it.
    return [program, f"{program}.exe"] if windows_only else [program]


def args_any_regex(args):
    """An args regex for any of the listed flags: long flags as a token prefix, short ones as a whole token."""
    parts = []
    for arg in args:
        long = arg.startswith("--") or (arg.startswith("-") and len(arg) > 2)
        parts.append(js_escape(arg) + ("" if long else r"(?=\s|$)"))
    return r"(^|\s)(" + "|".join(parts) + ")"


def prefix_branch(program, rests):
    """Regex branch for prefix rules of one program: "<program> <rest>" for any rest, then a word end."""
    if "" in rests:
        return js_escape(program) + r"(?!\S)"
    alts = sorted((js_escape(r) for r in rests), key=lambda r: (-len(r), r))
    inner = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
    gap = _GAP if program in GLOBAL_OPTION_TOOLS else " "
    return js_escape(program) + gap + inner + r"(?!\S)"


def js_args(args, flags, bare_safe=False):
    """(flags, args) for a canonical args regex in JavaScript form, or None if it has no equivalent.

    Leading inline flags move to the /flags suffix. A regex is also tested against the command name
    alone ("python3" for "python3 x.py", checked on CLI 1.0.119), so an alternative that matches the
    bare command would match every use of it: an anchored one is made to need an argument, any other
    is dropped. bare_safe says that name can never match the head (a multi-word command of a tool
    identified by name alone), so such alternatives are kept.
    """
    flags = set(flags)
    lead = re.match(r"^\(\?([a-z]+)\)", args)
    if lead:
        flags |= set(lead[1])
        args = args[lead.end():]
    if _PY_ONLY.search(args) or flags - set("is"):
        return None
    inline = "(?" + "".join(sorted(flags)) + ")" if flags else ""
    kept = []
    for alt in top_level_alternatives(args):
        if re.search(inline + alt, "") and not bare_safe:
            bare_only = re.fullmatch(r"\^?(\\s\*)?\$?", alt)
            alt = r"^(?=\s*\S)" + alt[1:] if alt.startswith("^") and not bare_only else None
        if alt and (bare_safe or not re.search(inline + alt, "")):
            kept.append(alt)
    return ("".join(sorted(flags)), "|".join(kept)) if kept else None


def regex_branch(spellings, args):
    """Regex branch for one command: the command, then any of the canonical args regexes.

    A canonical args regex is searched over the text after the command. An alternative anchored with
    "^" is matched right after the command; any other "^" becomes a lookbehind for that position.
    Global options may sit between command words, as in prefix rules.
    """
    # Shell(/pattern/flags) takes a JavaScript regex (CLI 1.0.111+, VS Code 1.147+):
    # https://code.visualstudio.com/docs/enterprise/manage-ai-settings#_define-managed-shell-permission-rules
    words = sorted(spellings, key=lambda w: (-len(w), w))
    plain = "(?:" + "|".join(map(js_escape, words)) + ")" if len(words) > 1 else js_escape(words[0])
    head = head_regex(spellings)
    anchored, floating = [], []
    for arg in args:
        # Whitespace always separates the command from its first argument, so "(^|\s)" is just "\s".
        for alt in top_level_alternatives(arg.replace(r"(^|\s)", r"\s")):
            target = anchored if alt.startswith("^") else floating
            # The lookbehind keeps the plain head: every "^" we emit is paired with "\s", which also
            # covers a head spelled with global options.
            target.append(replace_caret(alt[1:] if alt.startswith("^") else alt, rf"(?<=^{plain}\s*)"))
    if floating:
        anchored.append(_SPAN + ("(?:" + "|".join(floating) + ")" if len(floating) > 1 else floating[0]))
    tail = anchored[0] if len(anchored) == 1 else "(?:" + "|".join(anchored) + ")"
    # A "/" ends the /pattern/, so every unescaped one is escaped.
    return re.sub(r"(?<!\\)((?:\\\\)*)/", r"\1\\/", f"{head}(?!\\S){tail}")


def head_regex(spellings):
    """The command spellings as one regex, allowing global options after the program, where tools
    take them. Only that first gap is widened: the device file cannot afford one per word.
    """
    rests = {}
    for c in spellings:
        program, _, rest = c.partition(" ")
        rests.setdefault(js_escape(program), set()).add(js_escape(rest))
    by_rests = {}
    for program, words in rests.items():
        by_rests.setdefault(tuple(sorted(words, key=lambda w: (-len(w), w))), []).append(program)
    heads = []
    for words, programs in sorted(by_rests.items()):
        programs.sort(key=lambda w: (-len(w), w))
        program = programs[0] if len(programs) == 1 else "(?:" + "|".join(programs) + ")"
        gap = _GAP if GLOBAL_OPTION_TOOLS & set(programs) else " "
        if words == ("",):
            heads.append(program)
        else:
            heads.append(program + gap + (words[0] if len(words) == 1 else "(?:" + "|".join(words) + ")"))
    return heads[0] if len(heads) == 1 else "(?:" + "|".join(heads) + ")"


def fold_gaps(parts):
    """Share one program-and-options prefix among the branches that start with it, to fit the file."""
    groups = {}
    for part in parts:
        program, gap, rest = part.partition(_GAP)
        whole = gap and program.count("(") == program.count(")") and len(top_level_alternatives(program)) == 1
        groups.setdefault(program if whole else part, []).append(rest if whole else None)
    folded = []
    for key, rests in groups.items():
        if None in rests:
            folded.append(key)
        else:
            folded.append(key + _GAP + (rests[0] if len(rests) == 1 else "(?:" + "|".join(sorted(rests)) + ")"))
    return folded


def top_level_alternatives(pattern):
    """Split a regex on its top-level "|" (outside groups and character classes)."""
    parts, depth, in_class, start, i = [], 0, False, 0, 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
            i += 2 if pattern[i + 1:i + 2] in ("]", "^") else 1
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(pattern[start:i])
            start = i + 1
        i += 1
    return parts + [pattern[start:]]


def js_escape(text):
    """Escape a literal for a JavaScript regex without the u flag."""
    return re.sub(r"([.^$*+?()\[\]{}|\\/])", r"\\\1", text)


def replace_caret(pattern, replacement):
    """Replace every "^" anchor (not escaped, not inside or negating a character class) in a regex."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = ch != "]" or pattern[i - 1] == "["
        elif ch == "[":
            in_class = True
            out.append(ch)
            if pattern[i + 1:i + 2] == "^":
                out.append("^")
                i += 1
            i += 1
            continue
        elif ch == "^":
            ch = replacement
        out.append(ch)
        i += 1
    return "".join(out)


def file_rules(rule):
    """Read(...) / Edit(...) entries for a path rule.

    Edit rules also cover shell redirections and sed -i; Read rules do not cover shell reads such as cat:
    https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference#managed-permission-rules
    """
    match = rule["match"]
    tools = {"read": ["Read"], "write": ["Edit"], "readwrite": ["Read", "Edit"]}[match["access"]]
    return {f"{tool}({p})" for path in match.get("path_any") or [match["path"]] for p in anchors(path) for tool in tools}


def anchors(path):
    """Copilot spellings of a canonical path: "//" is the filesystem root, "/" the workspace, "~/" home.

    An anywhere-glob takes "//", which also covers the workspace (checked on CLI 1.0.119). Windows
    drive paths have no documented spelling and are dropped:
    https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings
    """
    if re.match(r"^[A-Za-z]:/", path):
        return []
    if path.startswith("~/"):
        return [path]
    return ["/" + path if path.startswith("/") else "//" + path]
