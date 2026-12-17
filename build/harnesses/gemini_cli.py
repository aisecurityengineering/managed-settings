"""Gemini CLI: a system settings.json plus admin-tier policy TOML files per tier."""

import json
import re
import textwrap

from common import NAME, UNRENDERED, commands, control_values, is_cmdlet, runs_on_windows, select, set_path

HARNESS = "gemini-cli"
# No classifier reviews commands, so "no-classifier" rules are kept.
CLASSIFIER = False
SCHEMA = "https://raw.githubusercontent.com/google-gemini/gemini-cli/main/schemas/settings.schema.json"
TOOLS_FILE = f"{NAME}-tools.toml"
DECISION = {"ask": "ask_user", "deny": "deny"}
PRIORITY = {"deny": 900, "ask": 500}
# Ask rules skip Plan mode, whose built-in deny an admin ask would outrank; read-tool asks keep it,
# because Plan mode allows those reads: https://geminicli.com/docs/reference/policy-engine/
ASK_MODES = ["default", "autoEdit", "yolo"]
READ_TOOLS = ["read_file", "read_many_files", "grep_search", "glob", "list_directory"]
WRITE_TOOLS = ["write_file", "replace"]

# PowerShell aliases are not resolved before matching, so each goes into the cmdlet's alternation
# (curl and wget are Invoke-WebRequest on Windows PowerShell 5.1):
# https://github.com/google-gemini/gemini-cli/blob/v0.72.0/packages/core/src/utils/shell-utils.ts
POWERSHELL_ALIASES = {
    "Remove-Item": ["ri", "rm", "rmdir", "del", "erase", "rd"],
    "Invoke-Expression": ["iex"],
    "Invoke-WebRequest": ["iwr", "curl", "wget"],
    "Invoke-RestMethod": ["irm"],
    "Invoke-Command": ["icm"],
    "Start-Process": ["saps", "start"],
    "Get-ChildItem": ["gci", "ls", "dir"],
}

# The loader skips a pattern over 2048 characters, measured with the "\x00"command":"(?:" wrapper:
# https://github.com/google-gemini/gemini-cli/blob/v0.72.0/packages/core/src/policy/utils.ts
MAX_PATTERN = 2048 - len('\\x00"command":"(?:)')
# The loader's nested-quantifier heuristic, run on the authored pattern (same file).
NESTED_QUANTIFIER = re.compile(r"\([^)]*[*+?{][^\n\r\u2028\u2029]*\)[*+?{]")

_TOKEN = re.compile(
    r"\[\^?\]?(?:\\.|[^\]\\])*\]"
    r"|\\x\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\."
    r"|\(\?[a-z]*[:)]|\("
    r"|\{\d+(?:,\d*)?\}\??|[*+?]\??"
    r"|.",
    re.S,
)
# Separators: "/" or "\", which the JSON-encoded arguments spell as two characters.
SEP = r"[/\\]{1,2}"
HOME = (
    r"(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE"
    rf"|([A-Za-z]:|){SEP}(Users|home){SEP}[^/\\\s\"\x27\x00]+|{SEP}root)"
)
LEFT = r"[\s\"\x27=<:]"
RIGHT = r"[\s\"\x27\\;|&)<>]"
# The gap between a command's words stops at a quote, so words inside a quoted argument (a commit
# message, a prompt) cannot satisfy a subcommand; a quoted global option before it is not matched.
JOIN = r"\s([^\x00;&|\x27\"]*\s|)"
END = r"(\s|\"|\\\")"


def render(tier, rules, controls):
    """Build settings.json and the policy files for one tier."""
    cmd_rules, path_rules, domains = [], {}, {}
    for rule, decision in select(rules, tier, classifier=CLASSIFIER):
        match = rule["match"]
        if "domain" in match:
            domains.setdefault(decision, []).append(match["domain"])
        elif "access" in match:
            for kind in {"read": ["shell", "read"], "write": ["write"]}.get(match["access"], ["shell", "read", "write"]):
                path_rules.setdefault((decision, kind), []).append(rule)
        else:
            pattern = command_pattern(rule)
            if pattern is None:
                UNRENDERED[HARNESS].add(rule["id"])
            else:
                cmd_rules.append(toml_rule(rule["id"], decision, commandRegex=pattern))

    settings = {"$schema": SCHEMA}
    for path, value in control_values(controls, HARNESS, tier).items():
        set_path(settings, path, value)
    out = {
        "settings.json": json.dumps(settings, indent=2) + "\n",
        f"policies/{NAME}-commands.toml": policy_file("dangerous shell commands", tier, cmd_rules),
        f"policies/{NAME}-files.toml": policy_file("sensitive files", tier, file_rules(path_rules) + [r for r in [template_copy_rule(path_rules)] if r]),
    }
    tools = tool_rules(control_values(controls, HARNESS, tier, file=TOOLS_FILE), domains)
    if tools:
        out[f"policies/{TOOLS_FILE}"] = policy_file("agent tools (MCP, browser agent, web fetch)", tier, tools)
    return out


def policy_file(title, tier, blocks):
    """One admin policy TOML file: a short header, then the rule blocks."""
    head = (
        f"# Gemini CLI admin policy: {title}. {NAME}, tier: {tier}.\n"
        "# Deploy to the system policies directory (see README). Admin rules outrank every user,\n"
        "# extension and \"always allow\" rule. deny never runs; ask_user needs a human (deny when headless).\n"
        "# Patterns are RE2 over the JSON-encoded tool arguments.\n"
    )
    return head + "".join("\n" + b for b in blocks)


def toml_rule(label, decision, tool="run_shell_command", modes=None, reason=None, priority=None, **match):
    """Render one [[rule]] block. Patterns are TOML literal strings, so no backslash is re-escaped."""
    lines = textwrap.wrap(label, 100, initial_indent="# ", subsequent_indent="#   ", break_on_hyphens=False)
    lines += ["[[rule]]", f"toolName = {json.dumps(tool)}"]
    for key, value in match.items():
        if key in ("commandRegex", "argsPattern"):
            assert value is not None, f"{label}: pattern rejected"
            assert "'" not in value and "\n" not in value, value
            lines.append(f"{key} = '{value}'")
        else:
            lines.append(f"{key} = {json.dumps(value)}")
    lines += [f'decision = "{DECISION[decision]}"', f"priority = {priority or PRIORITY[decision]}"]
    if decision == "ask":
        lines.append(f"modes = {json.dumps(ASK_MODES if modes is None else modes)}")
    else:
        lines.append(f'denyMessage = "Blocked by organization policy ({NAME}: {reason or label})"')
    return "\n".join(lines) + "\n"


def command_pattern(rule):
    """One commandRegex for a command rule, or None when the loader would reject it.

    Matching is literal and case-sensitive on the JSON-encoded command, anchored at the start of
    each simple command: https://geminicli.com/docs/reference/policy-engine/
    """
    match = rule["match"]
    fold = rule["platforms"] == ["windows"] or any(is_cmdlet(c) for c in commands(rule))
    pattern = head(rule)
    if "args_any" in match:
        args = "|".join(_escape(a) for a in match["args_any"])
        pattern += rf"{JOIN}({args})(\s|=|:|\"|\\\")"
    elif "args_regex" in match:
        args, global_fold = args_pattern(match["args_regex"])
        fold = fold or global_fold
        pattern += args
    else:
        pattern += END
    return finish(pattern, fold, MAX_PATTERN)


def head(rule):
    """Alternation of a rule's command spellings, with .exe and PowerShell aliases where they apply."""
    spellings = []
    for command in commands(rule):
        program, *words = command.split()
        names = [program, *POWERSHELL_ALIASES.get(program, [])]
        first = "|".join(_escape(n) for n in names)
        first = f"({first})" if len(names) > 1 else first
        # Windows runs git.exe as git, and the name is matched literally.
        if runs_on_windows(rule) and not is_cmdlet(program):
            first += r"(\.exe|)"
        spellings.append(JOIN.join([first, *(_escape(w) for w in words)]))
    spellings = list(dict.fromkeys(spellings))
    return spellings[0] if len(spellings) == 1 else f"({'|'.join(spellings)})"


def args_pattern(regex):
    """Translate a canonical args regex (searched in the text after the command) to follow a head.

    Returns (pattern, case_insensitive). Each top-level alternative keeps its anchoring: "^" ties it
    to the first argument, a leading (^|\\s) to any argument, otherwise it may start anywhere, and
    "^\\s*$" is the bare command.
    """
    tokens = _TOKEN.findall(regex)
    fold = False
    while tokens and tokens[0] in ("(?i)", "(?s)"):
        fold = fold or tokens.pop(0) == "(?i)"
    parts = []
    for alt in _split_top(tokens):
        if alt in (["^", r"\s", "*", "$"], ["^", "$"]):
            parts.append(r"\"\x00")
        elif alt[:1] == ["^"]:
            body = _translate(alt[1:])
            # An alternative that accepts no arguments also matches the bare command.
            empty = re.fullmatch("".join(alt), "", re.S) is not None
            parts.append(rf"(\s{body}|\"\x00)" if empty else r"\s" + body)
        elif "".join(alt[:5]) in (r"(^|\s)", r"(?:^|\s)"):
            parts.append(JOIN + _translate(alt[5:]))
        else:
            parts.append(r"\s[^\x00]*" + _translate(alt))
    return (parts[0] if len(parts) == 1 else f"({'|'.join(parts)})"), fold


def _split_top(tokens):
    """Split a token list on its top-level "|"."""
    alts, depth = [[]], 0
    for tok in tokens:
        if tok.startswith("("):
            depth += 1
        elif tok == ")":
            depth -= 1
        elif tok == "|" and depth == 0:
            alts.append([])
            continue
        alts[-1].append(tok)
    return alts


def _translate(tokens):
    """Rewrite regex tokens for the JSON-encoded command string.

    Quotes and backslashes are escaped in JSON, "." and negated classes must not cross into the
    next argument (each top-level pair is wrapped in NUL), "$" is the closing quote, and "(X)?"
    becomes "(X|)" to stay clear of the loader's nested-quantifier check. RE2 has no lookahead, so
    a "$" inside a group of a pattern that also ends in "$" becomes empty: the closing quote would
    otherwise be required twice, and the final "$" still anchors the end.
    """
    out, folds = [], [False]
    depth, anchored = 0, tokens[-1:] == ["$"]
    skip = False
    for i, tok in enumerate(tokens):
        if skip:
            skip = False
            continue
        nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
        if tok.startswith("[") and len(tok) > 1:
            cls = _class(tok, folds[-1], double_backslash=True)
            skip = cls.startswith("(") and nxt in ("?", "??")
            out.append(cls[:-1] + "|)" if skip else cls)
        elif tok in ("(?:", "("):
            depth += 1
            folds.append(folds[-1])
            out.append("(")
        elif tok == "(?i:":
            depth += 1
            folds.append(True)
            out.append("(")
        elif tok == ")":
            depth -= 1
            folds.pop()
            skip = nxt in ("?", "??")
            out.append("|)" if skip else ")")
        elif tok == "^":
            continue
        elif tok == "$":
            out.append("" if depth and anchored else r"\"\x00")
        elif tok == ".":
            out.append(r"[^\x00]")
        elif tok == r"\S":
            out.append(r"[^\s\x00]")
        elif tok == r"\n":
            out.append(r"\\n")
        elif tok == "\\\\":
            out.append(r"\\\\")
        elif tok in ('"', r"\""):
            # The JSON form is two characters, so an optional quote is a group.
            skip = nxt in ("?", "??")
            out.append(r"(\\\"|)" if skip else r"\\\"")
        elif tok in ("'", r"\'"):
            out.append(r"\x27")
        elif folds[-1] and tok.isalpha():
            out.append(f"[{tok.lower()}{tok.upper()}]")
        else:
            out.append(tok)
    return "".join(out)


def _class(tok, fold, double_backslash=False):
    """Rewrite a character class: fold case, let a quote match its JSON escape, keep NUL out of a
    negated class, and (for canonical regexes) let a backslash match its two-character JSON form."""
    negated = tok.startswith("[^")
    body = tok[2 if negated else 1 : -1]
    items = re.findall(r"\\x\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\.|.", body, re.S)
    extra = []
    for i, item in enumerate(items):
        if fold and item.isalpha():
            ranged = (i >= 1 and items[i - 1] == "-") or (i + 2 < len(items) and items[i + 1] == "-")
            if ranged and i + 2 < len(items) and items[i + 1] == "-" and items[i + 2].isalpha():
                extra.append(f"{item.swapcase()}-{items[i + 2].swapcase()}")
            elif not ranged:
                extra.append(item.swapcase())
    backslash = double_backslash and not negated and "\\\\" in items
    if backslash:
        items = [x for x in items if x != "\\\\"]
    # A double quote is the two characters \" in the JSON subject, so a canonical class that
    # admits one becomes an alternation with that escape.
    quote = double_backslash and not negated and ('"' in items or r"\"" in items)
    if quote:
        items = [x for x in items if x not in ('"', r"\"")]
    if '"' in items or r"\"" in items:
        items = [r"\\" if x in ('"', r"\"") else x for x in items] + ['"']
    items = [r"\x27" if x == "'" else x for x in items]
    if negated and r"\x00" not in items:
        extra.append(r"\x00")
    rest = "".join(items + extra)
    cls = f"[{'^' if negated else ''}{rest}]"
    alts = ([r"\\\\"] if backslash else []) + ([r"\\\""] if quote else [])
    if alts:
        return f"({'|'.join(alts + ([cls] if rest else []))})" if rest or len(alts) > 1 else alts[0]
    return cls


def _escape(text):
    """Escape a literal command word or flag for the pattern."""
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", text)


def finish(pattern, fold, limit):
    """Apply case folding and the loader's restrictions, or return None if it would be skipped.

    A pattern with a repeated group trips the nested-quantifier heuristic, which is not needed for
    safety (RE2 is linear-time), so such a pattern gets an empty group after each "(" and spells
    case-insensitivity as classes, because "(?i)" would itself start a match for the heuristic.
    """
    candidate = "(?i)" + pattern if fold else pattern
    if NESTED_QUANTIFIER.search(candidate):
        if fold:
            pattern = "".join(
                _class(t, True) if t.startswith("[") and len(t) > 1
                else f"[{t.lower()}{t.upper()}]" if t.isalpha() else t
                for t in _TOKEN.findall(pattern)
            )
        candidate = "".join(
            t + "()" if t in ("(", r"\(") else t.replace("(", r"\x28") if t.startswith("[") else t
            for t in _TOKEN.findall(pattern)
        )
    try:
        re.compile(candidate)
    except re.error:
        return None
    if NESTED_QUANTIFIER.search(candidate) or len(candidate) > limit:
        return None
    return candidate


def path_core(path):
    """Regex pieces for a canonical path glob: (left context, prefix, rest of the path).

    The file tools do not expand "~" and take relative, absolute and Windows spellings as written,
    so the home directory is matched in every common spelling:
    https://github.com/google-gemini/gemini-cli/blob/v0.72.0/packages/core/src/utils/paths.ts
    """
    if path.startswith("~/**/"):
        left, start, rest = LEFT, HOME + SEP + r"([^\x00\"]*[/\\]|)", path[5:]
    elif path.startswith("~/"):
        left, start, rest = LEFT, HOME + SEP, path[2:]
    elif path.startswith("**/"):
        left, start, rest = LEFT[:-1] + r"/\\]", "", path[3:]
    else:
        left, start, rest = LEFT, SEP, path.lstrip("/")
    body = ""
    for part in re.split(r"(\*\*/|/\*\*$|\*|\?|/| )", rest):
        body += {
            "**/": r"([^\x00\"]*[/\\]|)", "/**": SEP, "*": r"[^/\\\s\"\x27\x00]*", "?": r"[^/\\\x00]",
            "/": SEP, " ": r"\\{0,2}\s",
        }.get(part, _escape(part))
    return left, start, body


def file_rules(groups):
    """Path rules grouped by decision and tool kind. Paths sharing a prefix (the home directory,
    any directory, root) share one alternation, split across rules to stay under the length limit."""
    blocks = []
    for (decision, kind), rules in sorted(groups.items(), key=lambda kv: (kv[0][0] != "deny", kv[0][1])):
        prefixes = {}
        for rule in rules:
            for path in rule["match"].get("path_any") or [rule["match"]["path"]]:
                left, start, body = path_core(path)
                if not path.endswith("/**"):
                    body += '"' if kind == "write" else RIGHT
                prefix = start if kind == "write" else left + start
                prefixes.setdefault(prefix, {}).setdefault(body, rule["id"])
        for prefix, bodies in prefixes.items():
            for chunk in _chunks(list(bodies), 1500 - len(prefix)):
                ids = sorted({bodies[b] for b in chunk})
                alt = f"{prefix}({'|'.join(chunk)})"
                label = f"{kind} paths: {', '.join(ids)}"
                if kind == "write":
                    # Anchored to file_path, so a path named inside the written content does not match.
                    pattern = finish(rf"\x00\"file_path\":\"([^\x00\"]*[/\\]|){alt}", True, 2048)
                    blocks.append(toml_rule(label, decision, WRITE_TOOLS, reason="sensitive file", argsPattern=pattern))
                elif kind == "read":
                    pattern = finish(alt, True, 2048)
                    blocks.append(toml_rule(label, decision, READ_TOOLS, ASK_MODES + ["plan"], "sensitive file", argsPattern=pattern))
                else:
                    # A file-tool rule does not cover the shell, so commands naming the path get their own rule.
                    pattern = finish(r"[^\x00]*" + alt, True, MAX_PATTERN)
                    blocks.append(toml_rule(label, decision, reason="sensitive file", commandRegex=pattern))
    return blocks


# A shell path rule matches any line naming the file, so a copy of a committed template into .env would read as a
# read of .env. The policy engine takes the highest-priority match, so this exact shape is asked instead, which is the
# vendor default for a shell command: https://geminicli.com/docs/reference/policy-engine/
TEMPLATE_COPY = (
    r"(cp|copy|Copy-Item)(\.exe|)\s+(-[^\s\x00\"]+\s+)*([^\s\x00\"\x27;&|<>]*[/\\]|)"
    r"\.env\.(example|sample|template|dist|defaults)\s+([^\s\x00\"\x27;&|<>]*[/\\]|)\.env\"\x00"
)


def template_copy_rule(path_rules):
    """An ask rule that outranks the shell .env deny for `cp .env.example .env`, or None without that deny."""
    shell_deny = path_rules.get(("deny", "shell"), [])
    if not any(r["match"].get("path") == "**/.env" for r in shell_deny):
        return None
    pattern = finish(TEMPLATE_COPY, True, MAX_PATTERN)
    return toml_rule("copy a .env template into .env", "ask", priority=PRIORITY["deny"] + 50, commandRegex=pattern)


def _chunks(items, size):
    """Split alternatives into groups whose joined length stays under size."""
    out, cur = [], []
    for item in items:
        if cur and len("|".join(cur + [item])) > size:
            out.append(cur)
            cur = []
        cur.append(item)
    return out + [cur] if cur else out


def tool_rules(values, domains):
    """Rules for whole tools (from controls) and the web_fetch exfil-domain denylist."""
    blocks = []
    for key, decision in values.items():
        if key == "mcp-servers":
            blocks.append(toml_rule(key, decision, "*", mcpName="*"))
        else:
            blocks.append(toml_rule(key, decision, key))
    for decision, hosts in sorted(domains.items()):
        alt = "|".join(_escape(h) for h in sorted(hosts))
        # web_fetch has no domain setting; URLs sit inside free-text arguments:
        # https://geminicli.com/docs/tools/web-fetch/
        pattern = finish(rf"https?://([^/\s\"\\@\x00]*[.@]|)({alt})([/:?#\s\"\\]|\x00)", True, 2048)
        blocks.append(toml_rule("exfil domains: " + ", ".join(sorted(hosts)), decision, "web_fetch", reason="exfil domain", argsPattern=pattern))
    return blocks

