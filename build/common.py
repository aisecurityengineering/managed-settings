"""Helpers shared by the renderers: rule selection, command spellings and argument globs.

A glob here uses "*" for "any text, spaces included" and "\\*" for a literal star, which is the
syntax most harnesses with prefix or wildcard rules accept. A renderer translates further if needed.
"""

import re
from collections import defaultdict
from re import _constants as sre
from re import _parser as sre_parse

# The project name, as generated files, rule reasons and policy file names spell it.
NAME = "managed-settings"
TIERS = ("lenient", "balanced", "strict")
DECISIONS = ("none", "ask", "deny")

# Rules a harness could not express, by harness, for the build summary and the BREAKDOWN limitations.
UNRENDERED: dict[str, set[str]] = defaultdict(set)

# A glob harness may emit at most this many patterns per rule and tool. A rule whose expansion is
# larger needs a short hand-written "globs" list, or "glob_unrendered: <reason>" to leave it out.
MAX_PATTERNS_PER_RULE = 8
# Rules left out of glob harnesses on purpose, harness -> {rule id: reason}, for the BREAKDOWN limitations.
GLOB_UNRENDERED: dict[str, dict[str, str]] = defaultdict(dict)
# Rules over the budget: (harness, tier, rule id, {tool: count}).
OVER_BUDGET: list[tuple[str, str, str, dict[str, int]]] = []
# Rules a renderer reports as written, (harness, tier) -> {rule id: decision}, for its commands table.
RENDERED: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
# Command patterns emitted, (harness, tier) -> {tool: count}, for the build summary.
PATTERN_COUNTS: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: defaultdict(int))

# Programs that only exist on POSIX systems, so a rule naming them needs no PowerShell form.
POSIX_ONLY = {
    "nc", "nc.openbsd", "nc.traditional", "netcat", "cryptcat", "sbd", "pwncat", "pwncat-cs", "fdesetup",
    "docker-credential-osxkeychain", "docker-credential-secretservice", "docker-credential-pass", "rdesktop",
    "xfreerdp", "xfreerdp3", "lftp", "ncftp", "ncftpput", "impacket-secretsdump", "impacket-dpapi", "launchctl",
    "diskutil", "systemctl", "service", "crontab", "journalctl", "apt", "apt-get", "dpkg", "brew", "csrutil", "spctl",
    "osascript", "security", "chattr", "iptables", "mkfs", "defaults", "tccutil",
}

# PowerShell aliases of the cmdlets the rules name, alias -> cmdlet.
POWERSHELL_ALIASES = {
    "rm": "Remove-Item", "del": "Remove-Item", "ri": "Remove-Item", "rd": "Remove-Item", "erase": "Remove-Item",
    "rmdir": "Remove-Item", "iex": "Invoke-Expression", "iwr": "Invoke-WebRequest", "irm": "Invoke-RestMethod",
    "icm": "Invoke-Command", "saps": "Start-Process", "start": "Start-Process", "cp": "Copy-Item",
    "copy": "Copy-Item",
}

MAX_GLOBS = 64
_WILD, _BOL, _EOL, _TOK = "\x00", "\x01", "\x02", "\x04"
_LONG_FLAG = r"(--[A-Za-z][\w-]+|-[A-Za-z][\w-]{2,})"
_QUOTES = set("'\"`")
_FILE_PREFIX = re.compile(r"^([\w.-]+\.(?:json|jsonc|toml)):(.+)$")
_CMDLET = re.compile(r"^[A-Z][a-z]+-[A-Z]\w*$")


def select(rules, tier, *, classifier):
    """Return (rule, decision) for every rule active in `tier`.

    Rules scoped "no-classifier" are dropped for harnesses whose auto mode already sends commands
    to a model reviewer, because the reviewer covers what those rules approximate.
    """
    picked = []
    for rule in rules:
        decision = rule["decision"][tier]
        if decision == "none" or (classifier and rule["scope"] == "no-classifier"):
            continue
        picked.append((rule, decision))
    return picked


def budgeted(harness, tier, rule, patterns):
    """Apply the per-rule pattern budget on a glob harness and count what is emitted.

    Returns the patterns to render, or None for a rule marked "glob_unrendered". A rule over
    MAX_PATTERNS_PER_RULE in any tool is recorded in OVER_BUDGET, which fails the build. Patterns
    written as Tool(...) are counted per tool; bare patterns count under the harness name.
    """
    if "glob_unrendered" in rule:
        GLOB_UNRENDERED[harness][rule["id"]] = rule["glob_unrendered"]
        return None
    counts = defaultdict(int)
    for pattern in patterns:
        tool = re.match(r"^(\w+)\(", pattern)
        counts[tool[1] if tool else harness] += 1
    if max(counts.values(), default=0) > MAX_PATTERNS_PER_RULE:
        OVER_BUDGET.append((harness, tier, rule["id"], dict(counts)))
    for tool, count in counts.items():
        PATTERN_COUNTS[harness, tier][tool] += count
    return patterns


def commands(rule):
    """Every command spelling of a rule: command or command_any, with each alias swapped in as the program."""
    match = rule["match"]
    base = match.get("command_any") or [match["command"]]
    out = list(base)
    for alias in match.get("aliases", []):
        out += [" ".join([alias, *cmd.split()[1:]]) for cmd in base]
    return list(dict.fromkeys(out))


def runs_on_windows(rule):
    """True when the rule's platforms include Windows."""
    return bool({"all", "windows"} & set(rule["platforms"]))


def is_cmdlet(command):
    """True for a PowerShell Verb-Noun cmdlet, which no POSIX shell can run."""
    return bool(_CMDLET.match(command.split()[0]))


def exe_variants(command):
    """The command and its program with a .exe suffix, for harnesses that match the literal name."""
    program, _, rest = command.partition(" ")
    return [command, f"{program}.exe {rest}".rstrip()]


def glob_forms(rule):
    """A rule's hand-picked whole-command globs for the budgeted glob harnesses, or None.

    They replace the command-by-argument expansion there and get no .exe or alias spellings, so a
    rule too wide for MAX_PATTERNS_PER_RULE keeps its most common real-world forms. Regex harnesses
    ignore them.
    """
    return rule["match"].get("glob_forms")


def arg_globs(rule, *, bare_trailing_star=True):
    """Return the argument globs a rule needs after its command, or None if it cannot be expressed.

    "*" means any arguments and "" the bare command alone. A rule's own hand-written `globs` list
    wins (an empty list marks a rule globs cannot express); args_any gives one glob per flag
    position; args_regex is otherwise expanded by regex_to_globs. With bare_trailing_star, "X *"
    is taken to also match bare "X", so the bare form is not emitted separately.
    """
    match = rule["match"]
    if "globs" in match:
        return _dedupe(match["globs"], bare_trailing_star) or None
    if "args_any" in match:
        globs = []
        for arg in match["args_any"]:
            if arg.startswith("--") or (arg.startswith("-") and len(arg) > 2):
                globs.append(f"*{arg}*")
            else:
                # A short flag or word must be a whole token, or "-f" would also hit "feat-fix".
                globs += [f"{arg} *", f"* {arg} *", f"* {arg}"]
        return _dedupe(globs, bare_trailing_star)
    if "args_regex" in match:
        globs = regex_to_globs(match["args_regex"])
        globs = globs and _dedupe(globs, bare_trailing_star)
        # A regex that only expands to "any arguments" was widened past its meaning.
        return globs if globs and globs != ["*"] and len(globs) <= MAX_GLOBS else None
    return ["*"]


def needs_argument(rule, glob):
    """True when glob is "<stem> *" and the rule's args_regex rejects the bare stem.

    Several harnesses let "X *" also match bare "X", so "install *" would catch a plain lockfile
    "npm install" that the canonical regex leaves open; the renderer then spells "one or more".
    """
    regex = rule["match"].get("args_regex")
    if regex is None or not glob.endswith(" *"):
        return False
    stem = glob[:-2]
    if not re.search(r"(?<!\\)[*?]", stem):
        return not re.search(regex, stem)
    # A wildcard inside the stem ("*remote.*url") stands for a key segment; the stem is tested with the
    # first stand-in that makes it mean the rule once a value follows.
    for filler in ("x.", "x.i"):
        sample = re.sub(r"(?<!\\)[*?]", filler, stem.lstrip("*"))
        if re.search(regex, sample + " value"):
            return not re.search(regex, sample)
    return False


def regex_to_globs(pattern):
    """Expand an args regex into globs over the argument string, or None when that is not possible.

    Literal alternations and optional groups are enumerated; repeats, negated classes and wide
    character classes become "*" (a slight widening); optional quotes are dropped, so a quoted
    spelling is only caught where a "*" already stands. Lookarounds and back-references fail.
    """
    try:
        parsed = sre_parse.parse(pattern)
    except re.error:
        return None
    variants = _expand(list(parsed))
    if variants is None:
        return None
    globs = []
    for v in variants:
        if _BOL in v[1:] or _EOL in v[:-1]:
            continue  # an anchor in the middle can never match, so this branch is dead
        if _TOK in v:
            # A run of non-space characters becomes "*" only at the start or end of a word; inside
            # one ("-[a-z]*f") "*" would reach into other words, so that spelling is dropped.
            if re.search(f"[^ {_WILD}{_BOL}]{_TOK}+[^ {_WILD}{_EOL}]", v):
                continue
            v = v.replace(_TOK, _WILD)
        anchored, ended = v.startswith(_BOL), v.endswith(_EOL)
        body = re.sub(r"\s+", " ", v.strip(_BOL + _EOL))
        body = body.lstrip(" ") if anchored else _WILD + body
        body = body.rstrip(" ") if ended else body + _WILD
        # A long flag at either edge is matched as a substring ("*--force*"), like args_any.
        body = re.sub(f"^({_WILD} ?)?(?={_LONG_FLAG})", _WILD, body)
        body = re.sub(f"(?<=[ {_WILD}])({_LONG_FLAG})( {_WILD}|{_WILD})?$", lambda m: m[1] + _WILD, body)
        body = re.sub(_WILD + "+", _WILD, body.replace("*", "\\*")).replace(_WILD, "*")
        globs.append(body)
    return list(dict.fromkeys(globs)) or None


def _expand(items):
    """Enumerate the strings a parsed regex sequence can produce, using the internal markers."""
    out = [""]
    for op, av in items:
        part = _expand_one(op, av)
        if part is None:
            return None
        out = [a + b for a in out for b in part]
        if len(out) > 4096:
            return None
    return out


def _expand_one(op, av):
    if op is sre.LITERAL:
        return [chr(av)]
    if op in (sre.NOT_LITERAL, sre.ANY):
        return [_WILD]
    if op is sre.IN:
        return _expand_class(av)
    if op is sre.BRANCH:
        out = []
        for branch in av[1]:
            sub = _expand(list(branch))
            if sub is None:
                return None
            out += sub
        return _unquoted(out)
    if op is sre.SUBPATTERN:
        return _expand(list(av[-1]))
    if op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
        lo, hi, sub = av
        inner = _expand(list(sub))
        if inner is None:
            return None
        if all(s == " " for s in inner):
            return [" "] if lo else ["", " "]
        if hi == 1:
            return [""] if all(set(s) <= _QUOTES for s in inner) else ["", *inner]
        if len(sub) == 1 and sub[0][0] is sre.LITERAL:
            return inner if lo else ["", *inner]
        if _spaceless(list(sub)):
            return [_TOK] if lo else ["", _TOK]
        # Keep a separator the repeated group always ends or starts with, so "(-x\s+)*y" stays "* y".
        tail = " " if all(v.endswith(" ") for v in inner) else ""
        head = " " if all(v.startswith(" ") for v in inner) else ""
        if lo == 0:
            return ["", head + _WILD + tail]
        return list(dict.fromkeys(v + _WILD + tail for v in inner))
    if op is sre.AT:
        if av in (sre.AT_BEGINNING, sre.AT_BEGINNING_STRING):
            return [_BOL]
        if av in (sre.AT_END, sre.AT_END_STRING):
            return [_EOL]
        return [""]
    return None


def _spaceless(items):
    """True for a single character or class that can never match whitespace (\\S, [^/\\s], [a-z])."""
    if len(items) != 1:
        return False
    op, av = items[0]
    if op is sre.LITERAL:
        return not chr(av).isspace()
    if op is not sre.IN:
        return False
    spaces = {9, 10, 11, 12, 13, 32}
    negated = (sre.NEGATE, None) in av
    members = [x for x in av if x[0] is not sre.NEGATE]
    if negated:
        return any(o is sre.CATEGORY and v == sre.CATEGORY_SPACE for o, v in members) or spaces <= {
            v for o, v in members if o is sre.LITERAL}
    for o, v in members:
        if o is sre.LITERAL and v in spaces:
            return False
        if o is sre.RANGE and any(v[0] <= c <= v[1] for c in spaces):
            return False
        if o is sre.CATEGORY and v not in (sre.CATEGORY_WORD, sre.CATEGORY_DIGIT, sre.CATEGORY_NOT_SPACE):
            return False
    return True


def _expand_class(av):
    if av == [(sre.CATEGORY, sre.CATEGORY_SPACE)]:
        return [" "]
    out = []
    for op, v in av:
        if op is sre.LITERAL:
            out.append(" " if chr(v).isspace() else chr(v))
        elif op is sre.CATEGORY and v == sre.CATEGORY_SPACE:
            out.append(" ")
        else:
            return [_WILD]
    return _unquoted(list(dict.fromkeys(out))) if len(out) <= 4 else [_WILD]


def _unquoted(variants):
    """Drop quote-only alternatives when another remains: quoted spellings are not enumerated."""
    kept = [v for v in variants if not (v and set(v) <= _QUOTES)]
    return kept or variants


def _glob_regex(glob):
    parts = re.split(r"(?<!\\)\*", glob)
    return re.compile(".*".join(re.escape(p.replace("\\*", "*")) for p in parts), re.S)


def _dedupe(globs, bare_trailing_star):
    """Drop globs another glob in the list already matches."""
    globs = list(dict.fromkeys(globs))
    if "*" in globs:
        return ["*"]
    dropped = set()
    for g in globs:
        text = g.replace("\\*", "\x03").replace("*", "\x00").replace("\x03", "*")
        for other in globs:
            if other == g or other in dropped:
                continue
            candidates = [other]
            if bare_trailing_star and other.endswith(" *") and other.count("*") == 1:
                candidates.append(other[:-2])
            if any(_glob_regex(c).fullmatch(text) for c in candidates):
                dropped.add(g)
                break
    return [g for g in globs if g not in dropped]


def control_values(controls, harness, tier, file=None):
    """Return {key path: value} that the controls write for one harness, tier and (optional) file.

    Paths prefixed "<file>:" belong to that file only; unprefixed paths belong to file=None.
    """
    out = {}
    for control in controls["controls"]:
        entry = control["harnesses"].get(harness, {})
        for path, value in entry.get("set", {}).get(tier, {}).items():
            prefixed = _FILE_PREFIX.match(path)
            target, key = prefixed.groups() if prefixed else (None, path)
            if target == file:
                # Two controls writing one list key (a shared rule list) are merged, not overwritten.
                current = out.get(key)
                if isinstance(current, list) and isinstance(value, list):
                    value = current + [v for v in value if v not in current]
                out[key] = value
    return out


def set_path(doc, path, value):
    """Write value at a dotted path (segments with dots go in ["..."]), merging lists by union."""
    keys = [a or b for a, b in re.findall(r'\["([^"]+)"\]|([^.\[\]]+)', path)]
    for key in keys[:-1]:
        doc = doc.setdefault(key, {})
    current = doc.get(keys[-1])
    if isinstance(current, list) and isinstance(value, list):
        value = current + [v for v in value if v not in current]
    doc[keys[-1]] = value


def tiers_table(controls, harness):
    """Markdown table of every control this harness writes, one plain-language cell per tier.

    A tier that writes no key for the control shows "default". A control's "label" overrides its
    harness-neutral tier text where that text does not fit the harness. An entry whose keys the renderer
    writes from the rules (no "set") gets a row from its "label" tiers and its "keys" list.
    """
    lines = ["| Area | Setting | " + " | ".join(TIERS) + " | Keys |", "|---|---|" + "---|" * len(TIERS) + "---|"]
    last = None
    for control in controls["controls"]:
        entry = control["harnesses"].get(harness, {})
        written = entry.get("set") or {}
        if written:
            keys = sorted({k.split(":")[-1] for values in written.values() for k in values})
        elif "keys" in entry:
            written, keys = entry["label"], entry["keys"]
        else:
            continue
        cells = [
            (entry.get("label") or {}).get(t) or control["tiers"][t] if t in written else "default" for t in TIERS
        ]
        area = controls["categories"][control["category"]] if control["category"] != last else ""
        last = control["category"]
        lines.append(f"| {area} | {control['name']} | " + " | ".join(cells) + " | " + ", ".join(f"`{k}`" for k in keys) + " |")
    return "\n".join(lines)


def commands_table(rules, *, classifier, harness=None):
    """Markdown table of deny and ask rule counts per command family and tier.

    A harness whose renderer reports what it wrote in RENDERED is counted from that; otherwise every rule
    the tier selects is counted.
    """
    lines = ["| Family | " + " | ".join(TIERS) + " |", "|---|" + "---|" * len(TIERS)]
    families = list(dict.fromkeys(r["id"].split(".")[0] for r in rules))
    for family in families:
        cells = []
        for tier in TIERS:
            written = RENDERED.get((harness, tier))
            chosen = written.items() if written is not None else (
                (r["id"], d) for r, d in select(rules, tier, classifier=classifier))
            picked = [d for rule_id, d in chosen if rule_id.split(".")[0] == family]
            counts = [f"{picked.count(d)} {d}" for d in ("deny", "ask") if picked.count(d)]
            cells.append(", ".join(counts) or "none")
        lines.append(f"| {family.replace('-', ' ')} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def fill_markers(text, name, body):
    """Replace the text between <!-- name:start --> and <!-- name:end --> with body."""
    pattern = re.compile(rf"(<!-- {name}:start -->\n)(?:.*?\n)?(<!-- {name}:end -->)", re.S)
    return pattern.sub(lambda m: m[1] + body + "\n" + m[2], text)
