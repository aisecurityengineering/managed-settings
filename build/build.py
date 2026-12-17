"""Render every harness's baseline files from build/rules.

    uv run build/build.py          write <harness>/<tier>/... for every registered renderer
    uv run build/build.py --check  exit 1 if a committed file differs from a fresh build
    uv run build/build.py --budget-report FILE
                                   write every rule over the glob pattern budget to FILE, render nothing
"""

import argparse
import json
import sys
import tomllib
from pathlib import Path

import yaml

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parent))

from common import (  # noqa: E402
    DECISIONS, GLOB_UNRENDERED, MAX_PATTERNS_PER_RULE, OVER_BUDGET, PATTERN_COUNTS, RENDERED, TIERS, UNRENDERED,
    commands_table, fill_markers, regex_to_globs, tiers_table,
)
from harnesses import RENDERERS  # noqa: E402

BUILD = Path(__file__).parent
ROOT = BUILD.parent


def load():
    """Load the command rules (all families, in file order) and the controls."""
    rules = []
    for path in sorted((BUILD / "rules" / "commands").glob("*.yaml")):
        rules += yaml.safe_load(path.read_text())["rules"]
    controls = yaml.safe_load((BUILD / "rules" / "controls.yaml").read_text())
    return rules, controls


def check_monotonic(rules, controls):
    """Fail unless every tier is at least as strict as the one before it.

    A rule's decision may only rise (none -> ask -> deny), and a key a control writes in one tier
    must still be written in every stricter tier, unless that tier lists it under "superseded" (a
    stricter key in the same control makes it moot, such as hardening a tool strict turns off).
    """
    errors = []
    seen = set()
    for rule in rules:
        if rule["id"] in seen:
            errors.append(f"duplicate rule id {rule['id']}")
        seen.add(rule["id"])
        ranks = [DECISIONS.index(rule["decision"][t]) for t in TIERS]
        if ranks != sorted(ranks):
            errors.append(f"{rule['id']}: decisions loosen across tiers")
    for control in controls["controls"]:
        for harness, entry in control["harnesses"].items():
            written = [set(entry.get("set", {}).get(t, {})) for t in TIERS]
            for looser, stricter, tier in zip(written, written[1:], TIERS[1:]):
                dropped = looser - stricter - set(entry.get("superseded", {}).get(tier, ()))
                if dropped:
                    errors.append(f"{control['id']} {harness}: {tier} drops {sorted(dropped)}")
    return errors


def validate(path, content):
    """Parse a rendered file so a syntax error fails the build rather than a deployment."""
    if path.endswith((".json", ".jsonc")):
        json.loads(content)
    elif path.endswith(".toml"):
        tomllib.loads(content)


def budget_report(rules):
    """Markdown listing every rule over the budget on a glob harness, by family, with its largest count."""
    by_rule = {r["id"]: r for r in rules}
    worst = {}
    for harness, tier, rule_id, counts in OVER_BUDGET:
        for tool, count in counts.items():
            key = (rule_id, harness if tool == harness else f"{harness} {tool}")
            worst[key] = max(worst.get(key, 0), count)
    lines = [
        "# Glob pattern budget report", "",
        f"Rules emitting more than {MAX_PATTERNS_PER_RULE} patterns per tool on a glob harness (largest tier).",
        "\"hand globs\" marks a rule whose hand-written globs list is itself over budget.", "",
    ]
    families = {}
    for (rule_id, tool), count in worst.items():
        families.setdefault(rule_id.split(".")[0], {}).setdefault(rule_id, {})[tool] = count
    for family in sorted(families):
        lines += [f"## {family}", "", "| Rule | Max | Per tool | Hand globs |", "|---|---|---|---|"]
        for rule_id, tools in sorted(families[family].items(), key=lambda kv: -max(kv[1].values())):
            cells = ", ".join(f"{t} {c}" for t, c in sorted(tools.items()))
            hand = "yes" if "globs" in by_rule[rule_id]["match"] else ""
            lines.append(f"| `{rule_id}` | {max(tools.values())} | {cells} | {hand} |")
        lines.append("")
    glob_harnesses = {h for h, *_ in OVER_BUDGET} | {h for h, _ in PATTERN_COUNTS}
    lines += ["## Not expressible as globs today", "", "| Rule | Harnesses | Regex expansion |", "|---|---|---|"]
    unrendered = {}
    for harness in sorted(glob_harnesses):
        for rule_id in UNRENDERED.get(harness, ()):
            unrendered.setdefault(rule_id, []).append(harness)
    for rule_id, harnesses in sorted(unrendered.items()):
        regex = by_rule[rule_id]["match"].get("args_regex")
        expanded = regex and regex_to_globs(regex)
        lines.append(f"| `{rule_id}` | {', '.join(harnesses)} | {len(expanded) if expanded else 'n/a'} |")
    return "\n".join(lines) + "\n"


def print_counts():
    """Print the command patterns each glob harness emits per tier."""
    for (harness, tier), counts in sorted(PATTERN_COUNTS.items()):
        tools = ", ".join(f"{t} {c}" for t, c in sorted(counts.items()) if t != harness)
        print(f"{harness} {tier}: {sum(counts.values())} command patterns" + (f" ({tools})" if tools else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare against committed files, write nothing")
    parser.add_argument("--budget-report", metavar="FILE", help="report rules over the glob budget, write nothing else")
    args = parser.parse_args()

    rules, controls = load()
    errors = check_monotonic(rules, controls)
    outputs = {}
    for harness, renderer in RENDERERS.items():
        for tier in TIERS:
            for rel, content in renderer.render(tier, rules, controls).items():
                path = f"{harness}/{tier}/{rel}"
                try:
                    validate(path, content)
                except (ValueError, tomllib.TOMLDecodeError) as exc:
                    errors.append(f"{path}: does not parse: {exc}")
                outputs[path] = content
        breakdown = ROOT / harness / "BREAKDOWN.md"
        if breakdown.is_file():
            text = fill_markers(breakdown.read_text(), "tiers", tiers_table(controls, harness))
            classifier = getattr(renderer, "CLASSIFIER", False)
            text = fill_markers(text, "commands", commands_table(rules, classifier=classifier, harness=harness))
            # Rules whose arguments no glob can express are as absent as glob_unrendered ones.
            skipped = {r: "its arguments cannot be expressed as a glob" for r in UNRENDERED.get(harness, ())}
            skipped |= GLOB_UNRENDERED.get(harness, {})
            body = "\n".join(f"- `{rule_id}`: {reason}" for rule_id, reason in sorted(skipped.items()))
            outputs[f"{harness}/BREAKDOWN.md"] = fill_markers(text, "glob-unrendered", body or "- none")

    print_counts()
    if args.budget_report:
        Path(args.budget_report).write_text(budget_report(rules))
        print(f"{len({r for _, _, r, _ in OVER_BUDGET})} rules over budget, report in {args.budget_report}")
        return
    errors += sorted({f"{h}: {r} emits more than {MAX_PATTERNS_PER_RULE} patterns" for h, _, r, _ in OVER_BUDGET})

    if errors:
        sys.exit("build failed:\n  " + "\n  ".join(errors))

    stale = [p for p, c in outputs.items() if not (ROOT / p).is_file() or (ROOT / p).read_text() != c]
    if args.check:
        if stale:
            sys.exit("out of date, run uv run build/build.py:\n  " + "\n  ".join(stale))
        print(f"{len(outputs)} files up to date")
        return
    for path in stale:
        (ROOT / path).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / path).write_text(outputs[path])
    print(f"{len(outputs)} files rendered, {len(stale)} changed")
    for harness, ids in sorted(UNRENDERED.items()):
        print(f"{harness}: {len(ids)} rules not expressible: {', '.join(sorted(ids))}")


if __name__ == "__main__":
    main()
