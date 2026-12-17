# build

`build.py` renders every harness's files from one harness-neutral rule set. The generated files are committed, so
users never need to run it; it is here for transparency, maintenance and drift checks.

Each harness folder has a hand-written `README.md` (setup for the reader) and a `BREAKDOWN.md` (technical detail).
The build fills only the marked tables in `BREAKDOWN.md` and never touches a README.

```
uv run build/build.py           # write <harness>/<tier>/... and refresh the BREAKDOWN tables
uv run build/build.py --check   # exit 1 if any committed file differs from a fresh build
```

PyYAML is the only dependency (`pyproject.toml`).

## How it works

1. Load `rules/commands/*.yaml` (command, file and domain rules) and `rules/controls.yaml` (every other setting).
2. Check the tiers are monotonic: a rule's decision only rises lenient -> balanced -> strict (`none` -> `ask` ->
   `deny`), and a key a control writes in one tier is still written in every stricter tier unless that tier lists
   it under `superseded`. Duplicate ids fail.
3. Call each renderer in `harnesses/` once per tier. A renderer is a module with
   `render(tier, rules, controls) -> {relative path: content}`, registered in `harnesses/__init__.py`.
4. Parse every JSON, JSONC and TOML output, so a syntax error fails the build rather than a deployment.
5. Fill the `<!-- tiers:start -->`, `<!-- commands:start -->` and `<!-- glob-unrendered:start -->` sections in each
   harness BREAKDOWN.md.

Per-harness quirks (for example, duplicating Bash rules as PowerShell rules) live in the renderer as a function with
a one-line link to the vendor doc above it. Shared matching helpers are in `common.py`. Rules a harness cannot
express are printed after a build.

## Command rule format

One file per family in `rules/commands/`, each with a `family`, a `summary` and a list of `rules`:

```yaml
- id: cloud-aws.ssm-get-parameter-decrypt
  match:
    command_any: [aws ssm get-parameter, aws ssm get-parameters]
    args_any: [--with-decryption]
  decision: {lenient: deny, balanced: deny, strict: deny}
  scope: core
  platforms: [all]
  why: Decrypts SecureString parameters into the agent's context.
```

| Field | Meaning |
|---|---|
| `id` | `<family>.<name>`, unique |
| `match` | `command` or `command_any`, optional `aliases`; argument filters `args_any`, `args_regex`, `globs`, `keywords`, `glob_forms`; or `path` / `path_any` with `access` (`read`, `write`, `readwrite`) for files; or `domain` |
| `decision` | `none`, `ask` or `deny` per tier |
| `scope` | `core`, or `no-classifier` for rules dropped on harnesses that send every shell command to a model reviewer |
| `platforms` | `all`, `posix`, `linux`, `macos`, `windows` |
| `why` | One or two sentences: why the action is dangerous |

`args_regex` is used where a harness supports regex; `globs` is the fallback for glob-only harnesses.
A glob harness emits at most 8 patterns per rule per tool. A rule over that budget gets `glob_forms`, a short list of
whole-command globs (no .exe or alias spellings added) picked for the most common real-world forms, or
`glob_unrendered: <reason>`, which leaves it out of the glob harnesses and lists it in their BREAKDOWN.md limitations. A rule must be
destructive and irreversible, a known attacker technique, secret exposure or exfiltration, or privilege and
persistence. Reversible or merely unpleasant actions get no rule.

## Adding a command rule

1. Add the rule to the right family file.
2. Run `uv run build/build.py`, then review the diff in every harness folder.
3. Run `uv run build/build.py --check` before committing.

## Adding a control

Controls are every setting that is not a command, file or domain rule. Each entry in `rules/controls.yaml` has an
`id`, `name`, `intent`, plain-language `tiers`, and per harness:

- `support`: `native`, `admin-console`, `user-level-only`, `built-in` or `not-supported`;
- `set`: tier -> `{dotted.key.path: value}`, exactly what the renderer writes (prefix with `file.json:` when the
  harness writes several files);
- optional `label`, `readme`, `since` and `notes` for the harness BREAKDOWN.md tables;
- optional `superseded`: tier -> keys that tier drops because a stricter key in the same control makes them moot
  (Gemini CLI strict denies the browser agent instead of hardening it).

Only write a value at least as secure as the vendor default, and leave a key out when it would only restate it.
Only add a control with a concrete security effect, or one that stops vendor training or transcript sharing beyond
inference; housekeeping, telemetry and feature toggles are never set.
