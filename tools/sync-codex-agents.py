#!/usr/bin/env python3
"""Generate the Codex agent files from the Claude Code agent files.

`.claude/agents/NAME.md` is the one source of a role. For each of them this script writes
`.codex/agents/NAME.toml` with three keys: `name` and `description` from the front matter, and
`developer_instructions`, the Markdown body after the front matter, unchanged. It sets no model, no
reasoning effort and no feature switch. A `.toml` whose `.md` is gone is removed.

    python3 -I tools/sync-codex-agents.py           write the files
    python3 -I tools/sync-codex-agents.py --check   write nothing; exit 1 and list each file as
                                                    `differs:`, `missing:` or `extra:`

`--check` reads each file back as TOML and compares the three strings, so a file that Codex would
read differently fails even when its text looks alike. The repository root is the parent of this
script's folder. Standard library only.
"""
import glob
import json
import os
import sys

try:
    import tomllib
except ImportError:  # Python before 3.11
    tomllib = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = ".claude/agents"
TARGET = ".codex/agents"
KEYS = ("name", "description", "developer_instructions")


def scalar(front, key, source):
    """The one-line value of `key` in the front matter, without its YAML quotes."""
    for line in front.split("\n"):
        if line.startswith(key + ":"):
            value = line[len(key) + 1:].strip()
            if len(value) > 1 and value[0] == '"' and value[-1] == '"':
                return json.loads(value)
            if len(value) > 1 and value[0] == "'" and value[-1] == "'":
                return value[1:-1].replace("''", "'")
            if value and value[0] not in "|>[{&*!":
                return value
            break
    sys.exit(f"{source}: the front matter needs `{key}` as a one-line value")


def role(source):
    """The three strings of one agent file of Claude Code."""
    with open(os.path.join(ROOT, source), encoding="utf-8") as handle:
        text = handle.read()
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        sys.exit(f"{source}: no front matter")
    front, body = text[4:].split("\n---\n", 1)
    values = {"name": scalar(front, "name", source), "description": scalar(front, "description", source),
              "developer_instructions": body}
    if values["name"] != os.path.basename(source)[:-len(".md")]:
        sys.exit(f"{source}: `name` must equal the file name")
    return values


def basic_string(value):
    """`value` as a TOML basic string on one line. JSON escapes are TOML escapes; TOML also forbids a raw DEL."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007F")


def render(source, values):
    head = f"# Generated from {source} by `python3 -I tools/sync-codex-agents.py`. Do not edit; edit the .md file.\n"
    return head + "".join(f"{key} = {basic_string(values[key])}\n" for key in KEYS)


def load(text):
    """The keys of a generated file, or None when it does not read as one."""
    try:
        if tomllib:
            return tomllib.loads(text)
        # Without tomllib: the subset this script writes, one `key = "basic string"` per line.
        values = {}
        for line in text.split("\n"):
            if line and not line.startswith("#"):
                key, value = line.split(" = ", 1)
                values[key] = json.loads(value)
        return values
    except ValueError:
        return None


def main(arguments):
    if arguments not in ([], ["--check"]):
        sys.exit("usage: sync-codex-agents.py [--check]")
    check = bool(arguments)
    wanted = {}
    for path in sorted(glob.glob(os.path.join(ROOT, SOURCE, "*.md"))):
        name = os.path.basename(path)[:-len(".md")]
        wanted[f"{TARGET}/{name}.toml"] = (f"{SOURCE}/{name}.md", role(f"{SOURCE}/{name}.md"))
    present = {f"{TARGET}/{os.path.basename(path)}" for path in glob.glob(os.path.join(ROOT, TARGET, "*.toml"))}
    problems = []
    for target, (source, values) in wanted.items():
        text = render(source, values)
        if load(text) != values:
            sys.exit(f"{source}: the generated TOML does not give the three strings back")
        current = None
        if target in present:
            with open(os.path.join(ROOT, target), encoding="utf-8", newline="") as handle:
                current = handle.read()
        if check:
            if current is None:
                problems.append(f"missing: {target}")
            elif load(current) != values or current.split("\n", 1)[0] != text.split("\n", 1)[0]:
                problems.append(f"differs: {target}")
        elif current != text:
            os.makedirs(os.path.join(ROOT, TARGET), exist_ok=True)
            with open(os.path.join(ROOT, target), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
            print(f"wrote {target}")
    for target in sorted(present - set(wanted)):
        if check:
            problems.append(f"extra: {target}")
        else:
            os.remove(os.path.join(ROOT, target))
            print(f"removed {target}")
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
