#!/usr/bin/env python3
"""List changes that weaken the harness: removed deny rules, protected paths, approvals, reviews,
stages, hook registrations or contract tests, added exempt roles, and changes to the guard itself.

  check-harness-ratchet.py --staged                compare the Git index with HEAD (pre-commit)
  check-harness-ratchet.py --base REF              compare the working tree with REF (CI, manual)
  check-harness-ratchet.py --base REF --head REF2  compare commit REF2 with REF, read from Git only

A change is judged by the guard as it was before the change: the pre-commit hook runs the copy of
this script from HEAD, and the base workflow runs the copy from the base branch with --head.

Each finding is one line on stdout, `WEAKENING <rule>: <path>: <entry>`. Additions never count.
Exit 0 without findings, or with findings when HARNESS_ALLOW_WEAKENING is 1 (the engineer's
acknowledgement, printed as ACKNOWLEDGED); 1 with findings and no acknowledgement; 2 on a usage or
Git error. Run with `python3 -I`. Standard library only; it never calls the harness binary, so it
works when the binary is stale. Rule definitions: docs/development/task-workflow.md § Retrospective
and policy repair.
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

# `python3 -I` drops the script's folder from the import path; the module lives next to it.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness_policy  # noqa: E402

POLICY = "tools/harness/harness.json"
FRAGMENTS = "tools/harness/policy"
SETTINGS = ".claude/settings.json"
PRE_COMMIT = ".pre-commit-config.yaml"
WORKFLOW = ".github/workflows/harness.yml"
RATCHET_WORKFLOW = ".github/workflows/harness-ratchet.yml"
# The guard itself: a change to one of these is judged as weakening (rule `ratchet`).
GUARD_FILES = ("tools/check-harness-ratchet.py", "tools/harness_policy.py", RATCHET_WORKFLOW)
TESTS = (
    "tools/harness/tests/contracts.rs",
    "tools/harness-cli/crates/harness-cli/tests/contracts.rs",
    "tools/harness-cli/crates/harness-adapters/tests/contracts.rs",
    "tools/harness-cli/crates/harness-adapters/tests/coverage.rs",
)
EXPORTED = ("tools/harness", SETTINGS, PRE_COMMIT, WORKFLOW) + TESTS[1:] + GUARD_FILES
# Where an outer attribute starts, and the function header that may follow a run of attributes.
ATTRIBUTE_START = re.compile(r"#\s*\[")
TEST_FN = re.compile(
    r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*(?:extern\s+\"[^\"]*\"\s+)?"
    r"fn\s+(\w+)"
)
RATCHET_HOOK = re.compile(r"(?m)^\s*(?:-\s*)?id:\s*['\"]?harness-ratchet['\"]?\s*$")
# Attributes that keep a test from running when added to it, as the start of the normalised text.
SKIPPING_ATTRIBUTES = ("#[ignore]", "#[ignore(", "#[ignore=", "#[cfg(", "#[cfg_attr(")
TOP_LEVEL_EXCLUDE = re.compile(r"""^(?:exclude|"exclude"|'exclude')\s*:""")
CHAR_LITERAL = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'")
# A raw string start, with the byte (`br`) or C string (`cr`) prefix.
RAW_STRING = re.compile(r'[bc]?r(#*)"')
# What the block scan of a test file stops at: brackets, item ends, literals and attributes.
BLOCK_TOKEN = re.compile(r"""[{}()\[\];"'#]|\b[bc]?r#*\"""")
INNER_START = re.compile(r"#\s*!\s*\[")
MOD_HEAD = re.compile(r"\bmod\s+(\w+)\s*$")
MACRO_HEAD = re.compile(r"(?:\bmacro_rules\s*!\s*\w+|\b\w+\s*!)\s*$")
RATCHET_STEP = re.compile(r"(?m)^\s*(?:-\s*)?name:\s*['\"]?Harness ratchet['\"]?\s*$")
HINT = (
    "Weakening changes need the engineer: set HARNESS_ALLOW_WEAKENING=1 for this commit in your "
    "own terminal."
)
ROLE_LISTS = ("editing_roles", "control_editing_roles", "test_editing_roles", "repair_roles")
PATH_LISTS = (
    "control_paths",
    "protected_prefixes",
    "protected_suffixes",
    "protected_names",
    "protected_bash_paths",
)
TASK_LISTS = ("required_approvals", "required_reviews", "required_coverage", "required_decisions")
# A deletion guard threshold and the direction that weakens it.
DELETION_GUARD = (("min_lines", "raised"), ("percent", "raised"), ("keep_backups", "lowered"))
# Keys under `hooks` and under a task type that a specific rule decides; the general `gate` rule
# does not speak for them. `contract_gate` and `agent_model_guard` are handled in `general_rule`.
SPECIFIC_HOOKS = ("tool_guard", "required_matchers", "deletion_guard", "require_task")
SPECIFIC_HOOKS += PATH_LISTS + ROLE_LISTS
SPECIFIC_TASK = TASK_LISTS + ("completion_profile",)
# Instruction text under `hooks` that is sent to the agent and that no gate reads: an edit passes.
PROSE_HOOKS = ("shell_rules", "session_context")
# Top-level review settings that the general `gate` rule also covers.
REVIEW_KEYS = ("review_roles", "review_scope")
ABSENT = object()
INVALID = object()


class GitError(Exception):
    pass


def git(root, *args, data=None):
    result = subprocess.run(
        ["git", *args], cwd=root, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise GitError("git " + " ".join(args[:2]) + " failed: " + detail)
    return result.stdout


def resolves(root, ref):
    try:
        git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
        return True
    except GitError:
        return False


def export_commit(root, ref, dest):
    """Write the paths the rules read, as stored in commit `ref`, into `dest`.

    Every file is the raw blob: no archive and no checkout, so the attributes of that commit
    (`export-subst`, `export-ignore`, end-of-line, `ident`, filters) change nothing. A symbolic
    link is written as a file that holds its target text and is never followed.
    """
    listed = git(root, "ls-tree", "-r", "-z", ref, "--", *EXPORTED)
    blobs = []
    for record in listed.split(b"\0"):
        meta, tab, name = record.partition(b"\t")
        fields = meta.decode("ascii", "replace").split(" ")
        if not tab or len(fields) != 3 or fields[1] != "blob":
            continue
        blobs.append((fields[2], path_parts(name, ref)))
    write_blobs(root, blobs, dest, ref)


def path_parts(name, where):
    parts = os.fsdecode(name).split("/")
    if any(part in ("", ".", "..") for part in parts) or os.sep in "".join(parts):
        raise GitError("unexpected path in %s: %r" % (where, name))
    return parts


def write_blobs(root, blobs, dest, where):
    """Write each (blob id, path parts) of `blobs` under `dest`, read raw with `cat-file`."""
    if not blobs:
        return
    request = "".join(sha + "\n" for sha, _ in blobs).encode("ascii")
    out = git(root, "cat-file", "--batch", data=request)
    at = 0
    for sha, parts in blobs:
        end = out.find(b"\n", at)
        header = out[at:end].decode("ascii", "replace").split(" ") if end >= 0 else []
        if len(header) != 3 or header[1] != "blob" or not header[2].isdigit():
            raise GitError("git cat-file failed for %s in %s" % (sha, where))
        size = int(header[2])
        path = os.path.join(dest, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(out[end + 1 : end + 1 + size])
        at = end + 1 + size + 1


def export_index(root, dest):
    """Write the paths the rules read, as staged in the index, into `dest`.

    Every file is the raw staged blob, as for a commit: no filter or end-of-line conversion. An
    unmerged path is an error; a submodule entry is skipped.
    """
    listed = git(root, "ls-files", "-s", "-z", "--", *EXPORTED)
    blobs = []
    for record in listed.split(b"\0"):
        if not record:
            continue
        meta, tab, name = record.partition(b"\t")
        fields = meta.decode("ascii", "replace").split(" ")
        if not tab or len(fields) != 3:
            raise GitError("unexpected index entry: %r" % record)
        if fields[2] != "0":
            raise GitError("unmerged path in the index: %r" % name)
        if fields[0] != "160000":
            blobs.append((fields[1], path_parts(name, "the index")))
    write_blobs(root, blobs, dest, "the index")


def read_text(side, rel):
    try:
        with open(os.path.join(side, *rel.split("/")), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def read_bytes(side, rel):
    try:
        with open(os.path.join(side, *rel.split("/")), "rb") as f:
            return f.read()
    except OSError:
        return None


def read_json(side, rel):
    text = read_text(side, rel)
    if text is None:
        return ABSENT
    try:
        return json.loads(text)
    except ValueError:
        return INVALID


def obj(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def missing(base, now):
    """Entries of list `base` that list `now` lacks."""
    now = items(now)
    return [entry for entry in items(base) if entry not in now]


def number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def show(entry):
    return entry if isinstance(entry, str) else json.dumps(entry, sort_keys=True)


class Findings:
    def __init__(self):
        self.lines = []

    def add(self, rule, path, entry):
        line = "WEAKENING %s: %s: %s" % (rule, path, entry)
        if line not in self.lines:
            self.lines.append(line)

    def removed(self, rule, path, where, base, now):
        for entry in missing(base, now):
            self.add(rule, path, "%s: %s removed" % (where, show(entry)))

    def added(self, rule, path, where, base, now):
        for entry in missing(now, base):
            self.add(rule, path, "%s: %s added" % (where, show(entry)))


def rule_label(rule):
    parts = []
    for key in ("names", "prefixes", "argv_prefix"):
        if items(rule.get(key)):
            parts.append("%s=%s" % (key, ",".join(show(v) for v in rule[key])))
    return "[" + " ".join(parts) + "]"


def rule_matches(base, now):
    if items(base.get("argv_prefix")) and base["argv_prefix"] == now.get("argv_prefix"):
        return True
    if not (items(base.get("names")) or items(base.get("prefixes"))):
        return False
    return not missing(base.get("names"), now.get("names")) and not missing(
        base.get("prefixes"), now.get("prefixes")
    )


def tool_guard(found, base, now):
    rule, path = "tool-guard", POLICY
    base_guard = obj(obj(base.get("hooks")).get("tool_guard"))
    now_guard = obj(obj(now.get("hooks")).get("tool_guard"))
    where = "hooks.tool_guard"
    old, new = base_guard.get("wrappers"), now_guard.get("wrappers")
    found.removed(rule, path, where + ".wrappers", old, new)
    old, new = base_guard.get("allow_names"), now_guard.get("allow_names")
    found.added(rule, path, where + ".allow_names", old, new)
    current = [obj(r) for r in items(now_guard.get("rules"))]
    for old in (obj(r) for r in items(base_guard.get("rules"))):
        label = where + ".rules" + rule_label(old)
        match = next((new for new in current if rule_matches(old, new)), None)
        if match is None:
            found.add(rule, path, label + ": rule removed")
            continue
        for key in ("allow_args", "allow_names"):
            found.added(rule, path, label + "." + key, old.get(key), match.get(key))
        if match.get("unless") is not None and old.get("unless") != match.get("unless"):
            what = "added" if old.get("unless") is None else "changed"
            found.add(rule, path, label + ": unless " + what)
        prefix = old.get("argv_prefix")
        found.removed(rule, path, label + ".argv_prefix", prefix, match.get("argv_prefix"))


def protected_paths(found, base, now):
    base_hooks, now_hooks = obj(base.get("hooks")), obj(now.get("hooks"))
    for key in PATH_LISTS:
        old, new = base_hooks.get(key), now_hooks.get(key)
        found.removed("protected-path", POLICY, "hooks." + key, old, new)


def roles(found, base, now):
    base_hooks, now_hooks = obj(base.get("hooks")), obj(now.get("hooks"))
    for key in ROLE_LISTS:
        found.added("role", POLICY, "hooks." + key, base_hooks.get(key), now_hooks.get(key))
    base_gate, now_gate = obj(base_hooks.get("contract_gate")), obj(now_hooks.get("contract_gate"))
    where = "hooks.contract_gate."
    found.added(
        "role",
        POLICY,
        where + "comment_only_agents",
        base_gate.get("comment_only_agents"),
        now_gate.get("comment_only_agents"),
    )
    found.removed(
        "role",
        POLICY,
        where + "implementation_agents",
        base_gate.get("implementation_agents"),
        now_gate.get("implementation_agents"),
    )


def extension_ceiling(policy):
    """The most repair extensions per item the CLI grants under `policy`, and the value to show.

    `ask`, an absent key and a value the loader refuses set no ceiling in the CLI.
    """
    value = policy.get("repair_extensions", "ask")
    if value == "never":
        return 0, value
    if isinstance(value, int) and not isinstance(value, bool):
        return value, value
    return float("inf"), value


def repair_extensions(found, base, now):
    """A value under which the CLI grants an extension that the base value refused."""
    (old, was), (new, is_now) = extension_ceiling(base), extension_ceiling(now)
    if new > old:
        entry = "repair_extensions: %s loosened to %s" % (show(was), show(is_now))
        found.add("gate", POLICY, entry)


def gates(found, base, now):
    rule = "gate"
    key = "require_review_provenance"
    if base.get(key) is True and now.get(key) is not True:
        found.add(rule, POLICY, key + ": changed from true")
    base_hooks, now_hooks = obj(base.get("hooks")), obj(now.get("hooks"))
    if base_hooks.get("require_task") is True and now_hooks.get("require_task") is not True:
        found.add(rule, POLICY, "hooks.require_task: changed from true")
    # The loader reads both as optional: an absent key and a null value both mean disabled.
    for key in ("contract_gate", "agent_model_guard"):
        if base_hooks.get(key) is not None and now_hooks.get(key) is None:
            found.add(rule, POLICY, "hooks.%s: removed" % key)
    current = {}
    for matcher in (obj(m) for m in items(now_hooks.get("required_matchers"))):
        current.setdefault((matcher.get("event"), matcher.get("marker")), matcher)
    for old in (obj(m) for m in items(base_hooks.get("required_matchers"))):
        label = "hooks.required_matchers[%s %s]" % (old.get("event"), old.get("marker"))
        new = current.get((old.get("event"), old.get("marker")))
        if new is None:
            found.add(rule, POLICY, label + ": removed")
        else:
            found.removed(rule, POLICY, label + ".tools", old.get("tools"), new.get("tools"))
    if "deletion_guard" in base_hooks:
        if "deletion_guard" not in now_hooks:
            found.add(rule, POLICY, "hooks.deletion_guard: removed")
        else:
            old, new = obj(base_hooks["deletion_guard"]), obj(now_hooks["deletion_guard"])
            for key, weaker in DELETION_GUARD:
                if key not in old:
                    continue
                where = "hooks.deletion_guard." + key
                if key not in new:
                    found.add(rule, POLICY, where + ": removed")
                    continue
                a, b = old[key], new[key]
                if not (number(a) and number(b)):
                    if a != b:
                        found.add(rule, POLICY, "%s: %s changed to %s" % (where, show(a), show(b)))
                elif (b > a) if weaker == "raised" else (b < a):
                    found.add(rule, POLICY, "%s: %s %s to %s" % (where, a, weaker, b))


def canonical(value):
    return json.dumps(value, sort_keys=True)


def general(found, where, old, new, skip=()):
    """Report what `new` removes or changes of `old`; additions pass."""
    if isinstance(old, dict):
        if not isinstance(new, dict):
            found.add("gate", POLICY, where + ": changed")
            return
        for key, value in old.items():
            if key in skip or value is None:
                continue
            path = where + "." + key
            if new.get(key) is None:
                found.add("gate", POLICY, path + ": removed")
            else:
                general(found, path, value, new[key])
    elif isinstance(old, list):
        if not isinstance(new, list):
            found.add("gate", POLICY, where + ": changed")
            return
        present = {canonical(value) for value in new}
        for i, value in enumerate(old):
            if canonical(value) in present:
                continue
            path = "%s[%d]" % (where, i)
            counterpart = new[i] if i < len(new) else None
            if isinstance(value, (dict, list)) and type(counterpart) is type(value):
                general(found, path, value, counterpart)
            else:
                found.add("gate", POLICY, path + ": removed")
    elif canonical(old) != canonical(new):
        found.add("gate", POLICY, where + ": changed")


def general_rule(found, base, now):
    """Inside `hooks`, each task type and the top-level review settings: a removed key or list
    element, or a changed value."""
    base_hooks, now_hooks = obj(base.get("hooks")), obj(now.get("hooks"))
    for key, old in base_hooks.items():
        if key in SPECIFIC_HOOKS or old is None:
            continue
        where, new = "hooks." + key, now_hooks.get(key)
        if key in PROSE_HOOKS:
            # Only losing the text counts; an edit does not.
            if isinstance(old, str) and old.strip() and not (isinstance(new, str) and new.strip()):
                found.add("gate", POLICY, where + ": removed")
        elif key in ("contract_gate", "agent_model_guard"):
            # Removed or null: `gates` reports it. Its agent lists belong to the `role` rule.
            if new is not None:
                agents = ("comment_only_agents", "implementation_agents")
                general(found, where, old, new, agents if key == "contract_gate" else ())
        elif new is None:
            found.add("gate", POLICY, where + ": removed")
        else:
            general(found, where, old, new)
    now_types = obj(now.get("task_types"))
    for name, old in obj(base.get("task_types")).items():
        # A removed task type is the `task-type` rule's finding.
        if now_types.get(name) is not None:
            general(found, "task_types." + name, old, now_types[name], SPECIFIC_TASK)
    for key in REVIEW_KEYS:
        # An absent key and an empty map mean the same to the loader.
        if base.get(key) in (None, {}):
            continue
        if now.get(key) is None:
            found.add("gate", POLICY, key + ": removed")
        else:
            general(found, key, base[key], now[key])


def task_types(found, base, now):
    base_types, now_types = obj(base.get("task_types")), obj(now.get("task_types"))
    for name, old in base_types.items():
        if name not in now_types:
            found.add("task-type", POLICY, "task_types.%s: removed" % name)
            continue
        old, new = obj(old), obj(now_types[name])
        for key in TASK_LISTS:
            where = "task_types.%s.%s" % (name, key)
            found.removed("task-type", POLICY, where, old.get(key), new.get(key))


def completion(found, where, old, new):
    """A `completion_profile` set in `old` that `new` changes or drops."""
    key = "completion_profile"
    if key in old and old[key] != new.get(key):
        changed = "%s changed to %s" % (show(old[key]), show(new.get(key, "nothing")))
        found.add("profile", POLICY, "%s: %s" % (where, changed))


def profiles(found, base, now):
    rule = "profile"
    base_profiles, now_profiles = obj(base.get("profiles")), obj(now.get("profiles"))
    for name, old in base_profiles.items():
        if name not in now_profiles:
            found.add(rule, POLICY, "profiles.%s: removed" % name)
            continue
        found.removed(
            rule,
            POLICY,
            "profiles.%s.stages" % name,
            obj(old).get("stages"),
            obj(now_profiles[name]).get("stages"),
        )
    completion(found, "completion_profile", base, now)
    now_types = obj(now.get("task_types"))
    for name, old in obj(base.get("task_types")).items():
        if name in now_types:
            where = "task_types.%s.completion_profile" % name
            completion(found, where, obj(old), obj(now_types[name]))
    current = [obj(r) for r in items(now.get("recommendation_rules"))]

    def key(r):
        return tuple(sorted(show(p) for p in items(r.get("profiles"))))

    def required_groups(rules):
        """Required rules grouped by their set of profiles, with the union of their paths."""
        groups = {}
        for r in rules:
            if r.get("required") is True:
                group = groups.setdefault(key(r), {"prefixes": [], "suffixes": [], "names": []})
                for field, paths in group.items():
                    paths.extend(p for p in items(r.get(field)) if p not in paths)
        return groups

    base_rules = [obj(r) for r in items(base.get("recommendation_rules"))]
    now_groups = required_groups(current)
    for profiles_key, old in required_groups(base_rules).items():
        label = "recommendation_rules[profiles=%s]" % ",".join(profiles_key)
        new = now_groups.get(profiles_key)
        if new is None:
            if any(key(r) == profiles_key for r in current):
                found.add(rule, POLICY, label + ".required: removed or set to false")
            else:
                found.add(rule, POLICY, label + ": required rule removed")
            continue
        for field in ("prefixes", "suffixes", "names"):
            found.removed(rule, POLICY, label + "." + field, old[field], new[field])


def stage_origins(side):
    """Map each stage and stage instance name to the policy file that defines it."""
    origins = {}
    main = read_json(side, POLICY)
    if not isinstance(main, dict):
        return origins
    files = [POLICY] + [
        "tools/harness/" + n for n in items(main.get("includes")) if isinstance(n, str)
    ]
    for rel in files:
        value = main if rel == POLICY else read_json(side, rel)
        for key in ("stages", "stage_instances"):
            for name in obj(obj(value).get(key)):
                origins.setdefault(name, rel)
    return origins


def stages(found, base, now, origins):
    rule = "stage"
    now_stages = obj(now.get("stages"))
    for name, old in obj(base.get("stages")).items():
        path = origins.get(name, POLICY)
        if name not in now_stages:
            found.add(rule, path, "stages.%s: removed" % name)
            continue
        old, new = obj(old), obj(now_stages[name])
        for key in ("coverage", "needs", "require_env"):
            found.removed(rule, path, "stages.%s.%s" % (name, key), old.get(key), new.get(key))
        if old.get("report") is not None and new.get("report") is None:
            found.add(rule, path, "stages.%s: report removed" % name)
        program, argv = items(old.get("argv"))[:1], items(new.get("argv"))
        if program and argv[:1] != program:
            found.add(rule, path, "stages.%s: argv program changed" % name)
        elif canonical(old.get("argv")) != canonical(new.get("argv")):
            # Same program, other arguments: `--check` turned into `--help` neuters a stage too.
            found.add(rule, path, "stages.%s: argv changed" % name)


def policy(found, base_side, now_side):
    fragments = sorted(glob.glob(os.path.join(base_side, *FRAGMENTS.split("/"), "*.json")))
    for path in fragments:
        rel = FRAGMENTS + "/" + os.path.basename(path)
        state = read_json(now_side, rel)
        if state is ABSENT:
            found.add("stage", rel, "file removed")
        elif state is INVALID:
            found.add("stage", rel, "invalid JSON")
    if read_json(base_side, POLICY) is ABSENT:
        return
    state = read_json(now_side, POLICY)
    if state is ABSENT:
        found.add("gate", POLICY, "file removed")
        return
    try:
        base = harness_policy.expand(base_side, lenient=True)
    except (OSError, ValueError):
        found.add("gate", POLICY, "base policy cannot be expanded")
        return
    try:
        now = harness_policy.expand(now_side, lenient=True)
    except (OSError, ValueError):
        found.add("gate", POLICY, "invalid JSON")
        return
    tool_guard(found, base, now)
    protected_paths(found, base, now)
    roles(found, base, now)
    gates(found, base, now)
    repair_extensions(found, base, now)
    general_rule(found, base, now)
    task_types(found, base, now)
    profiles(found, base, now)
    stages(found, base, now, stage_origins(base_side))


ALL_TOOLS = None


def registrations(settings):
    """(event, command) -> {"tools": set or ALL_TOOLS, "timeouts": [...], "untimed": bool,
    "types": set}."""
    found = {}
    for event, groups in obj(obj(settings).get("hooks")).items():
        for group in (obj(g) for g in items(groups)):
            matcher = group.get("matcher")
            tools = (
                ALL_TOOLS
                if not isinstance(matcher, str) or matcher.strip() in ("", "*")
                else {t.strip() for t in matcher.split("|") if t.strip()}
            )
            for hook in (obj(h) for h in items(group.get("hooks"))):
                command = hook.get("command")
                if not isinstance(command, str):
                    continue
                fresh = {"tools": set(), "timeouts": [], "untimed": False, "types": set()}
                entry = found.setdefault((event, command), fresh)
                entry["types"].add(show(hook.get("type")))
                if tools is ALL_TOOLS or entry["tools"] is ALL_TOOLS:
                    entry["tools"] = ALL_TOOLS
                else:
                    entry["tools"] |= tools
                if number(hook.get("timeout")):
                    entry["timeouts"].append(hook["timeout"])
                else:
                    entry["untimed"] = True
    return found


def settings(found, base_side, now_side):
    rule = "settings"
    base = read_json(base_side, SETTINGS)
    if base is ABSENT:
        return
    now = read_json(now_side, SETTINGS)
    if now is ABSENT:
        found.add(rule, SETTINGS, "file removed")
        return
    if now is INVALID:
        found.add(rule, SETTINGS, "invalid JSON")
        return
    if base is INVALID:
        return
    current = registrations(now)
    for (event, command), old in registrations(base).items():
        where = "hooks.%s[%s]" % (event, command)
        new = current.get((event, command))
        if new is None:
            found.add(rule, SETTINGS, "hooks.%s: %s removed" % (event, command))
            continue
        if new["tools"] is not ALL_TOOLS:
            if old["tools"] is ALL_TOOLS:
                found.add(rule, SETTINGS, where + ".matcher: all tools narrowed")
            else:
                for tool in sorted(old["tools"] - new["tools"]):
                    found.add(rule, SETTINGS, where + ".matcher: %s removed" % tool)
        if "hook pre-tool" in command and old["timeouts"] and not old["untimed"]:
            if new["untimed"] or not new["timeouts"]:
                found.add(rule, SETTINGS, where + ".timeout: removed")
            elif max(new["timeouts"]) > max(old["timeouts"]):
                raised = "%s raised to %s" % (max(old["timeouts"]), max(new["timeouts"]))
                found.add(rule, SETTINGS, where + ".timeout: " + raised)
        if new["types"] != old["types"]:
            types = (",".join(sorted(old["types"])), ",".join(sorted(new["types"])))
            found.add(rule, SETTINGS, where + ".type: %s changed to %s" % types)
    base, now = obj(base), obj(now)
    if base.get("disableAllHooks") is not True and now.get("disableAllHooks") is True:
        found.add(rule, SETTINGS, "disableAllHooks: set to true")
    old_env, new_env = obj(base.get("env")), obj(now.get("env"))
    for key in sorted(k for k in new_env if k.startswith("HARNESS_")):
        if key not in old_env:
            found.add(rule, SETTINGS, "env.%s: added" % key)
        elif canonical(old_env[key]) != canonical(new_env[key]):
            found.add(rule, SETTINGS, "env.%s: changed" % key)
    old = obj(base.get("permissions"))
    new = obj(now.get("permissions"))
    bypass = "bypassPermissions"
    if old.get("defaultMode") != bypass and new.get("defaultMode") == bypass:
        found.add(rule, SETTINGS, "permissions.defaultMode: set to " + bypass)
    for key in ("deny", "ask"):
        found.removed(rule, SETTINGS, "permissions." + key, old.get(key), new.get(key))
    found.added(rule, SETTINGS, "permissions.allow", old.get("allow"), new.get("allow"))


def without_comments(text):
    """Rust source with `//` and nested `/* */` comments removed, newlines kept. String, raw
    string and character literals are skipped as far as a scan without a parser can tell."""
    out, i, n, start = [], 0, len(text), 0
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            out.append(text[start:i])
            i = text.find("\n", i)
            i = n if i < 0 else i
            start = i
        elif c == "/" and text.startswith("/*", i):
            out.append(text[start:i])
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            start = i
        elif c in "bcr" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            raw = RAW_STRING.match(text, i)
            if raw:
                end = text.find('"' + raw.group(1), raw.end())
                i = n if end < 0 else end + 1 + len(raw.group(1))
            else:
                i += 1
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif c == "'":
            char = CHAR_LITERAL.match(text, i)
            i = char.end() if char else i + 1
        else:
            i += 1
    out.append(text[start:])
    return "".join(out)


def attribute_at(text, at):
    """The outer attribute that starts at `text[at]` (`#`, then `[`): its text without whitespace
    outside string literals, and the offset after its closing bracket; None when it never closes."""
    out, depth, i, n = ["#"], 0, text.index("[", at), len(text)
    while i < n:
        c = text[i]
        if c == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i : end + 1])
            i = end + 1
            continue
        if not c.isspace():
            out.append(c)
        i += 1
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return "".join(out), i
    return None


def test_runs(text):
    """(name, attributes, offset of the `fn` header) for every function marked `#[test]`."""
    for start in ATTRIBUTE_START.finditer(text):
        run, at = [], start.start()
        while ATTRIBUTE_START.match(text, at):
            attribute = attribute_at(text, at)
            if attribute is None:
                break
            run.append(attribute[0])
            at = attribute[1]
            while at < len(text) and text[at].isspace():
                at += 1
        header = TEST_FN.match(text, at)
        if header and "#[test]" in run:
            yield header.group(1), run, at


def test_items(text):
    """Test function name -> the attributes on it that keep it from running.

    The attributes of a function are the whole run before its `fn` line: one or several per line,
    each possibly over several lines, above or below `#[test]`.
    """
    found = {}
    for name, run, _ in test_runs(text):
        skipping = {a for a in run if a.startswith(SKIPPING_ATTRIBUTES)}
        found.setdefault(name, set()).update(skipping)
    return found


def literal_end(text, i):
    """The offset after the string, raw string or character literal at `text[i]`, or None."""
    c = text[i]
    if c in "bcr":
        raw = RAW_STRING.match(text, i)
        if not raw:
            return None
        end = text.find('"' + raw.group(1), raw.end())
        return len(text) if end < 0 else end + 1 + len(raw.group(1))
    if c == '"':
        i += 1
        while i < len(text) and text[i] != '"':
            i += 2 if text[i] == "\\" else 1
        return i + 1
    if c == "'":
        char = CHAR_LITERAL.match(text, i)
        return char.end() if char else None
    return None


def layout(text):
    """Where the tests of a comment-free Rust file stand, and what switches whole modules off.

    A path is the tuple of the items around a point: `mod NAME`, `macro` for a `macro_rules!` body
    or a macro call, `{}` for any other block. Returns a map from test name to its set of paths,
    the set of (path, attribute) of the inner `#![cfg(`/`#![cfg_attr(` attributes, and a map from
    the path of each `mod` block to the attributes on it that keep its tests from running.
    """
    offsets = sorted((at, name) for name, _, at in test_runs(text))
    paths, inner, modules = {}, set(), {}
    stack, segment, i, n, next_test = [], 0, 0, len(text), 0

    def current():
        return tuple(label for _, label in stack if label)

    def bracketed():
        # Inside `(` or `[`, as in an attribute: `{`, `}` and `;` there end no item.
        return any(opened in "([" for opened, _ in stack)

    while True:
        match = BLOCK_TOKEN.search(text, i)
        i = match.start() if match else n
        while next_test < len(offsets) and offsets[next_test][0] <= i:
            paths.setdefault(offsets[next_test][1], set()).add(current())
            next_test += 1
        if not match:
            break
        c = text[i]
        end = literal_end(text, i) if c in "\"'bcr" else None
        if end is not None:
            i = end
        elif c == "#":
            attribute = attribute_at(text, i) if INNER_START.match(text, i) else None
            if attribute is None:
                i += 1
                continue
            normalised = "#!" + attribute[0][1:]
            if normalised.startswith(("#![cfg(", "#![cfg_attr(")):
                inner.add((current(), normalised))
            i = attribute[1]
        elif c in "{([":
            head = text[segment:i]
            module = MOD_HEAD.search(head) if c == "{" else None
            if module:
                label = "mod " + module.group(1)
                path = current() + (label,)
                attributes = modules.setdefault(path, set())
                for start in ATTRIBUTE_START.finditer(head, 0, module.start()):
                    attribute = attribute_at(head, start.start())
                    if attribute and attribute[0].startswith(SKIPPING_ATTRIBUTES):
                        attributes.add(attribute[0])
            elif MACRO_HEAD.search(head):
                label = "macro"
            else:
                label = "{}" if c == "{" else ""
            if c == "{" and not bracketed():
                segment = i + 1
            stack.append((c, label))
            i += 1
        elif c in "})]":
            if stack:
                stack.pop()
            if c == "}" and not bracketed():
                segment = i + 1
            i += 1
        else:
            # `;` ends an item; `b`, `c` and `r` that start no raw string are ordinary text.
            if c == ";" and not bracketed():
                segment = i + 1
            i += 1
    return paths, inner, modules


def place(path):
    return "at top level" if not path else "in " + "::".join(p.replace("mod ", "") for p in path)


def tests(found, base_side, now_side):
    base_items, now_items, now_files = {}, {}, {}
    base_paths, now_paths, base_files = {}, {}, {}
    for rel in TESTS:
        old = read_text(base_side, rel)
        new = read_text(now_side, rel)
        if old is not None:
            old = without_comments(old)
            for name, skipping in test_items(old).items():
                base_items.setdefault(name, (rel, set()))[1].update(skipping)
            base_files[rel] = layout(old)
            for name, where in base_files[rel][0].items():
                base_paths.setdefault(name, set()).update(where)
            if new is None:
                found.add("test", rel, "file removed")
        if new is not None:
            new = without_comments(new)
            for name, skipping in test_items(new).items():
                now_items.setdefault(name, set()).update(skipping)
                now_files.setdefault(name, rel)
            if old is not None:
                switches(found, rel, base_files[rel], layout(new), now_paths)
            else:
                for name, where in layout(new)[0].items():
                    now_paths.setdefault(name, set()).update(where)
    for name, (rel, skipping) in base_items.items():
        if name not in now_items:
            found.add("test", rel, "%s removed" % name)
            continue
        for attribute in sorted(now_items[name] - skipping):
            found.add("test", now_files[name], "%s: %s added" % (name, attribute))
        # A test that stood at the top level of a module and no longer does: it moved inside a
        # macro, a block or another module. A test that was already inside a macro is not judged.
        modules = {p for p in base_paths.get(name, set()) if all(i.startswith("mod ") for i in p)}
        for path in sorted(modules - now_paths.get(name, set())):
            found.add("test", rel, "%s: removed or hidden (was %s)" % (name, place(path)))


def switches(found, rel, base, now, now_paths):
    """Inner `cfg` attributes and `cfg` on a `mod` that `now` adds above tests of `base`."""
    for name, where in now[0].items():
        now_paths.setdefault(name, set()).update(where)
    held = [path for where in base[0].values() for path in where]

    def holds_tests(prefix):
        return any(path[: len(prefix)] == prefix for path in held)

    for path, attribute in sorted(now[1] - base[1]):
        if holds_tests(path):
            what = attribute if not path else "%s: %s" % (path[-1], attribute)
            found.add("test", rel, "%s added" % what)
    for path, attributes in sorted(now[2].items()):
        for attribute in sorted(attributes - base[2].get(path, set())):
            if holds_tests(path):
                found.add("test", rel, "%s: %s added" % (path[-1], attribute))


def ci(found, base_side, now_side):
    for rel, pattern, what in (
        (PRE_COMMIT, RATCHET_HOOK, "hook id harness-ratchet removed"),
        (WORKFLOW, RATCHET_STEP, 'step "Harness ratchet" removed'),
    ):
        old = read_text(base_side, rel)
        if old is None:
            continue
        new = read_text(now_side, rel)
        if new is None:
            found.add("ci", rel, "file removed")
        elif pattern.search(old) and not pattern.search(new):
            found.add("ci", rel, what)


def hook_block(text):
    """The lines of the `harness-ratchet` hook in a pre-commit config, or None without it."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if RATCHET_HOOK.match(line):
            indent = len(line) - len(line.lstrip())
            block = [line.rstrip()]
            for following in lines[i + 1 :]:
                if following.strip() and len(following) - len(following.lstrip()) <= indent:
                    break
                block.append(following.rstrip())
            return "\n".join(block).strip()
    return None


def top_level_exclude(text):
    """The top-level `exclude` key of a pre-commit config with its value lines, or None."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if TOP_LEVEL_EXCLUDE.match(line):
            block = [line.rstrip()]
            for following in lines[i + 1 :]:
                if following.strip() and not following[0].isspace():
                    break
                block.append(following.rstrip())
            return "\n".join(block).strip()
    return None


def ratchet_guard(found, base_side, now_side):
    """The guard files and the hook entry that runs the guard, unchanged since the base."""
    for rel in GUARD_FILES:
        old = read_bytes(base_side, rel)
        if old is None:
            continue
        new = read_bytes(now_side, rel)
        if new is None:
            found.add("ratchet", rel, "removed")
        elif new != old:
            found.add("ratchet", rel, "changed")
    old_text, new_text = read_text(base_side, PRE_COMMIT), read_text(now_side, PRE_COMMIT)
    if old_text is None:
        return
    # A top-level `exclude` can switch the hook off for every file.
    old, new = top_level_exclude(old_text), top_level_exclude(new_text or "")
    if new is not None and new != old:
        what = "added" if old is None else "changed"
        found.add("ratchet", PRE_COMMIT, "exclude: " + what)
    old = hook_block(old_text)
    if old is None:
        return
    new = hook_block(new_text) if new_text is not None else None
    if new is None:
        found.add("ratchet", PRE_COMMIT, "hook harness-ratchet: removed")
    elif new != old:
        found.add("ratchet", PRE_COMMIT, "hook harness-ratchet: changed")


def compare(base_side, now_side):
    found = Findings()
    ratchet_guard(found, base_side, now_side)
    policy(found, base_side, now_side)
    settings(found, base_side, now_side)
    tests(found, base_side, now_side)
    ci(found, base_side, now_side)
    return found.lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="compare the Git index with HEAD")
    mode.add_argument("--base", metavar="REF", help="compare the working tree with REF")
    parser.add_argument(
        "--head", metavar="REF", help="with --base: read the current side from commit REF"
    )
    args = parser.parse_args()
    if args.head is not None and args.base is None:
        parser.error("--head is valid only with --base")
    if not args.staged and args.base is None:
        parser.error("one of the arguments --staged --base is required")
    try:
        root = git(os.getcwd(), "rev-parse", "--show-toplevel").decode("utf-8").strip()
        with tempfile.TemporaryDirectory(prefix="harness-ratchet-") as tmp:
            base_side = os.path.join(tmp, "base")
            os.mkdir(base_side)
            if args.staged:
                now_side = os.path.join(tmp, "index")
                os.mkdir(now_side)
                if resolves(root, "HEAD"):
                    export_commit(root, "HEAD", base_side)
                export_index(root, now_side)
            else:
                for ref in (args.base, args.head):
                    if ref is not None and not resolves(root, ref):
                        print("harness ratchet: cannot resolve %s" % ref, file=sys.stderr)
                        return 2
                export_commit(root, args.base, base_side)
                if args.head is None:
                    now_side = root
                else:
                    # The current side comes from Git only, never from the working tree.
                    now_side = os.path.join(tmp, "head")
                    os.mkdir(now_side)
                    export_commit(root, args.head, now_side)
            lines = compare(base_side, now_side)
    except (GitError, OSError) as error:
        print("harness ratchet: %s" % error, file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    if not lines:
        return 0
    if os.environ.get("HARNESS_ALLOW_WEAKENING") == "1":
        print("ACKNOWLEDGED")
        return 0
    print(HINT, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
