#!/usr/bin/env python3
"""Check that the C++ wrapper CI matrix agrees with the harness C++ lane policy.

The cpp-linux job in .github/workflows/pr-gate.yml runs plain cmake/ctest with its own -D flags.
The harness profiles set the same lanes through policy files. This check fails on a conflict: a -D
key set on both sides with different values, or a different lifetime test filter. A key set on
only one side is reported as a note, not a failure, because the two sides cover different things
(for example the CI unit lane sets BUILD_TESTS, the harness lane sets NLOHMANN_JSON).

Reads only; it never changes the harness. Needs PyYAML (installed by the cpp-linux job).
Exit status 0 when no conflict, 1 on any conflict or when a lane cannot be mapped.
"""

import json
import os
import re
import subprocess
import sys

import yaml

ROOT = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
os.chdir(ROOT)

WORKFLOW = ".github/workflows/pr-gate.yml"
JOB = "cpp-linux"
POLICY_FILES = ["tools/harness/policy/matrix.json", "tools/harness/policy/sanitizers.json"]

# CI matrix dir -> harness configure stage; lifetime stage for lanes that have one.
LANE_MAP = {
    "cpp": {"configure": "cpp-configure", "lifetime": None},
    "cpp-features-off": {"configure": "cpp-features-off-configure", "lifetime": None},
    "cpp-asan": {"configure": "cpp-asan-configure", "lifetime": "cpp-asan-lifetime-tests"},
    "cpp-tsan": {"configure": "cpp-tsan-configure", "lifetime": "cpp-tsan-lifetime-tests"},
}

DEFINE = re.compile(r"^-D([A-Za-z0-9_]+)=?(.*)$")
LIFETIME_PREFIX = re.compile(r"^test_cpp_(.+?)_$")
HARNESS_LIFETIME = re.compile(r"^\^test_cpp_\((.+)\)_$")

errors = []
notes = []


def load_stages():
    stages = {}
    for path in POLICY_FILES:
        with open(path, encoding="utf-8") as handle:
            stages.update(json.load(handle).get("stages", {}))
    return stages


def defines(tokens):
    result = {}
    for token in tokens:
        match = DEFINE.match(token)
        if match:
            result[match.group(1)] = match.group(2)
    return result


def ci_lifetime_names(lifetime):
    # "test_cpp_future_|test_cpp_listener_" -> {"future", "listener"}
    names = set()
    for alt in lifetime.split("|"):
        match = LIFETIME_PREFIX.match(alt.strip())
        if match:
            names.add(match.group(1))
    return names


def harness_lifetime_names(argv):
    # "--tests ^test_cpp_(future|listener)_" -> {"future", "listener"}
    for index, token in enumerate(argv):
        if token == "--tests" and index + 1 < len(argv):
            match = HARNESS_LIFETIME.match(argv[index + 1])
            if match:
                return set(match.group(1).split("|"))
    return None


def check_lane(name, entry, stages):
    mapping = LANE_MAP.get(name)
    if mapping is None:
        errors.append(f"{name}: no harness mapping in LANE_MAP; add one or remove the lane")
        return

    configure = stages.get(mapping["configure"])
    if configure is None:
        errors.append(f"{name}: harness stage {mapping['configure']} not found")
        return

    ci = defines(entry.get("flags", "").split())
    harness = defines(configure["argv"])

    for key in sorted(set(ci) & set(harness)):
        if ci[key] != harness[key]:
            errors.append(
                f"{name}: -D{key} is {ci[key]!r} in CI but {harness[key]!r} in harness "
                f"{mapping['configure']}"
            )
    for key in sorted(set(ci) ^ set(harness)):
        side = "CI only" if key in ci else "harness only"
        notes.append(f"{name}: -D{key} {side}")

    if mapping["lifetime"] is None:
        return
    ci_names = ci_lifetime_names(entry.get("lifetime", ""))
    lifetime_stage = stages.get(mapping["lifetime"])
    if lifetime_stage is None:
        errors.append(f"{name}: harness stage {mapping['lifetime']} not found")
        return
    harness_names = harness_lifetime_names(lifetime_stage["argv"])
    if harness_names is None:
        errors.append(f"{name}: no --tests ^test_cpp_(...)_ filter in {mapping['lifetime']}")
    elif ci_names != harness_names:
        errors.append(
            f"{name}: lifetime filter differs: CI {sorted(ci_names)} vs harness "
            f"{sorted(harness_names)}"
        )


def main():
    with open(WORKFLOW, encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    include = workflow["jobs"][JOB]["strategy"]["matrix"]["include"]
    stages = load_stages()

    for entry in include:
        check_lane(entry["dir"], entry, stages)

    for note in notes:
        print(f"note: {note}")
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        print(f"cpp CI flags: FAILED ({len(errors)} conflict(s))", file=sys.stderr)
        return 1
    print(f"cpp CI flags: PASSED ({len(include)} lane(s), {len(notes)} one-sided note(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
