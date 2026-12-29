"""Expand the repository harness policy the way the shared CLI loads it.

Standard library only; it never calls the harness binary, so it works when the binary is stale.
`expand(root)` mirrors `document` in tools/harness-cli/crates/harness-core/src/config.rs: it reads
tools/harness/harness.json, merges the `stages`, `stage_templates`, `stage_instances` and
`command_mapping` of every fragment named in `includes`, expands every stage instance, and returns
the policy with every profile as an object that has a `stages` list. A list bound to an array item
that is exactly `{{key}}` is spliced into that array.
"""

import json
import os

POLICY = os.path.join("tools", "harness", "harness.json")
_STAGE_MAPS = ("stages", "stage_templates", "stage_instances")


class PolicyError(ValueError):
    """The policy cannot be expanded; the CLI would refuse to load it."""


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _include_paths(main, names):
    if not isinstance(names, list):
        raise PolicyError("includes must be an array")
    paths = []
    for name in names:
        if not isinstance(name, str):
            raise PolicyError("include must be a string")
        # As Rust `Path::components`: interior `.` and empty segments are dropped; a root, a
        # leading `.` or any `..` is refused.
        parts = name.replace("\\", "/").split("/")
        if name.startswith("/") or parts[0] == "." or ".." in parts:
            raise PolicyError("includes must be relative paths without parent traversal")
        path = os.path.join(os.path.dirname(main), *[p for p in parts if p not in ("", ".")])
        if path in paths:
            raise PolicyError("duplicate policy include")
        paths.append(path)
    return paths


def _merge(doc, fragment):
    if not isinstance(fragment, dict):
        raise PolicyError("fragment must be an object")
    for key, entries in fragment.items():
        if key == "command_mapping":
            if not isinstance(entries, list):
                raise PolicyError("command_mapping must be an array")
            doc.setdefault("command_mapping", []).extend(entries)
            continue
        if key not in _STAGE_MAPS:
            raise PolicyError("unsupported fragment field " + key)
        target = doc.setdefault(key, {})
        if not isinstance(target, dict) or not isinstance(entries, dict):
            raise PolicyError("stage maps must be objects")
        for name, value in entries.items():
            if name in target:
                raise PolicyError("duplicate policy definition " + name)
            target[name] = value


def _whole_binding(value, bindings):
    """True when `value` is the whole string `{{key}}` of a bound key."""
    # Exactly: a trailing newline is not a whole binding.
    return (
        isinstance(value, str)
        and len(value) >= 4
        and value.startswith("{{")
        and value.endswith("}}")
        and value[2:-2] in bindings
    )


def _bind(value, bindings):
    if isinstance(value, str):
        if _whole_binding(value, bindings):
            return bindings[value[2:-2]]
        text = value
        for key, bound in bindings.items():
            if isinstance(bound, str):
                text = text.replace("{{" + key + "}}", bound)
        if "{{" in text:
            raise PolicyError("unresolved template binding: " + text)
        return text
    if isinstance(value, list):
        # A list bound to an item that is exactly `{{key}}` is spliced into the enclosing list.
        result = []
        for item in value:
            bound = _bind(item, bindings)
            if _whole_binding(item, bindings) and isinstance(bound, list):
                result.extend(bound)
            else:
                result.append(bound)
        return result
    if isinstance(value, dict):
        return {key: _bind(item, bindings) for key, item in value.items()}
    return value


def _profiles(doc):
    profiles = doc.get("profiles")
    if not isinstance(profiles, dict):
        raise PolicyError("profiles must be an object")
    for name, value in list(profiles.items()):
        if isinstance(value, list):
            profiles[name] = {"stages": value}
        elif not isinstance(value, dict):
            raise PolicyError("profile must be a stage array or object")


def expand(root, lenient=False):
    """Return the expanded policy of the checkout at `root`.

    Raises OSError or ValueError (json.JSONDecodeError, PolicyError) where the CLI would refuse
    the policy. With `lenient`, a fragment that is missing or is not valid JSON is left out, so a
    caller can still compare what remains.
    """
    main = os.path.join(root, POLICY)
    doc = _read(main)
    if not isinstance(doc, dict):
        raise PolicyError("policy must be an object")
    for path in _include_paths(main, doc.pop("includes", [])):
        try:
            fragment = _read(path)
        except (OSError, ValueError):
            if lenient:
                continue
            raise
        _merge(doc, fragment)
    templates = doc.pop("stage_templates", {})
    instances = doc.pop("stage_instances", {})
    if not isinstance(templates, dict) or not isinstance(instances, dict):
        raise PolicyError("stage_templates and stage_instances must be objects")
    # Like the Rust loader, a policy needs `stages` and `profiles`, from the main file or a fragment.
    stages = doc.get("stages")
    if not isinstance(stages, dict):
        raise PolicyError("stages must be an object")
    for name, instance in instances.items():
        if not isinstance(instance, dict) or any(
            key not in ("template", "bindings", "description") for key in instance
        ):
            raise PolicyError("invalid stage instance fields")
        template = instance.get("template")
        if not isinstance(template, str):
            raise PolicyError("instance needs template name")
        if template not in templates:
            raise PolicyError("unknown stage template")
        bindings = instance.get("bindings")
        if not isinstance(bindings, dict):
            raise PolicyError("instance needs bindings object")
        value = _bind(templates[template], bindings)
        if "description" in instance:
            if not isinstance(instance["description"], str) or not isinstance(value, dict):
                raise PolicyError("stage instance description must be a string")
            value["description"] = instance["description"]
        if name in stages:
            raise PolicyError("duplicate expanded stage " + name)
        stages[name] = value
    _profiles(doc)
    return doc
