# Schema descriptions

## Read one contract

The source of truth for the available names is the `--name` enum in `help --json --command schema`.
Use `schema --name repository --json` to inspect repository configuration, or select `task`, `plan`,
`assessment`, `review`, `evidence`, `completion`, `request`, `discovery`, `repository-tool` or
`approval-records` (the record file that `task-approve` writes). Result schemas for commands that
print JSON are `status`, `progress`, `job`, `explain`, `timings`, `activity`, `self-check`,
`doctor`, `task-brief`, `task-approve`, `task-red`, `task-deviation`, `task-attempt`, `profiles`,
`task-policy`, `job-list`, `prune`, `task-stats`, `task-retro`, `error` and `bootstrap` (the
launcher's `bootstrap --json` result); they require only the stable core keys and allow additional
properties, except `task-deviation`, whose root forbids keys it does not name
(`additionalProperties: false`). Read harness facts with `schema --name` rather than from the JSON
files (owner: AGENTS.md § Validation). In the PubNub checkout, prefix the command with
`bash tools/harness.sh`. Retrieve only the schema needed for the current operation; ordinary coding
tasks do not need the whole catalog in context.

Each schema object has a short `description`: the root explains the document, properties explain
their purpose, and nested items/definitions explain their role. These are JSON Schema annotations,
not additional validation rules. A property named `description`, such as profile guidance, is itself
documented by a schema annotation and remains a normal data field.

## Understand the limits

Coverage labels identify evidence categories, not a percentage of source coverage. A schema's valid
shape does not establish successful execution, semantic correctness or task acceptance. Use the
operation's result and completion evaluator for those distinctions.

No runtime defaults are added by these descriptions. Missing-field behavior is implemented by the
CLI; JSON Schema annotations do not populate values. Some open result objects intentionally leave
operation-specific details unspecified rather than inventing a stricter contract.

## Maintain descriptions

Update descriptions when behavior changes. The actual-CLI tests check descriptions on all exposed
schema objects and compare native capability option schemas with request alternatives. Native option
descriptions are also emitted by the adapters crate, so update both copies together.

Schemas are embedded in the executable. Rebuild the shared runner to see changed descriptions in CLI
output; editors can read the JSON files directly. For an editor association, use
`repository.schema.json` for repository policy. Avoid adding a `$schema` field to `harness.json`
unless the repository loader explicitly accepts it.

## Validate repository configuration

Run `check config --json` to validate the selected policy against the embedded JSON Schema, its
include fragments, expanded templates and dependency graph. It executes no configured commands. Exit
0 means valid configuration, 1 means validation findings, and 2 means an invocation or input error
such as unreadable or malformed JSON. Ordinary command loading still checks Rust types and semantic
dependencies; it does not implicitly run this explicit schema check.

Profiles accept a legacy stage array or an object with required `stages` and optional `description`,
`when`, `limitations` and `run_mode` (`foreground` or `detach`; advice shown by `plan`, with a
foreground `verify` of a detach profile printing a notice). Inline metadata overrides the same
fields in legacy `profile_info`; omitted fields inherit legacy metadata. Stage and stage-template
objects accept optional `description`; a stage instance can override its template's description.
These fields explain purpose and timing, but do not alter scheduling, evidence coverage or
completion requirements.

```json
{
  "profiles": {
    "edit": {
      "description": "Fast feedback during implementation",
      "when": "After a coherent edit batch",
      "stages": ["lint"]
    }
  },
  "stages": {
    "lint": {
      "description": "Check mechanical rules before running slower tests",
      "argv": ["my-linter", "--check"]
    }
  }
}
```

This is a fragment illustrating the fields, not a complete repository policy. Use
`plan --all --summary --json` for profile guidance and `plan --profile NAME --details` for stage
purpose alongside execution details.
