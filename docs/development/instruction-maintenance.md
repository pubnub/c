# Instruction maintenance

How to write and place agent instructions: AGENTS.md, CLAUDE.md, `.claude/` (agents, rules, skills,
hooks README), docs/development, docs/engineering and the Markdown under tools/harness. This file is
maintainer documentation, not an always-loaded rule.

## Loading rules

- **Path rules.** Rules use Claude Code's `paths` field. Custom `applies_when`, `priority` and
  companion metadata are not loader controls. Keep every file under `.claude/rules` scoped with
  valid `paths` frontmatter unless its contents truly apply to every session. Do not hide maintainer
  notes behind patterns intended never to match.
- **Rule shape.** Rules summarize a requirement in at most six lines of guidance and end with one
  MUST line naming the guide to read. Engineering requirements live in docs/engineering. A link is
  not an automatic import.
- **Wrapper rule.** `15-cpp-wrapper.md` scopes extension-based wrapper guidance. C++-owned `.h`
  files and build-toggle work also enter through the task routing in CLAUDE.md; extensions alone
  cannot determine header language.
- **Skills.** Load task-specific references through the relevant skill; avoid loading every
  reference. A skill's `name` equals its directory name.
- **Validation.** Validate the actual YAML and referenced files when changing rules; a grep for
  paths alone does not establish correct loading behavior.

## Write current behavior

Write what is true now. Do not record change history, dates, "planned" or "for now" text, review
logs, decision records or internal ticket IDs in an instruction file. A lasting decision becomes a
terse rule in the matching engineering guide, with a one-line reason only when the rule would
otherwise look removable, and is edited in place when it changes (owner:
docs/engineering/30-documentation-release-and-change-rules.md § Decision rationale and retrieval).
When command behavior changes, update every instruction file that describes it, starting from the
owner in the table below.

## Reference convention

Form, one line, at the end of the block it serves: `Before <action>: MUST read <path> § <Heading>.`

- **Variants.** `When <condition>: MUST read ...`. Optional material:
  `If <condition>, MAY read ...`.
- **Trigger first.** One pointer per branch. `§` names an exact heading (`§ all` only for files
  under about 150 lines).
- **Banned wording.** "see", "for details" and "when needed" without a path, and a pointer to a
  pointer file.
- **Placement.** Rules end with exactly one MUST line. Skills put it in the step that needs it.
  Agent bodies have a "Required reading" list of at most three lines after Role. AGENTS.md uses it
  only for workflow moments.
- **Check.** `tools/check-agent-docs.sh` validates that the path exists and the heading is a heading
  of that file.

## Tables

A table may be any width when every cell holds one atomic lookup fact (name, path, label, value,
short phrase). A cell with a condition ("when", "unless", "only if"), a sequence, a recommendation
or more than one sentence turns the table into `When <X>: <do Y>.` bullets, numbered steps or
`**Key.** text` bullets. Machine-parsed tables keep their parsed shape. Never type a table separator
by hand: run `bash tools/harness.sh check markdown --file F --write`.

## One owner per fact

Each fact has one owner. Other locations either point (`MUST read owner § Heading`), keep a one-line
restatement ending `(owner: path § Heading)`, or lose the text. A machine owner (kind `machine`) is
a file or CLI output that is checked against itself, not against prose; a prose owner (kind `prose`)
must contain the canonical phrase.

## Owner table

Machine-readable: one row per fact. Columns are the fact id, kind, owner (`path § Heading` for
prose, `path § key` or `path` for machine owners), the canonical phrase that the prose owner
contains, and the comma-separated files that restate it with the `(owner: ...)` marker.

| Fact id             | Kind    | Owner                                                                                                | Canonical phrase                                                    | Restated in                                                                                                                                                                                                      |
| ------------------- | ------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| tool-guard          | machine | tools/harness/harness.json § hooks.tool_guard                                                        | -                                                                   | AGENTS.md, docs/development/enforcement.md                                                                                                                                                                       |
| tool-guard-message  | machine | tools/harness/harness.json § hooks.tool_guard                                                        | -                                                                   | -                                                                                                                                                                                                                |
| guard-needs-test    | prose   | docs/development/task-workflow.md § Deviations and test-first changes                                | `Prove a condition before guarding against it.`                     | AGENTS.md, .claude/skills/fix-sdk-defect/SKILL.md, .claude/skills/change-sdk-contract/SKILL.md                                                                                                                   |
| denial-not-bypassed | prose   | AGENTS.md § Validation                                                                               | `A denial is a decision, not an obstacle.`                          | docs/development/enforcement.md                                                                                                                                                                                  |
| run-mode            | machine | tools/harness/harness.json § profiles                                                                | -                                                                   | -                                                                                                                                                                                                                |
| patch-handoff       | prose   | docs/development/agent-routing.md § Review handoff                                                   | `task-brief --patch`                                                | -                                                                                                                                                                                                                |
| json-cookbook       | prose   | docs/development/harness-machine-interface.md § Cookbook                                             | `Every command accepts`                                             | -                                                                                                                                                                                                                |
| control-paths       | machine | tools/harness/harness.json § hooks.control_paths                                                     | -                                                                   | CLAUDE.md, .claude/agents/mechanical-editor.md, docs/development/agent-routing.md, docs/development/enforcement.md                                                                                               |
| agent-model         | machine | .claude/agents/\*.md § model                                                                         | -                                                                   | docs/development/agent-routing.md                                                                                                                                                                                |
| review-envelope     | machine | tools/harness-cli/schemas/review.schema.json                                                         | -                                                                   | .claude/agents/sdk-contract-reviewer.md, .claude/agents/embedded-arch-reviewer.md, docs/development/agent-routing.md                                                                                             |
| cpp-tidy-label      | machine | tools/harness/harness.json § profiles.cpp-tidy.when                                                  | -                                                                   | tools/harness/docs/coverage.md                                                                                                                                                                                   |
| formatter-pin       | machine | tools/clang-format.sh                                                                                | -                                                                   | AGENTS.md                                                                                                                                                                                                        |
| commit-format       | machine | .github/pull_request_template.md                                                                     | -                                                                   | AGENTS.md                                                                                                                                                                                                        |
| capability-gap      | prose   | AGENTS.md § Validation                                                                               | `If no harness operation does what you need, STOP.`                 | .claude/rules/10-build-config-and-profiles-rules.md, .claude/skills/verify-change/SKILL.md, tools/harness/README.md                                                                                              |
| output-filter       | prose   | AGENTS.md § Validation                                                                               | `Never pipe harness output into`                                    | docs/development/verification.md                                                                                                                                                                                 |
| result-shape        | prose   | AGENTS.md § Validation                                                                               | `Result shape:`                                                     | -                                                                                                                                                                                                                |
| c-only-not-cpp      | prose   | AGENTS.md § Reporting                                                                                | `does not prove the C++ wrapper`                                    | .claude/skills/verify-change/SKILL.md, docs/engineering/cpp-wrapper.md                                                                                                                                           |
| request-scope       | prose   | AGENTS.md § Request scope                                                                            | `need no task contract or builds`                                   | docs/development/task-workflow.md                                                                                                                                                                                |
| long-run-rule       | prose   | docs/development/verification.md § Long profiles and final task jobs                                 | `instead of polling`                                                | AGENTS.md, tools/harness/docs/maintenance.md, tools/harness/README.md                                                                                                                                            |
| markdown-check      | prose   | docs/development/verification.md § Documentation edits                                               | `check markdown --file FILE`                                        | tools/harness/docs/maintenance.md                                                                                                                                                                                |
| task-lifecycle      | prose   | docs/development/task-workflow.md § Task-aware completion                                            | `bash tools/harness.sh complete`                                    | AGENTS.md                                                                                                                                                                                                        |
| task-cost-report    | prose   | docs/development/task-workflow.md § Task cost report                                                 | `Never invent a price`                                              | AGENTS.md, tools/harness-cli/docs/reference.md                                                                                                                                                                   |
| failure-episodes    | prose   | docs/development/task-workflow.md § Retrospective and policy repair                                  | `An episode starts at a failure`                                    | -                                                                                                                                                                                                                |
| repair-extensions   | prose   | docs/development/task-workflow.md § Feedback and repair loops                                        | `means stop repairing that item`                                    | .claude/skills/verify-change/SKILL.md, docs/development/enforcement.md                                                                                                                                           |
| task-json-fill      | prose   | docs/development/task-workflow.md § Before editing                                                   | Plan approval binds it                                              | .claude/skills/verify-change/SKILL.md                                                                                                                                                                            |
| shared-state        | prose   | docs/development/task-workflow.md § Before editing                                                   | Shared state: none                                                  | .claude/agents/main-codegen-architect.md, .claude/agents/sdk-contract-reviewer.md, .claude/agents/embedded-arch-reviewer.md, .claude/skills/change-sdk-contract/SKILL.md, .claude/skills/fix-sdk-defect/SKILL.md |
| bootstrap-degraded  | prose   | docs/development/enforcement.md § Bootstrap and degraded operation                                   | `Stale Stop feedback is passive.`                                   | .claude/hooks/README.md, docs/development/task-workflow.md, tools/harness/docs/maintenance.md                                                                                                                    |
| ci-lanes            | prose   | tools/harness/docs/coverage.md § CI lanes                                                            | `CI is never a local pass`                                          | docs/development/enforcement.md, docs/engineering/cpp-wrapper.md, docs/engineering/20-api-security-reliability-quality-rules.md                                                                                  |
| why-line            | prose   | docs/engineering/30-documentation-release-and-change-rules.md § Decision rationale and retrieval     | `one-line reason only when the rule would otherwise look removable` | docs/development/instruction-maintenance.md, .claude/rules/30-documentation-release-and-change-rules.md                                                                                                          |
| test-writing        | prose   | docs/engineering/20-api-security-reliability-quality-rules.md § Test organization and infrastructure | `Use fake time, not sleeps.`                                        | docs/engineering/module-map.md                                                                                                                                                                                   |
| sync-rule           | prose   | docs/engineering/cpp-wrapper.md § Sync rule                                                          | `requires the matching wrapper change and manifest entry`           | .claude/rules/15-cpp-wrapper.md, .claude/skills/change-cpp-wrapper/SKILL.md, .claude/skills/change-sdk-contract/SKILL.md                                                                                         |
| exception-escape    | prose   | docs/engineering/cpp-wrapper.md § Open maintainer decision: `bugprone-exception-escape`              | `bugprone-exception-escape`                                         | .claude/rules/15-cpp-wrapper.md, .claude/skills/change-cpp-wrapper/SKILL.md, tools/harness/docs/coverage.md                                                                                                      |
| child-lifetime      | prose   | docs/engineering/cpp-wrapper.md § Decisions                                                          | `out-of-order destruction is a contract violation`                  | .claude/rules/15-cpp-wrapper.md, docs/engineering/cpp-wrapper-mapping.md                                                                                                                                         |
| wrapper-heap        | prose   | docs/engineering/cpp-wrapper.md § Decisions                                                          | `are rejected at configure time`                                    | .claude/rules/15-cpp-wrapper.md, docs/engineering/cpp-wrapper-mapping.md                                                                                                                                         |
| wrapper-validation  | prose   | docs/engineering/cpp-wrapper.md § Wrapper validation                                                 | `cpp-tidy-full`                                                     | .claude/skills/change-cpp-wrapper/SKILL.md                                                                                                                                                                       |
