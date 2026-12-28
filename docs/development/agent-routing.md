# Agent routing and bounded handoffs

The coordinator owns task interpretation, scope, semantic decisions and final acceptance. A worker
owns a bounded collection/edit task. Background execution is a scheduling choice; fresh context is a
context-cost choice. Neither guarantees lower total cost on its own.

## Roles and requested model tiers

Owners: CLAUDE.md § Work routing. The requested model of each role is the `model:` in its agent
frontmatter (owner: .claude/agents/\*.md § model). One small lookup or trivial command stays inline
in the coordinator, because worker startup costs more than it saves.

Fast/standard/deep are role concepts; Claude frontmatter uses real model aliases haiku/sonnet, and a
deep-tier seat is the built-in `Plan` agent with `model: opus` for design-choice drafting, or the
pinned `repair-diagnostician` agent for repair diagnosis. Other agent hosts map those concepts using
their own configuration. The Rust CLI does not select models or launch agents. Host/provider
availability and effective managed/local settings can override or restrict requested models. Do not
promise a particular bill.

The coordinator runs on the main session's model, which the engineer picks at session start (Claude
Code: `/model`); no document requires a tier for it. The coordinator dispatches a deep-tier seat
only when the user explicitly asks for Opus or deep-tier analysis in the prompt, or for the repair
diagnosis in § Deep-tier seats. Otherwise § Deep-tier seats lists where one is offered. The
coordinator never picks Opus by itself. When a host denies the deep tier, report that limitation and
continue at the standard tier.

The pre-tool hook enforces this for Claude Code: an Agent call whose `model` differs from the
`model:` pinned in `.claude/agents/<subagent_type>.md` is denied (`hooks.agent_model_guard` in
`harness.json` names the directory). Omit `model`; there is no in-prompt bypass. Agents without a
pin or definition file (built-in and plugin agents) are not restricted, and an unreadable definition
only produces a warning.

Markdown, JSON, Rust and agent configuration are not inherently mechanical. Defining what a rule,
acceptance criterion, fingerprint or review gate means is semantic work. Applying its already
specified transformation may be mechanical; it still needs integrated verification and review.

## Decide whether to delegate

- **When.** Delegate when the intermediate searches/reads would substantially enlarge main context,
  or when a specified edit is repetitive across files. Keep a small bounded lookup/command inline.
- **Waiting.** Independent investigations can run in background while the coordinator continues
  other work. Wait at a dependency boundary. Do not poll workers through repeated model calls; use
  the host's completion notification.
- **Source state.** Do not run reviews/verification on a source state being edited. Keep write
  scopes disjoint and use separate worktrees for independent writing tasks; review the final
  integrated state afterward.

Project settings request normal subagent mode with CLAUDE_CODE_FORK_SUBAGENT=0 on supporting Claude
versions. It avoids choosing a full-conversation fork by default; check the effective client
settings. An older client or managed/local override can change behavior.

- **Context.** Do not forward the main transcript, large ticket history or logs manually even when
  starting a fresh worker.
- **Hosts without isolated workers.** Keep the task inline or account for inherited context when
  delegating.

## Investigation handoff

Supply root, one question, path/symbol scope, relevant constraints, evidence expectations and an
output budget. This is a handoff convention, not a CLI command or enforced JSON schema.

Fields: `question`, `scope` (paths/symbols), `constraints` (read only; separate observed facts from
inference), `evidence` expected, `output_budget`.

When the question comes from a reported source, hand over the symptom and the question. Name the
author's proposed cause or fix as a hypothesis to check, and ask what else could produce the
symptom. Do not hand it over as the answer to confirm (owner: docs/development/task-workflow.md §
Reported sources).

repo-investigator returns referenced findings and unknowns. The coordinator spot-checks decisive
references and judges whether evidence is sufficient. If the question needs architecture judgment,
keep that judgment with the coordinator/architect or split off another factual question; do not keep
retrying a fast model until it guesses. Keep the question and output budget bounded; the coordinator
spot-checks decisive findings.

## Mechanical edit handoff

Supply an explicit allowlist, exact old/new transformation, preserved invariants and checks:

Fields: `files` (allowlist), `transformation` (exact old and new text), `invariants`, `acceptance`.

The coordinator has already chosen the canonical path. The mechanical worker does not make that
policy decision. If the old text does not match, the allowlist is incomplete, or semantics are
unclear, return NEEDS_SPEC before editing. For a move/deletion/command, return it to the coordinator
rather than simulating a move by leaving two files. No SDK C/C++/CMake/Make or generated SDK output
edits go through this worker. Protected source write hooks additionally reject its role; arbitrary
Markdown allowlists are prompt-scoped, not mechanically enforced by those hooks.

The mechanical worker has no shell and reports verification NOT_RUN. Post-edit hook feedback is only
what it observed, not proof a profile passed. The coordinator checks the full diff, dispatches
actual harness verification and gets the applicable independent reviews. APPLIED is not completion.

## Implementation handoff

For a functional change, supply the requirements and acceptance criteria from the task contract, the
scope paths, and a fresh `dirty_protected_files` list. Refresh the list with `checkpoint --dirty`
immediately before the handoff; the `task-init` list misses files edited since (owner:
docs/development/task-workflow.md § Select a task identifier). Those files carry uncommitted work
that Git cannot restore: the worker edits them with targeted Edit calls only and reports any
unexpected "shrank" warning at once. The checkpoint (`restore FILE --checkpoint NAME`) and the
per-edit backups (`restore FILE --list`) are the recovery path. The coordinator checks
`git diff --numstat` for unexpected large deletions before review.

The scope the worker may change is the P2 Edit paths section of the approved `plan.md`; pass those
paths and the P5 Red tests rows (test ID, requirement, exact registered test name, expected
failure), not the whole plan. `task-brief` and `complete` report any changed path outside them. When
the work needs another path or a new CTest target, return `BLOCKED` so the coordinator can revise
and re-approve the plan.

For a repair round, pass each review that returned REVISE as its own input: `embedded_review` for
embedded-arch-reviewer and `sdk_contract_review` for sdk-contract-reviewer, each holding the stored
envelope's `status` and `findings`. The worker handles `sdk_contract_review` findings like
`embedded_review` findings and reports each unresolved finding ID in `open_risks`. A worker that
changes behavior beyond the finding returns `BLOCKED`.

A worker receives the shell rules at start from the harness (owner: tools/harness/harness.json §
hooks.shell_rules). Do not repeat them in the brief.

Tell workers with a shell to read harness facts with `schema --name NAME` and `help --json`, not
from schema or source files (owner: AGENTS.md § Validation). State the validation moment and
explicit target/tests or milestone profile. Follow [verification.md](verification.md) for named
jobs, one host-background waiter, and commit versus final acceptance. Do not send a worker the
entire tool implementation reference for SDK work.

For a non-trivial task also supply a start map, so the worker does not rediscover the code. A task
is non-trivial when it adds a stage or feature across three or more files or touches a subsystem the
worker has not seen; an edit to named files is not. This is a handoff convention, not a CLI command
or enforced JSON schema.

Fields: `entry_points` (files and symbols to read first), `precedent` (an existing similar feature
or stage to copy, with its path), `registration_points` (every place a new thing must be wired:
policy, dispatch, docs, tests), `test_pattern` (one existing test to imitate), `ruled_out`
(approaches or files already excluded).

If the coordinator cannot fill a field, run a repo-investigator pass first; do not send the worker
in blind. A small task with named files needs no start map. For non-trivial work without the
required start map, the implementer returns `BLOCKED` with the missing field; the coordinator
provides it or delegates the investigation separately. Do not infer a policy decision.

### Independent test design and parallel work

For test-first SDK tasks, the coordinator can dispatch Sonnet `c-sdk-test-designer` on the approved
baseline. Give it the approved spec, plan, test source paths, requirements and existing test
patterns. Keep the candidate implementation out of the initial test handoff. The tests role can edit
test source and header files only and returns the handoff table (owner:
docs/development/task-workflow.md § Project binding). The plan names the tests. After approval the
test designer writes them and the architect makes fixture and registration edits. The handoff table
is `requirement | T id | registered test | file | expected failure`. The coordinator runs the named
red tests and records the results. Keep accepted assertions fixed across repairs unless the approved
deviation process permits a change. A target that needs a different CTest name is a class 3d
deviation when the approved intent allows it; otherwise it is returned as `BLOCKED`. Before changing
them: MUST read docs/development/task-workflow.md § Deviations and test-first changes.

Use separate writing worktrees only for parts with a stable interface and disjoint write paths. Give
workers the same frozen revision, requirement IDs, owned paths, shared interface assumptions,
dependencies, expected test targets and handoff format. Give shared headers, fixtures and test
registration one owner. Sequence dependent work. The coordinator checks every patch against its
write scope and verifies the integrated tree once edits are complete.

## C SDK skills

| Work                                            | Skill                          |
| ----------------------------------------------- | ------------------------------ |
| Resolve an issue, PR or local request           | `c-sdk-task-intake`            |
| Inspect an active task and outstanding evidence | `c-sdk-task-status`            |
| Inspect or wait for a verification job          | `c-sdk-progress`               |
| Explain a failed verification run or stage      | `c-sdk-diagnose`               |
| Check harness readiness in a new session        | `c-sdk-harness-check`          |
| Browse completed local work                     | `c-sdk-task-history`           |
| Write API docs, Doxygen or examples             | `c-sdk-doc-author`             |
| Explain a legacy API transition                 | `c-sdk-migration-guide-writer` |
| Port a consumer from legacy c-core              | `c-sdk-migrate-legacy`         |
| Review a PR or local diff                       | `c-sdk-pr-review`              |
| Draft a PR body from the diff and evidence      | `c-sdk-pr-writer`              |
| Design or write deterministic SDK tests         | `c-sdk-test-writer`            |
| Discover harness commands, schemas and policy   | `c-sdk-harness-cli`            |

The `c-sdk-` prefix reduces ambiguity with installed skills. Agents with harness access load
`c-sdk-harness-cli`. Sonnet `c-sdk-test-designer` loads `c-sdk-test-writer` for independent design
and test edits. Give it the approved spec and test conventions before sharing implementation. The
coordinator runs the accepted tests. The implementation worker can use the same test-writing skill
when independent design is not needed.

GitHub loads the PR template from `.github/pull_request_template.md`. The PR writer uses that
canonical source, including its release-bot format and footer rules.

## Review handoff

On a new client/role setup, the reviewer must demonstrate it can read the supplied patch and cite a
real affected file before its verdict is usable. A no-tool or unreadable-input response is
unavailable review, not a substantive REVISE. Permit at most one fresh retry; report any fallback
role explicitly and never relabel it as the pinned reviewer. A smoke test is not approval.

sdk-contract-reviewer and embedded-arch-reviewer have only Read, Grep and Glob. They cannot run git
or any command, so the coordinator supplies everything they would otherwise collect. Before starting
a review, after verification passes on the final state:

1. Run `bash tools/harness.sh task-brief --patch` after the last edit; the coordinator is the single
   owner. It prints the brief and writes `<drafts>/ID/changes.diff` and `changes.json` (sha256, byte
   counts, source fingerprint) in the task directory. The diff runs from the task baseline to the
   worktree through a private git index, so the real index stays untouched, and it includes
   untracked files that are not ignored. `task-review` records the patch sha256 as `patch_sha256`
   and `complete` reports a mismatch with the current patch or fingerprint; after any later edit,
   rerun `task-brief --patch` and review again. When the patch is too large for one seat, add
   `--split top-level`: it also writes `changes-GROUP.diff` per top-level directory (root files are
   `_root`), listed in `changes.json`, so each reviewer seat gets one group.

   `task-brief --patch` is the only route to the patch: the hook denies a hand-built patch or index
   file in the drafts folder. When it cannot write the patch, report BLOCKED with its output.

2. Give each reviewer the path of that patch (or its group patch), the `task-brief` output
   (requirements with verification and tests derived from `plan.md`, run IDs, evidence paths,
   changed paths) and the reference revisions. The brief carries `approved_artifacts` (paths and
   digests of the approved intent, spec, plan, `plan.md` and `deviations.md`), `edit_paths` and
   `gaps`. Reviewers open the patch and approved artifacts with Read. Follow affected call paths and
   check argument ownership, callback lifetimes and relevant surrounding contracts. Output format:
   never set the reviewer's output format. Do not ask for a prose verdict. The reviewer's final
   message must be the review envelope in its agent definition (one fenced `json` block, nothing
   after it). Paste the brief's `run_id`, `task_hash`, `plan_hash`, `source_fingerprint` and
   `patch_sha256` into the prompt verbatim. A prose verdict is not a review: `task-review` refuses
   it, so re-dispatch that reviewer. Resolve each gap before review, or hand it over as an open
   item. A `matches=false` artifact changed after approval; stop and get it approved again.
3. Treat a review that says it could not see the diff as incomplete; resend with the patch.

Record the verdict with `task-review` only after the reviewer ran on the current state. The envelope
is the reviewer's final message (owner: tools/harness-cli/schemas/review.schema.json). With
`require_review_provenance`, `task-review` reads the host's stored text of that message itself; the
coordinator does not pass text. Pass `--reviewer-report AGENT_ID` only to choose among several
receipts.

Review seats: the pinned reviewers are the standard tier. For an ownership or concurrency diff the
coordinator may add a deep-tier seat only when the engineer asks for Opus (§ Deep-tier seats).
Report it as an extra seat and preserve the pinned review scopes. The Agent model guard above still
denies a `model` that differs from a pinned definition.

## Deviation handoff

The coordinator passes the architect's proposed `deviations.md` entry, approved artifact paths,
affected requirements, proposed test or path changes, and focused evidence to
`harness-deviation-reviewer`. The coordinator sends the reviewer the current `## D-n rK` block and
the approved intent, spec and plan. The reviewer replies with one JSON block. The coordinator
records it with `bash tools/harness.sh task-deviation --entry D-n`; only a recorded APPROVE of the
current revision lets the entry be applied. The coordinator relays the verdict to the architect and
follows the revision loop and stop conditions (owner: docs/development/task-workflow.md § Deviations
and test-first changes). Use the final review seats only after full verification and patch
generation.

## Deep-tier seats

A deep-tier seat designs or diagnoses; it never edits. For a design choice dispatch the built-in
`Plan` agent with `model: opus`; for a repair diagnosis dispatch `repair-diagnostician`, whose
frontmatter pins the model; never pass a deep `model` to a pinned agent, because the guard denies
it. `Plan` has no Edit or Write tool but keeps Bash, so the brief states that it writes nothing. It
returns text, and the coordinator writes the file. Do not forward the transcript (§ Decide whether
to delegate).

Detecting a breach of a stated rule is standard-tier review work. A deep-tier seat runs only when
the user explicitly requests it in the prompt, or for the repair diagnosis below. Otherwise the
coordinator works at standard tier and offers the seat to the user, with the options, in these
cases:

- **Design-choice case.** While drafting `spec.md` or `plan.md`, an ownership, ABI, public-API,
  lifecycle or synchronization decision has two or more viable options and no `docs/engineering/`
  rule decides it, or the change reverses such a rule. Input: the approved intent or spec, the
  affected rule (file and heading) and the caller list from a repo-investigator pass. Output: the
  options with trade-offs and a recommendation. The coordinator writes the draft from it, and the
  engineer approves the draft as usual.
- **Repair diagnosis (runs without asking, after two failed approaches).** Dispatch
  `repair-diagnostician` once per problem, when `task-attempt` reports the state `diagnosis_due`.
  Input: the `loop` and `item` of the problem, the two recorded approaches,
  `explain RUN --stage ID --json` diagnostics, the test diff and the paths. Output: the JSON block
  of its agent file. Record it with `task-attempt --diagnosis`; the implementer applies the
  recommendation in the final attempt. Report it as an extra seat in the final summary. Its result
  is not a user-approved decision.

A pinned editor applies the result: main-codegen-architect for SDK code and harness Rust, the
coordinator for policy JSON and Markdown (§ Reserved control files). `complete` exiting 0 is the
final acceptance; no deep-tier seat decides it.

## Host plan mode

Plan mode is a session mode of the host. It is not the built-in `Plan` agent, not a model choice,
and not `plan.md`.

- The authoring skills use it for drafting and review, as § Host plan mode of each skill says:
  [intent-authoring](../../.claude/skills/intent-authoring/SKILL.md),
  [spec-authoring](../../.claude/skills/spec-authoring/SKILL.md) and
  [plan-authoring](../../.claude/skills/plan-authoring/SKILL.md).
- Accepting a plan in the host approves only the document that was presented. `task-approve` records
  the stage approval. What may be written next is decided by the task gates.
- Do not use it without a person present.

## Local memory and public decisions

Agent definitions, skills, short rules and reviewed engineering docs are shared. Automatically
accumulated memory and settings.local.json stay local/ignored.

- **Upgrades.** Keep existing local notes during upgrades; an ignore pattern does not untrack
  already committed files. If memory was committed, review it and use git rm --cached for that
  directory when moving it out of version control.
- **Content.** The implementer retains project-scoped memory at the repository root; record only
  verified tool or environment quirks unavailable from code/docs. Keep the index small and remove or
  promote stale notes. Never store secrets, plans, change-set status or repeated call traces as
  memory. Portable rationale belongs in code or shared docs, as a Why line next to the rule in
  docs/engineering.
- **Reviewers and investigators.** Their definitions omit automatic memory and explicitly disallow
  writes/shell access. See the host's subagent memory documentation before changing those
  restrictions.
- **Use.** A coordinator may supply a relevant local note to read; revalidate it rather than
  treating it as proof.

## Source guidance

- Claude subagents: https://code.claude.com/docs/en/sub-agents
- Instruction loading: https://code.claude.com/docs/en/memory

## Reserved control files

Mechanical workers cannot edit the paths in `hooks.control_paths` (owner: tools/harness/harness.json
§ hooks.control_paths). The coordinator maintains policy JSON and Markdown among them, including
`docs/development/`; main-codegen-architect maintains harness Rust. This restriction applies even to
exact transformations. Before changing hook policy and role-attribution configuration: MUST read
docs/development/enforcement.md § Source and control routing.
