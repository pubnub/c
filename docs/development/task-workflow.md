# Harness task workflow

## Setup

For initial source-based installation, install Rust >=1.85 with rustfmt/clippy and jq, then run
`bash tools/harness.sh bootstrap`. This is setup, not a step for every SDK task. Run
`bash tools/harness.sh self-check` and `doctor --profile phase` to check policy, baseline, hook
registration and tool prerequisites. A missing or stale binary produces hook context that explains
the bootstrap requirement. Build or runtime errors are reported as BLOCKED; a missing tool is never
a passing test.

## Task-aware completion

The coordinator chooses operations and authors observable acceptance criteria; the Rust runner
expands the repository's commands. The CLI does not interpret JIRA text or invoke an LLM. Use
`plan --all --summary --json`, `recommend --intent ...`, and `doctor` to discover capabilities
first. Resolve gaps with the user while continuing independent work. C-only profiles do not prove
the wrapper: a `cpp-wrapper` task requires the `cpp*` coverage labels.

### Before editing

For every SDK implementation task, create and review these documents in order under
`<drafts>/<id>/`. Use a few lines per file for a small fix.

| Checkpoint     | Record      | What the engineer approves                                                             |
| -------------- | ----------- | -------------------------------------------------------------------------------------- |
| Intent         | `intent.md` | Problem, origin, affected users, desired outcome, scope and constraints                |
| Specification  | `spec.md`   | Requirement IDs and observable outcomes, interfaces, assumptions, unresolved decisions |
| Implementation | `plan.md`   | File and work order, applicable skills, risks, Edit paths, Red targets and waivers     |

Before drafting `intent.md`, run `bash tools/harness.sh checkpoint --dirty`. If it lists files, stop
and ask the engineer which pre-existing mode to use (§ Pre-existing changes). Do not draft until
that is answered.

Before presenting `plan.md` for approval, list the files changed since the baseline, including
untracked ones, and check that `## Edit paths` covers each one. A changed path that the plan does
not cover means the plan is not ready.

Draft only the current artifact. Each stage runs a question loop: ask targeted questions where an
answer can change an observable requirement, constraint or implementation decision, and present the
draft with its open questions, then end the turn. Stay in the stage until no open questions remain
and the engineer approves the draft, or the engineer names the next stage in the prompt. Record
approval with `task-approve` and the engineer's own words in `--decision`. Draft the next artifact
only after that approval. Intent approval unlocks the spec. Spec approval unlocks the plan and the
`task.json` fields copied from it. Plan approval unlocks test writing and implementation. Use stable
requirement IDs and run `task-assess` to check the machine contract. `coverage_paths` scopes
changed-line evidence per requirement. The final `task-plan` command still creates the
checkout-bound verification record after edits. For a design-choice case, the coordinator drafts the
spec or plan from a deep-tier seat's options, and only when the user asked for one; otherwise the
coordinator presents the options to the user (owner: docs/development/agent-routing.md § Deep-tier
seats).

What each artifact holds:

- **Intent.** It bounds the scope: every requirement outcome must stay inside it. It supplies no
  `task.json` field.
- **Spec.** It holds requirement IDs and outcome prose only, one `### Rn` section per requirement
  under `## Requirements`. Tests, evidence labels, paths, verification and waivers are not spec
  content; they belong to `plan.md` or `task.json`.
- **Plan.** It holds file order, skills, `## Red targets`, `## Reviewed-only exceptions`,
  `## Edit paths` and `## Risks`. In `## Risks`, a **Shared state** entry lists every field the
  change adds or newly reads or writes from more than one thread, with its synchronization rule:
  context lock, `PUBNUB_ATOMIC_*`, ordered by thread join or semaphore, or single-thread. Write
  `Shared state: none` when no field qualifies. Before writing the entry: MUST read
  docs/engineering/01-concurrency-and-locks.md § Lock discipline (non-recursive locks).

`plan.md` carries three machine-read sections. A requirement's verification is derived from which
table names its ID:

- **`## Edit paths`.** The checkout-relative files and `DIR/` prefixes the work may change.
  `task-plan` records them as `edit_paths`; `task-brief` and `complete` report "changed outside plan
  edit paths: PATH" for any other changed path. Paths under `.harness/` are ignored.
- **`## Red targets`.** A table `| Requirement | CTest test | Expected failure |`, one row per
  requirement and test, written before plan approval. The test cell is exactly one registered CTest
  name (the executable junit reports), not a cmocka case. Several requirements may share a test. A
  requirement listed here is `tested`.
- **`## Reviewed-only exceptions`.** A table `| Requirement | Reason |`, one row per waived
  requirement, with a nonblank reason. A requirement listed here is `reviewed_only`.

The CTest name in Red targets is binding: `complete` matches it by exact equality with the passing
junit result. Case names inside a target are free and go into `red-baseline.md`. A new or renamed
CTest target is a plan edit.

`task.json` holds, per requirement, only these fields (fields: `schema --name task`):

| Field               | Source                              |
| ------------------- | ----------------------------------- |
| `id`                | approved `spec.md` requirement ID   |
| `outcome`           | approved `spec.md` outcome prose    |
| `evidence_required` | coordinator, rules below            |
| `coverage_paths`    | approved `plan.md` Edit paths       |
| `coverage_mode`     | coordinator, from the plan's choice |

`verification`, `tests` and `exception_reason` are not `task.json` keys; a contract that carries one
exits 2. They are derived from `plan.md` and bound by `plan_hash`. Label rules:

- Choose `profiles` from `info.when` of each profile in `inspect --section profiles --all --json`,
  or from `recommend --intent INTENT --json`. Take labels only from `available_coverage` in
  `task-assess --json`.
- A behavior requirement cites the unit-test label of each transport its code path reaches:
  `native-curl-unit-tests`, `native-socket-unit-tests`, or both for shared core.
- Add the `tsan-*` label of the same transport for locks, callbacks, threads, cancellation or shared
  state, and the `asan-*` label for memory ownership, allocation, buffers or undefined behavior.
- For a public header, feature toggle, CMake or C99 claim, add the label of each affected `portable`
  configuration (for example `minimal-c99-unit-tests`, `no-retry-compile-link`).
- A public header change cites `cpp-drift`.
- A provider-validation or build-configuration change cites `configuration-contracts`; a feature
  gate or dependency change cites `optional-dependencies-disabled-build`.
- `coverage_paths` lists the Edit paths that hold the requirement's production code, never test
  paths.
- `coverage_mode` is `gate` only when the plan requires changed-line coverage, the requirement has a
  Red targets row and the task runs on a toolchain in `coverage_gate_toolchains`; otherwise omit it.

Task contract rules (fields: `schema --name task`, `schema --name assessment`):

- **Placeholders.** A `REPLACE` placeholder left in `task.json` is an assessment gap.
- **Test names.** `task-assess` and `task-plan` list Red-target tests whose name is not a literal in
  the `tests/` CMake files under `unverified_static`. That is not a gap: names generated by CMake
  loops or configure options cannot be read statically. `complete` checks every Red-target name
  against passing junit results and is authoritative.
- **Profiles.** `profiles` in the contract lists what `task-verify` runs. Choose them by the label
  rules above.

### Approvals

Required approvals per task kind are `required_approvals` in `schema --name task-policy` (owner:
tools/harness/harness.json § task_types). Kinds `sdk` and `cpp-wrapper` require `intent`, `spec` and
`plan`; a missing stage is an assessment gap whether or not `task.json` has an `approvals` block.

Record each approval after the engineer has approved that exact file:

```sh
bash tools/harness.sh task-approve --input <drafts>/TICKET/task.json --stage intent \
  --approver-ref REF --decision "TEXT"
```

`task-approve` computes the path, Git blob digest and prerequisite digests from the file bytes,
writes `approvals.<stage>` in `task.json` and stores the decision text verbatim. It refuses without
an explicit `--approver-ref` and `--decision`, and refuses when an earlier stage is missing or
stale. It never approves on its own: the coordinator passes the engineer's actual decision. Editing
an approved file, or re-approving an earlier stage, makes that stage and the later ones stale; the
first gap in `task-assess` names the stage to reopen and approve again. Result fields:
`schema --name task-approve`.

### Resume from intent

On **Continue** or before the first implementation handoff, run `task-assess` and read the approval
gaps. Reopen the first missing or stale stage and its dependents, retain the drafts, present that
revision and run `task-approve` again when the engineer confirms it. If several tasks are pending,
ask which to resume. Keep implementation adaptations in `deviations.md` so the approved plan remains
available for comparison. The coordinator handles this checkpoint protocol; the CLI checks document
integrity and approval linkage, and the coordinator records the actual human decision.

### Deviations and test-first changes

For a new behavior or fix, derive a deterministic test from the approved spec. Record the
requirement ID, test target, expected failure and actual baseline result before changing production
code. A missing new API can initially fail at compile time. Record that fact, then show that the
behavioral assertion is exercised once the API exists. An unrelated build error or setup problem
does not establish the red case.

The test designer returns, per test, the requirement ID, the CTest target name and the expected
failure. The coordinator writes them into `## Red targets` of `plan.md` before plan approval, runs
each target through the harness and records the actual results and case names in
`<drafts>/TASK/red-baseline.md`. `red-baseline.md` is evidence for review, not an approval artifact,
and editing it does not stale the plan. A target name that differs from the plan is a plan edit, not
a deviation entry.

Each row reads `requirement | CTest target | observed result | run | failing case`. The run is a
verify run ID or an `iterate` report path under `.git/harness/iterations/`. `task-assess` reads that
run's JUnit report and reports a gap when the run is missing, does not show the target failed, or
the row names no failing case that appears in the run's logs. A target that failed to build counts
as failed when the run's logs contain its make error line (`{target}] Error`); the failing case is
then the linker or compiler symbol named in the logs.

A red run made outside the harness, for example in a container, is recorded as an external run: a
folder inside the task folder with an `external-run.json` manifest (image, commands, target, exit
codes, logs). The row names that folder. `task-assess` checks the manifest, the target, the failing
case and the target failure in the logs. The manifest is written by the coordinator, so the harness
cannot prove the commands ran; say so in the deviation record.

`task-approve --stage plan` refuses a plan whose tested red rows are not verifiable. `complete`
checks the same rows again, so a red row cannot pass only at plan time.

Hand the test and its baseline evidence back before the implementer changes production code. Keep
the agreed assertions fixed while repairing the implementation. The coordinator checks the test diff
against the handoff before accepting the green result. The coordinator and reviewers check the
test-first handoff.

The spec describes testable requirements and proof obligations, including regression cases or
negative behaviors people need to agree on, as outcome prose. Put test targets, implementation
cases, fixtures and sequencing in `plan.md`, never in the spec. The test writer derives detailed
assertions from the approved behavior and repo tests. Requirement-to-test traceability lives in
`## Red targets`.

Treat the approved plan as direction for implementation. If a repair changes only file locations,
helper structure, sequence or another implementation detail inside the agreed scope and constraints,
record the change in `deviations.md` and continue. Record what failed, why the alternative fits,
affected requirements and tests, justification, pros and cons, and how the change was checked. The
engineer can evaluate it with the finished diff. The approved plan remains the reference for that
comparison.

Outside the automatic repair loop, stop the affected work when the evidence calls for a change.
Classify it in order:

1. Goal or scope: reopen intent, then spec, then plan.
2. Can a caller, integrator or build user observe, rely on or have to act on it? That covers API,
   ABI, return and error values, callback and thread promises, caller-visible ownership, supported
   configurations, toggles and defaults. Then it is spec: revise and approve `spec.md`, update
   `task.json` `id` and `outcome` from it, then revise and approve `plan.md`. If code that worked
   before could break, it is spec.
3. Does it change how an unchanged spec is proved or delivered? That covers an approach that alters
   an approved plan constraint, a waiver added or removed, a Red target added, removed or moved to
   another CTest name, and an Edit path added. Revise `plan.md` and reopen plan review only; record
   an approach change in `deviations.md`.
4. Otherwise (a case renamed inside an unchanged CTest target, helper structure, sequence): no
   approval; record it in `deviations.md` and the case name in `red-baseline.md`.

Any `spec.md` or `plan.md` edit after approval stales that stage (`task-assess`: "stale human
approval: STAGE"; `task-brief`: `matches=false`; `task-open` and `complete` refuse). After a
re-approval `plan_hash` changed, so rerun `task-plan` and repeat both reviews. The test writer
updates affected assertions after approval and checks red again where feasible. Report material
deviations and why they mattered in the final summary.

When the approved approach fails in one configuration (a profile, feature set, transport or thread
schedule), the coordinator records a `deviations.md` entry before changing course:

1. Evidence: the profile, run ID, stage ID and the `explain RUN --stage ID --json` diagnostics, plus
   one profile where the same change passes.
2. Class: `approach-invalid` (the design cannot work in that configuration), `implementation` (the
   design works; the code is wrong), `test-defect` or `setup` (the stage failed before any test
   ran). The coordinator chooses the class; the harness records evidence, not the cause.
3. Cause, for `approach-invalid`: `concurrency`, `feature-set`, `transport`, `platform`, `allocator`
   or `provider`.
4. Scope: reopen the spec only when the fix changes what a caller can observe (rule above). A fix
   that keeps it, such as making a shared field atomic or lock-protected, is a plan-level deviation:
   record it and continue, and reopen plan review only if it alters an approved plan constraint.
5. Prevention: when a rule, skill, plan section or the `when` text of a profile already named the
   constraint and the plan missed it, file a retrospective finding (§ Retrospective and policy
   repair). When nothing named it, state the constraint the plan lacked.

### Select a task identifier

Use ordinary requests such as “analyze GitHub issue 42”, “review GitHub PR 42” or “analyze Jira
PROJECT-N”. The GitHub object type comes from the words issue or PR, a full link, or an explicit
prefix. Use GitHub's issue endpoint for issues and PR metadata and changed files for pull requests.

- GitHub issue: use `GH-N`. GitHub PR: use `PR-N`. A numeric reference in a GitHub issue or PR
  request uses that checkout's selected GitHub fetch remote. A full reference supplies the
  repository. Resolve ambiguity explicitly if neither the request nor the remote establishes it.
- A bare Jira-shaped key such as `PROJECT-N` routes to the configured Jira connector. Use supplied
  ticket text if the connector is unavailable. Reserved local and GitHub prefixes retain their
  meaning. A user-supplied local name stays local when the request identifies it as such.
- For a local implementation request, `task-init --kind KIND` returns the new `LOCAL-…` ID.
- For number collisions from another GitHub repository, use `GH-owner-repo-N` or `PR-owner-repo-N`
  and keep the source URL.

Analysis and PR review can read their source without allocating a contract. Carry source identity
into implementation when requested. Connector reads do not authorize issue, PR or review writes.

```sh
# Scaffold task.json for a registered kind (also checkpoints the tree and lists protected files
# with uncommitted work: pass that list to every worker). Leave task.json unedited until plan approval.
bash tools/harness.sh task-init --kind sdk --id TICKET
bash tools/harness.sh task-assess --input <drafts>/TICKET/task.json
# Record each stage the engineer approved (intent, spec, plan; § Approvals).
bash tools/harness.sh task-approve --input <drafts>/TICKET/task.json --stage intent --approver-ref REF --decision "TEXT"
# Refresh the dirty-file list just before each implementer handoff (read-only; writes no ref).
bash tools/harness.sh checkpoint --dirty
# While implementing, run the focused loop.
bash tools/harness.sh iterate --profile P --target T --tests REGEX
# After the final changes, bind verification to the checkout. Editing task.json, plan.md or an
# approved file afterwards makes the plan stale: task-open refuses until task-plan is rerun.
bash tools/harness.sh task-plan --input <drafts>/TICKET/task.json --output <drafts>/TICKET/plan.json
bash tools/harness.sh task-open --input <drafts>/TICKET/task.json --plan <drafts>/TICKET/plan.json --reviews-dir <drafts>/TICKET
# Run EVERY profile in the contract with its declared baseline.
bash tools/harness.sh task-verify --reuse-fresh --jobs 4 --detach
# Use the printed JOB_ID; run this one waiter through host background completion if needed.
bash tools/harness.sh job wait JOB_ID --timeout 3600
# Hand the brief and the patch (docs/development/agent-routing.md § Review handoff) to both
# read-only reviewers, then record each verdict.
bash tools/harness.sh task-brief --patch
bash tools/harness.sh task-review --scope sdk-contract --status APPROVED
bash tools/harness.sh task-review --scope embedded-compatibility --status REVISE --findings findings.json
bash tools/harness.sh complete
```

Review fields: `reviews[]` and `routing_audit` in `schema --name completion`, `review_roles` in
`schema --name repository`. Operation details: `help --json --command ID`.

- **Dirty list.** `checkpoint --dirty` returns a fresh `dirty_protected_files` and writes no ref.
  Run it before each implementer handoff, because files edited since `task-init` carry uncommitted
  work too. Snapshot names are create-only: `checkpoint --id TICKET` after `task-init` is refused,
  so the `task-init` snapshot stays the pre-task copy.
- **Plan staleness.** `task-plan` records digests of `task.json`, `plan.md` and the approvals block
  in `documents`. `task-open` refuses with "plan stale: FILE changed; rerun task-plan" when one
  differs.
- **Edit-path scope.** `task-brief` lists `gaps` and `edit_paths`; `complete` reports "changed
  outside plan edit paths: PATH". Resolve each by moving the change or by revising and re-approving
  `plan.md`. `task-brief` also lists `approved_artifacts` (path, digest, whether it still matches);
  `matches=false` means stop and approve the file again.
- **Targeted versus full runs.** During implementation use `iterate` or a focused
  `verify --profile P --tests REGEX`. `task-verify` runs every profile in the contract and is the
  full run before completion.
- **Integration.** The `integration` profile builds curl and socket and runs tests against live
  services. Add it to a contract or run it only with explicit approval (owner: AGENTS.md § Ask
  first).

### Pre-existing changes

`task-init` stops when the working tree holds uncommitted files outside `.harness/` that the task
does not own. It exits 2 with reason `dirty_tree` and lists the files. Choose one of:

- `--preexisting adopt`: the files become task changes. They must be in `## Edit paths` and are
  scope-checked.
- `--preexisting carry`: the baseline becomes HEAD, and the files are recorded with their blob
  hashes. Untouched carried files are excluded from scope. An edit to one of them is checked again.
  Carry needs the baseline at HEAD, and it prints a yellow warning naming the carried files.

Commit or stash unrelated work first when you can. The scope check runs again at plan approval, so a
change outside `## Edit paths` stops approval before implementation starts.

### The final gate

`complete` and the project's Stop hook use the same task evaluator.

- **Success.** It requires a current plan with a ready assessment (current approvals included), no
  changed path outside the Edit paths, all selected profiles passing for the task baseline, each
  requirement's coverage, each Red-target CTest name passing, and each required review scope
  approved for that task/plan/run.
- **Contract fields.** `task.json` holds `id`, `outcome` (from the spec), `evidence_required`,
  `coverage_paths` and `coverage_mode`. Verification, tests and waiver reasons come from `plan.md`.
- **Report.** It maps requirements to run IDs, stage IDs, log paths and parsed report details.
- **Coverage labels.** They are declared policy, not independent proof of test adequacy; reviewers
  must judge semantics.
- **Records.** Reviews and plans remain local records, not signed attestations or authenticated
  agent identities.
- **Exit codes.** Malformed inputs exit 2, incomplete evidence exits 1, complete evidence exits 0.

### Invalidation and worktrees

- **Invalidation.** Changing source, contract, included policy, baseline or runner invalidates
  evidence. Replan, verify and review the final state.
- **Active task.** `task-open` replaces only this checkout's active task pointer. Independent
  concurrent tasks need separate Git worktrees, and a copied plan or active pointer is rejected in
  another checkout.
- **Locks.** Verification locks serialize builds per checkout, not across worktrees; do not
  configure worktrees to share external build/output directories.

### Stop hook

- **Purpose.** Stop is a bounded reminder for implementation work, not a gate on every conversation.
  It requests continuation at most once per user turn and immediately respects stop_hook_active.
- **Baseline.** The UserPromptSubmit adapter records a fresh baseline for each user turn. An
  unchanged SDK input set and unchanged task activation allow the turn to end, even with
  pre-existing uncommitted changes or an incomplete active task. If UserPromptSubmit is unavailable,
  SessionStart provides a coarser session baseline; register UserPromptSubmit for reliable
  separation between coding and later read-only turns.
- **Activation.** task-open explicitly activates verification of existing work. It writes a new
  activation ID on every invocation, including reselection of the same task.
- **Triggers.** With hooks.require_task enabled, only changes within the configured protected
  source/build boundary or task activation trigger the task reminder.
  Documentation/configuration-only edits use their own appropriate checks; they do not demand SDK
  contracts and architecture reviews. Other repositories using profile-only completion retain their
  configured full input fingerprint.
- **Limits.** The adapter does not classify natural-language intent or authenticate which process
  edited a file. Concurrent writes in the same checkout can look like current-turn work; use
  separate worktrees.
- **Degraded operation.** Missing turn/session baselines, missing/stale binaries, missing policy and
  adapter failures produce passive systemMessage warnings instead of Stop.additionalContext or a
  blocking error (owner: docs/development/enforcement.md § Bootstrap and degraded operation). A
  passive warning does not mean verification succeeded. Explicit verify/complete and CI gates remain
  strict.

### Requests that need no task

Explaining code, investigating, planning or drafting commit messages requires no task contract,
build or verification run (owner: AGENTS.md § Request scope). Read-only reviews can report findings
without approving an implementation. For implementation handoff, distinguish local verification from
CI-only platform checks. Required CI checks govern merge/release readiness and need not be
reproduced on every developer machine.

## Exceptions and task boundaries

User acceptance of missing requirements must be explicit: record the original requirement, reason,
user approval reference and revised scope in the task decision record, amend the contract
accordingly, and regenerate the plan and reviews. Keep the previous contract/decision for audit. Do
not silently remove a check, forge approval, or count an unrun test as passed. Repository-required
coverage/review scopes still apply; changing them is a policy change for review. A blocked task can
report completed/uncompleted criteria without claiming verified success. There is no automatic JIRA
override or authentication of a user's approval in local JSON.

## Completion history

After `complete` passes, write the human handoff to Markdown and archive it explicitly:

```sh
bash tools/harness.sh task-archive --id TASK --summary <drafts>/TASK/outcome.md
bash tools/harness.sh task-history --limit 10
bash tools/harness.sh task-history --task TASK
bash tools/harness.sh task-history --entry ENTRY
```

The archive rechecks completion. It stores a plain-language handoff for any reader, plus a compact
internal verdict and requirement count. Repeating the same task ID and verified plan preserves the
original entry. Explain the result, why decisions changed, affected users, and any remaining limits
in plain language. Omit local run IDs and raw log paths from the handoff.

The coordinator writes `outcome.md` with two fixed sections:

- `## Deviations`: one line per `deviations.md` entry (what changed from the approved plan, why,
  affected requirement IDs), or `None` when the file is absent.
- `## Policy changes`: one line per retrospective change (class, changed file, replay), or `None`. A
  weakening change waiting for the engineer is listed as pending.

In Git this history sits in `<git common dir>/harness-shared/history` and is readable from other
linked worktrees. It has its own lifetime. Review receipt pruning does not prune it. Keep active
tasks, build paths and hook/job state checkout-local. Switching branches retains ignored task files,
so confirm the task and branch before resuming. Keep a linked worktree until its pending artifacts
are saved somewhere durable.

Keep the newest records with an explicit retention operation. Preview with
`bash tools/harness.sh task-history --prune-keep 100`. Add `--apply` to remove those older entries.
This operates on archive records only and does not remove reviewer receipts or run logs.

## Locate harness files

Run `bash tools/harness.sh paths --json` to locate the checkout's runtime files, editable drafts and
shared history. `<drafts>` in this document means the `drafts` value from that output: the
checkout's private Git directory plus `harness/tasks`, for example `.git/harness/tasks` in the main
checkout and `.git/worktrees/NAME/harness/tasks` in a linked worktree. Runtime state and drafts both
use the private Git directory. Shared receipts and completion history use the common Git directory.
Worktree removal discards private runtime state and drafts. Archive outcomes that should survive,
and save any unfinished drafts you want to keep.

Drafts from before this location are found under `.harness/tasks/`. `task-init` and `task-assess`
report each one as a gap, `legacy draft location`. Run `bash tools/harness.sh task-migrate-drafts`
once: it moves each folder, rewrites its approval paths, and asks you to rerun `task-plan` for each
moved task, because the plan binds the task file.

## Feedback and repair loops

During implementation, diagnose and repair ordinary failures without asking the engineer. Isolate
the smallest failure, state the hypothesis, make a focused correction and rerun `iterate`. Run
`task-verify` and obtain fresh reviewer verdicts on the integrated result.

After each unresolved cycle, append an attempt entry to `<drafts>/<id>/attempts.md`: cycle, run ID,
stage ID, hypothesis, change and result. Attempts are not decisions.

Record each successful decision that departs from the approved intent, spec or plan in
`deviations.md`, with its reason, justification and pros and cons. Inside this automatic loop, a
deviation from spec or plan is recorded and the work continues; it does not stop for review. The
completion summary and `task-history` carry these entries.

Stop earlier than the third cycle if failures repeat without new evidence or alternate between
regressions. After two unresolved cycles, run one deep-tier diagnosis as the third and last cycle
(owner: docs/development/agent-routing.md § Deep-tier seats). A diagnosis never adds a cycle.

If the third cycle also fails, remove the `deviations.md` entries this loop added, report the
attempt entries, and advise the engineer which change to `plan.md` or `spec.md` is needed. Ask
before any further work.

Return an approved contract change to human review. Report unresolved attempts and their evidence in
the final summary. The Stop hook can request continuation once per user turn.

## Retrospective and policy repair

After a task ends, classify each difficulty before proposing any change. Use the first category
whose evidence matches:

1. **Stale binary.** A "stale" or "policy is invalid" notice, or `self-check` reporting
   `ready=false`.
2. **Test-run setup.** `explain RUN --stage ID` shows a configure, build or prerequisite failure
   before any test ran.
3. **Test defect.** The test failed against code that meets the approved spec, or passed on the red
   baseline.
4. **Agent deviation.** The action breaks a rule stated in the agent's definition or a loaded skill;
   quote the rule.
5. **Enforcement gap.** The rule exists, the action broke it, and no hook denial or gate gap appears
   in `activity` receipts or stage results.
6. **CLI gap.** No harness operation provides the needed capability; a gap note exists.
7. **Wrong instruction.** The agent followed a stated rule and the rule produced the failure.
8. **Missing instruction.** No rule reachable from the agent's definition covers the action.
9. **Unclear instruction.** A rule covers it, but two readings exist and the agent chose the other.

Apply only categories 4, 5, 7, 8 and 9 as policy changes, one finding per change. A CLI gap
(category 6) ends at its gap note unless the task authorizes harness work (owner: AGENTS.md §
Validation).

1. Write the finding: category, evidence, and the rule or gate it changes.
2. Classify the change. A **weakening** change removes or narrows a deny rule, scope, coverage
   label, required approval, review or stage, or adds an exempt role; it waits for the engineer.
   Every other change is applied by the coordinator and listed in `## Policy changes`. Items under
   AGENTS.md § Ask first still need the engineer.
3. Run `checkpoint --id TASK-policy` before the edit; the name must not exist yet.
4. Add a replay that fails before the change and passes after: a contract test in
   `tools/harness/tests/contracts.rs` for policy or hooks, a `task-assess` throwaway input for task
   rules, or `check markdown` and the `agent-docs` stage of the `harness` profile for instruction
   text. A new deny rule also needs a case showing the intended action is still allowed. When the
   failure can only be reasoned about, say so in the finding.
5. Apply the edit: the coordinator edits policy JSON and Markdown, main-codegen-architect edits
   harness Rust (owner: docs/development/agent-routing.md § Reserved control files). Run the checks
   for the changed component (owner: tools/harness/docs/maintenance.md § Select checks by the
   changed component).
6. On a failed check or replay, restore from the checkpoint. Do not attempt the same finding again
   in that session.

## Observe long jobs without model polling

Follow [verification.md](verification.md) for named run/job execution, wait timeouts, cancellation
and the validation-moment table. `activity --limit 20` gives local operation receipts, not provider
usage or authenticated identity. Source and policy changes invalidate evidence; reuse only through
the freshness evaluator. A commit alone is not a final-task boundary.
