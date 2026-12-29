---
name: verify-change
description: Verify coherent SDK phases and final tasks using the Rust harness, independent contract and embedded reviews, and current task-bound evidence.
---

## When to use

Use this task-contract workflow for functional SDK implementation or explicitly requested task
verification. Do not invoke it merely to explain code, investigate, plan, review without approval,
or draft commit messages. Documentation/configuration-only edits use checks appropriate to those
files. A focused verification request may run its requested profile without a new task contract. An
old active task or dirty checkout is not authorization to expand the current request.

## Steps

1. Run `bash tools/harness.sh self-check` if installation/hook use is uncertain. Bootstrap
   explicitly when needed. Use plan/recommend/doctor to identify profiles, gaps and prerequisites.
   Before the first task operation: MUST read docs/development/task-workflow.md § Before editing.
2. Establish observable acceptance criteria under `<drafts>/TASK/`. Scaffold with
   `task-init --kind KIND` or supply `--id TASK` for an external ticket; `REPLACE` placeholders and
   empty decisions stay assessment gaps until replaced. Select the baseline at `task-init`. Fill
   requirements after spec approval, and profiles, labels and coverage paths before plan approval
   (owner: docs/development/task-workflow.md § Before editing). Run task-assess; resolve gaps while
   continuing independent work. Record user-approved scope changes explicitly. Do this BEFORE
   delegating implementation.
   1. Approval gate. Record intent, spec and plan, in that order, with `task-approve` after the
      engineer approves each file. Write no test and no production code until `task-assess` shows no
      approval gap. A stale approval is a gap: approve the stage again (owner:
      docs/development/task-workflow.md § Approvals).
   2. Read gaps from `task-assess --json`. Verification per requirement comes from plan.md P5 Red
      tests and P4/P6 review steps. `unverified_static` lists Red-target CTest names the CMake files
      do not spell literally; it is not a gap, and `complete` decides against junit results. Record
      Red after each focused failing run with
      `task-red --input TASK.json --run RUN --case TEST=TEXT` (owner:
      docs/development/task-workflow.md § Deviations and test-first changes). Record a deviation
      reviewer's verdict with `task-deviation --entry D-n`; `complete` refuses an applied entry
      without an APPROVE of its current text. Record each repair approach with `task-attempt`; after
      two failed approaches it needs the repair-diagnostician diagnosis first. Record a passed
      result only after a passed run of the present tree; the CLI refuses it otherwise. The policy
      can refuse `--extend` for a blocked item: then stop repairing that item and report BLOCKED
      with the records (owner: docs/development/task-workflow.md § Feedback and repair loops).
   3. Before dispatching an implementer or fixer: MUST read docs/development/agent-routing.md §
      Implementation handoff, refresh the dirty list with `checkpoint --dirty`, and confirm the
      start map is filled or an investigator pass is done. Give the worker the requirements and the
      plan's Edit paths.
3. Use delegate-bounded-work for substantial factual investigation or an already specified
   mechanical transformation. Keep semantic decisions with the coordinator/architect; worker
   summaries are not approval, and APPLIED is not verification. Do not let parallel writes
   invalidate the state being checked. Delegate functional SDK C/C++/CMake changes to
   main-codegen-architect. Preserve immediate pre-edit snapshots for comment-only edits. The
   implementer (main-codegen-architect) can run focused regressions with
   `iterate --profile P --target T --tests REGEX`; the coordinator still runs the required full
   profiles at coherent phase boundaries.
4. Final verification.
   1. After the last change, run `task-plan` and `task-open`. Any later edit to `task.json`,
      `plan.md` or an approved file makes the plan stale ("plan stale: FILE changed; rerun
      task-plan"): run both again, re-approving a changed approved file first.
   2. Start `task-verify --reuse-fresh --detach`. Start exactly one waiter in the same step with
      `job wait JOB_ID --timeout 3600`; do not end a turn with a detached job that has no waiter. It
      runs every contract profile with the declared baseline.
   3. On a failure, run `explain RUN --stage ID` and read the `verify.json` named on the last line.
      Never grep or tail console output; keep raw logs on disk and pass compact diagnostics. On
      macOS the harness sets `SDKROOT` for tidy and AST stages.
   4. For a run with `--staged`, run `check index` first.
   5. `task-verify` runs the profiles in the contract. Do not add the `integration` profile (live
      services) without explicit approval (owner: AGENTS.md § Ask first).
   6. Resolve every `gaps` entry from `task-brief --json`, including "changed outside plan edit
      paths: PATH", by moving the change or revising and re-approving `plan.md`.
   7. If no harness operation does what you need, STOP and write a gap note (command tried,
      capability expected, why existing operations cannot do it). Never run the raw tool and do not
      change the harness unless the task authorizes it (owner: AGENTS.md § Validation).
5. Review.
   1. After verification passes, run `task-brief --patch`. It writes `<drafts>/TASK/changes.diff`
      and `changes.json` (untracked files included, real index untouched) and `task-review` records
      its sha256. Add `--split top-level` when one patch is too large for a single reviewer seat.
      Before running it: MUST read docs/development/agent-routing.md § Review handoff (it also holds
      the manual fallback).
   2. Dispatch the scopes required by the task contract. SDK tasks use sdk-contract-reviewer and
      embedded-arch-reviewer. Give each seat the brief, patch path and reference revisions.
      Reviewers have no shell and are read-only; they read the files named in the brief's
      `approved_artifacts` and the surrounding code. They get paths, not contents. Never override
      the reviewer output format: the final message must be its JSON envelope. Paste the brief's
      identity fields (run_id, task_hash, plan_hash, source_fingerprint, patch_sha256) verbatim.
      Re-dispatch a reviewer that returns prose.
   3. Run each reviewer before recording its verdict with `task-review --scope S --status APPROVED`
      (or `REVISE --findings FILE`). It copies task_hash, plan_hash, run_id and source_fingerprint
      into <scope>.json. `complete` reports hook-receipt provenance per review and a routing audit;
      receipts are caller-reported, not authentication. Missing evidence is a gap, not permission to
      assume success.
6. Return findings to the implementer and obtain current verification and reviews after corrections.
   Before repairing a failure: MUST read docs/development/task-workflow.md § Feedback and repair
   loops. Before changing a test expectation or an agreed constraint: MUST read
   docs/development/task-workflow.md § Deviations and test-first changes.
7. Run `bash tools/harness.sh complete` before claiming verified completion. Its exit code and
   requirement artifact map form the final task gate; status/review-status are legacy profile
   checks. Stop uses the same evaluator with bounded continuation for honest blocked reports. Hook
   silence is not approval. A passing phase or portable profile proves C coverage only, not the C++
   wrapper or real devices (owner: AGENTS.md § Reporting). Never invent evidence, user acceptance or
   token/cost savings.
8. Archive only when the engineer requests it. Follow docs/development/task-workflow.md § After
   acceptance and the `task-outcome` and `task-archive` sequence in AGENTS.md § Task workflow. The
   outcome carries the `## Deviations` and `## Policy changes` sections. Before archiving: MUST read
   docs/development/task-workflow.md § Completion history. Before proposing a policy or instruction
   change from the task: MUST read docs/development/task-workflow.md § Retrospective and policy
   repair.
9. Use task-verify --detach and one job wait JOB_ID for final verification, or verify --detach and
   progress --wait RUN for one lane. Do not filter output or poll temporary files. Incremental
   commits keep their staged/static hook; they do not trigger this final workflow. Milestone
   profiles are chosen for the changed behavior. Before starting a long job: MUST read
   docs/development/verification.md § Long profiles and final task jobs.

## Notes

For changes to architecture/ownership, check the applicable docs/engineering rules and their Why
lines. For guidance/harness-policy changes, inspect their meaning as well as syntax; fast edits
cannot waive required checks.

## Other language repositories

Other languages use the same task/review/job/completion engine with their repository policy and
language adapters. A profile pass is not task completion. Before verifying another language
repository: MUST read tools/harness/README.md § all.
