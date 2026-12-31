---
name: plan-authoring
description: Create or revise plan.md (stage 3 of the intent → spec → plan pipeline) in the target project from an approved intent.md and spec.md. Use when an engineer asks to write, draft, continue, or approve an implementation plan, a step-by-step execution plan, or a red-test (TDD) plan for a spec in a software project.
version: 1.1.0
metadata:
  schema_version: 1
  min_model: sonnet
  executor_min_model: haiku
  requires: approved intent.md and approved spec.md (schema_version 1)
---

# Plan authoring

Produce `plan.md`: ordered, verifiable steps that bring the current code to the shape in the
approved `spec.md`. The plan must be executable by the model in `executor_min_model` without any
decision of its own.

Follow steps in order. When this file and your own judgment disagree, this file wins.

## When the user asks what this skill can do

Answer from this file only: the `description`, the hard rules and the one-line purpose of each step.
Say what the skill needs (approved `intent.md` and `spec.md`) and what it produces (`plan.md`). Do
not start the procedure, read the repository or run a command until the user asks for a plan.

## Files in this skill

- `templates/plan.md` — the required template for all projects.
- `references/sections.md` — required content, step format, test strategies.
- `scripts/sdlc_check.py` — shared checks for intent, spec and plan: `validate`, `freeze`, `gate`,
  `link`, `hash`, `digest`, `publish`, `finalize`, `reopen`, `recount` (sets the `open_questions`
  counter from the open items) and `restore` (brings back a superseded spec or plan). Identical copy
  in intent-authoring, spec-authoring and plan-authoring. Python 3.8+, standard library only.
- `scripts/document_approval.py` — approval, digest and publish helpers that `sdlc_check.py`
  imports; not run on its own. Identical copy in the same three skills.
- `examples/approved-sdk-plan.md` — short valid approved example, linked to the intent-authoring and
  spec-authoring examples. Format only, never content.

`<skill_dir>` below means the directory that holds this file.

## Hard rules

1. **No spec, no plan.** Stop in Step 1 if `intent.md` or `spec.md` is missing, not approved, or if
   `spec.md` was approved against an older intent.
2. **Upstream is read-only.** Never edit `intent.md` or `spec.md`. A missing or wrong decision is a
   `POQ` with `to: spec` (or `to: intent-owner`). It blocks approval until the upstream file is
   revised and re-approved.
3. **No decisions in the plan.** Steps carry decisions already made in the spec. No "choose",
   "decide", "as needed", hedging, or inferred facts.
4. **Every step is verifiable.** Command + exact expected result. No step without Verify.
5. **Verified facts.** File paths, test targets, build commands and agent names were checked in this
   session by reading files (opened or listed). Nothing is built or run while authoring.
6. **Test strategy is explicit.** Never assume red-first or skip it silently (Step 3).
7. **Review destination.** Use the exact path supplied by the invoking workflow, or the documented
   sibling path. Keep the draft there for on-disk review; otherwise use scratch. Keep the bundled
   headings and their order. Put project-specific values in existing fields.
8. **Questions until closed.** Approval needs `open_questions: 0`.

## Host plan mode (interactive sessions only)

Use this section when a person is present and the host offers a plan mode with an approval dialog.
In any other case (another client, or no person present) skip it and follow the steps as written. In
this section "the plan file" is the host's plan file, not `plan.md`.

1. Enter the host's plan mode where the route below says. The host then blocks file edits while you
   read and draft.
2. The plan file is your review copy and your scratch draft. It holds this skill's bundled template
   and nothing else: exact headings, front matter, no notes to yourself. On a resume, and in the
   intent skill's `inflate` mode (which works on the given base intent, not on the template), start
   the plan file from the stored file (copy it) instead of the template. The rule about keeping the
   draft at the review destination does not apply while this section is in use.
3. Do the research, drafting, question-loop and validation steps in plan mode, with the plan file
   wherever a step names the draft, the temporary file or the review copy. The plan file is not
   beside the upstream documents, so pass `--base-dir "<folder of the upstream documents>"` to every
   script command that accepts it. Ask questions with the host's question tool where it has one.
4. Resolve the destination as the Store step says, without creating anything. Run `finalize` as the
   approval step says, with the plan file as the review copy and a new file under the temporary
   folder as the preview.
5. Make the plan file byte-identical to the preview: copy the preview over it, or make the same
   changes with the file tools. Run `cmp "<plan file>" "<preview>"`. Do not continue until it
   reports no difference.
6. Take `digest` of the plan file and of the destination, as the review step says. State the
   destination, the difference from any stored draft, and the downstream approvals affected. Then
   present the plan for approval. The host's dialog replaces "show the exact preview and ask once to
   publish".
7. "Keep planning" with feedback is one more round: run `reopen` on the plan file, apply the change,
   validate, run `finalize` to a new preview path, repeat steps 5 and 6.
8. After approval, the plan file is the preview. The engineer may have edited it in the dialog: run
   `validate` on it and take its `digest` again. If validation fails, say what failed, return to
   plan mode and go to step 7. Otherwise run `publish` with the plan file as the preview, validate
   the stored file (an intent needs `--part all`), and record the decision through the project's
   recorder as the steps say.
9. The approval covers this document only: do not draft another document under it. A recorded plan
   approval ends authoring and starts implementation: continue with Step 9 (Hand over to
   implementation) in the same turn. The host's plan mode ends when the plan is approved.

| Enter plan mode | Done in plan mode                                                                                                                     | Present for approval                 | After approval                                          |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | ------------------------------------------------------- |
| After Step 1    | Step 2, Step 2a, extra research, Step 3, Step 4, Step 5, Step 6 (the plan file is the temporary file of Step 6.1), Step 7.1, Step 8.1 | In place of the question in Step 7.2 | Step 8.2, Step 8.3, the recording in Step 7.3, Step 8.4 |

## Step 1 — Inputs and gate

1. Locate the intent folder (from the engineer, or the folder holding `spec.md`).
2. Run `python3 "<skill_dir>/scripts/sdlc_check.py" gate --kind plan "<intent_folder>/spec.md"`. It
   checks: intent approved; spec approved; spec's `intent_checksum` matches the intent now. Non-zero
   exit: quote the output, stop, and name the skill that fixes it.
3. If `plan.md` exists: resume. Run `validate --kind plan --upstream-only`. A changed upstream makes
   the plan stale: re-check every step against the new spec before approval.

## Step 2 — Execution context

Read and verify:

1. Project instructions and documentation on build, test, commit and review. If the project
   configures a harness, read its policy for roles, protected paths and hooks.
2. Discover agents and skills through the current client and project instructions. Record each
   available owner's name and where it is defined in P3.
3. Build and test systems (Step 2a).
4. Every path from spec S11: confirm it exists (edit) or its parent exists (create).
5. Every T in spec S12, before any step is drafted: open its host file and the fixture or helper it
   uses. Confirm that the host file exists (or is created in S11), that the helper runs the code the
   SR changes, that the suite can read what the T needs, and that the suite and coverage label match
   the spec. A mismatch is a POQ with `to: spec`; report it to the engineer at once and do not draft
   steps on top of it.
6. Who may edit what: for every file of the Edit paths, find the roles the project allows to edit
   it, from the project's policy (for the harness CLI: `inspect --section roles --json`, which lists
   the control paths and their editing roles, the SDK source and test roles, and the read-only
   roles). Write the result into the P2 Protected paths table, one row per class of path, with the
   allowed roles in the "who may edit" cell. An empty role in the policy is the coordinating
   conversation (`main`).
7. Same-file tests: for every T, check whether its host file also holds production code of the SRs
   it proves (inline unit tests in a source file are the usual case). A red record binds the
   production paths of an SR as they were at baseline; only files of `setup` steps are exempt. So a
   same-file T needs a `setup` step that names the file, placed before its `test` step. Prefer a
   test in a file of its own.
8. Profiles: for the Edit paths you will list in P2, read the project's profile and recommendation
   rules (for the harness CLI: `inspect --section profiles --all --json`). Name every profile that
   those paths require, and record them in P1 for the task contract.

### Step 2a — Build and test systems

1. Identify the build and test commands for the affected components and target configurations. Read
   the project's build and test instructions first, then inspect the relevant manifests, test
   registrations, scripts and CI configuration wherever the project keeps them.
2. For each command, record the system, the repository-relative evidence path, and the exact
   invocation supported by that evidence. Cite the line or section when useful. Record the working
   directory and required options when they affect execution. A manifest can identify a system
   without establishing how the project invokes it.
3. Use a project-required entry point for its covered checks. If the project defines several
   commands for different components or verification stages, record where each applies. Record
   CI-only checks and the evidence execution must collect. If an applicable command is missing or
   ambiguous, or the required execution environment cannot run it, raise a POQ with `to: engineer`.
   Offer the candidates and their evidence together.
4. Record the resulting commands in P1 under **Build and test systems** (system, evidence, command).
   If a build or test is inapplicable, record the reason. Use the commands consistently in the step
   Verify fields and P7. Do not invent flags or execute build or test commands while authoring.

### Extra research

You MAY research to make steps exact and executable, not to change the design:

- open any file a step touches or a test imitates (existing test files, test registration, fixtures,
  build files);
- run inspection commands that neither build nor execute project code: `git log`, `git blame`,
  `git ls-files`, `ls`, `grep`;
- read conventions in `docs/**`, project rules, and plans of earlier tasks. Rules:
- List every source in P1 under **Inputs read**.
- A finding that needs a design decision, or contradicts the spec (a path, signature or target that
  differs) is a POQ with `to: spec`. Never resolve it in the plan.
- Never build, run tests, or run commands that change files, branches or remote state during
  authoring. Tests are written and run only during execution.

## Step 3 — Test strategy

1. Read the applicable project rules and approved verification design. Accept a strategy stated in
   prose or in a `test_strategy:` setting. If they establish one strategy, record it and cite the
   source in P2. For example, a rule requiring failing tests before implementation fixes `red-first`
   for the tested requirements it covers.
2. If the project rules and approved spec leave a choice, ask the engineer one single-select
   question with the allowed options:
   - `red-first` — write failing tests, prove they fail (red gate), then implement. (Recommended
     when spec S12 has automated tests.)
   - `test-alongside` — test step right after each code step.
   - `test-after` — tests after all code, before final verification.
   - `none` — no new tests. Offer it when the approved spec allows review evidence for every SR.
3. If the rules and spec conflict, raise a POQ for the conflict and resolve it before approval.
   Record the resulting value in front matter and P2.

## Step 4 — Draft

1. Read `templates/plan.md` and `references/sections.md`.
2. Front matter: `plan_id`, `title`, paths, `target_environment`, `test_strategy`, `author`. After
   the first temp write run `link --kind plan` to record both upstream checksums.
3. Build P4 first from spec S2/S12: every SR, its T ids.
4. Build P6 steps in this order of concern:
   1. `setup` (fixtures, test registration, scaffolding the tests need).
   2. `test` steps for each T (red-first: before any code; test-alongside: after each code step).
      Each test step's `Do` states the T's purpose and pass condition from spec S12, so the
      test-writing agent knows what the test protects.
   3. `red-gate` (red-first only): run tests; Expected = every T fails with the P5 failure; record
      Stop condition: a T that passes or fails for another reason.
   4. `code` steps from spec S4–S10, smallest verifiable unit first, following spec S11.
   5. `human-gate` only for an action that nobody but the engineer can take: a value or secret that
      is not in the repository, an action on another machine, a decision the spec leaves to the
      engineer. Never add a gate to confirm evidence that the project checks mechanically (a red
      gate, a verification result, a contract that is `ready`), and never add one after a step only
      to ask "may I go on": the approved plan is that permission. A path that the host guards with a
      permission prompt (an "ask" rule) needs no gate step: the step is a `code` step, and the
      prompt is the gate (Step 9.3).
   6. `docs` from spec S11 docs list.
   7. `review` steps for review-only SRs (reviewer from spec S12).
   8. `verify` = final run, mirrors P7.
5. Fill Do with exact content from the spec: declarations, messages, values, file paths.
6. Fill P1, P2, P3, P5, P7, P8. Every gap = `POQ-n`.

## Step 5 — Question loop

Same loop as `intent-authoring` Step 4, with POQ ids:

- At most 4 OPEN questions per round, most blocking first, multiple choice where possible.
- `to: spec` / `to: intent-owner` POQs cannot be resolved here: tell the engineer which skill to run
  (`spec-authoring` / `intent-authoring` resume). Keep the plan in `draft`.
- Update `open_questions` after every round.

## Step 6 — Validate and dry-run

1. Write to `"${TMPDIR:-/tmp}/<plan_id>.plan.md"`.
2. Run
   `python3 "<skill_dir>/scripts/sdlc_check.py" validate --kind plan "<temp_file>" --base-dir "<intent_folder>"`.
   Fix and re-run until exit 0.
3. Dry-run as the executor: read steps in order and, for each step, answer:
   - Can it be done with only this step, P2 and the files listed? If no → add the missing value.
   - Is there any choice left? If yes → value from spec, or POQ `to: spec`.
   - Does Verify prove Done when? If no → fix Verify.
   - Does it depend on output of a later step? If yes → reorder.
   - Is the step's Owner allowed to edit every file on its `Files` line (the P2 Protected paths
     table)? If no → give the step to a role that is, or split it by file so that each part has an
     allowed owner. A test-writing role never owns a step whose files lie in a control path.

## Step 7 — Approval

1. Resolve the questions and remove template guidance comments. Run
   `finalize --kind plan "<review-copy>" --output "<new-preview>" --approver "<name>" --date YYYY-MM-DD`.
   Pass `--base-dir` for a scratch draft. This verifies upstream checksums, validates, and fills
   P10.
2. Resolve the destination from Step 8. Use `digest` on the preview and destination, and keep both
   results. Show the exact preview, the destination, the diff against the stored draft, and any
   downstream approval affected. Ask once to publish that revision at that path.
3. If the engineer requests changes, or the destination or approved inputs change, present a new
   review. On approval, publish through Step 8, then record the same decision through the project
   workflow when configured. Wait for successful recording before implementation.
4. On an explicitly requested revision, `reopen --kind plan "<file>"` clears this document's
   approval. Later artifacts are stale until reviewed against the new revision.

## Step 8 — Store

1. Use the workflow-supplied path, or `plan.md` in the intent folder.
2. Run `publish --kind plan "<preview>" --output "<destination>"` with `--preview-digest` and
   `--expected-destination` from the review. The command validates upstream and publishes the exact
   bytes. If recording is interrupted, check whether the same revision was already recorded before
   retrying with the original decision.
3. Run `validate` on the stored file.
4. Report in at most 6 lines: path, stage, test strategy, step count by type, POQ resolved/total,
   first step id and its owner. This report is a status line, not the end of the turn: go on to
   Step 9.

## Step 9 — Hand over to implementation

A recorded plan approval is the engineer's decision to implement. Do not ask whether to start.

1. Run the project's assess command (for the harness CLI: `task-assess --input <task.json> --json`)
   and read its stage. A stage other than ready, or a gap that names the plan, is reported as the
   blocker and ends the turn.
2. Execute P6 in order, starting at the first step whose `Depends on` steps are done. Give each step
   to its P3 owner, run its Verify, and check Expected and Done when before the next step.
3. A change to a path that the host guards with a permission prompt is made by the executor like any
   other edit: make the edit, and the prompt asks the engineer. Stop only if the engineer denies it.
   The red gate opens production edits by itself: when its Verify passes and the project's assess
   command shows the contract ready, go on without asking. Stop and report only at: a `human-gate`
   or `review` step whose owner is the engineer (state the exact action the engineer takes, then end
   the turn); a Verify that still fails after the step's On failure action; any P2 stop condition; a
   hook denial. Do not stop between steps to ask for permission to continue.
4. After the last step, run P7 and follow the project's completion procedure. Report with the
   evidence each command printed.
5. The plan is immutable (G6): a needed change is a deviation or an amendment through the project's
   procedure, not an edit of `plan.md`.

## Hand-off of the other stages

After the approval of an intent or a spec is recorded, run the project's assess command and write
its `next_artifact` in the same turn, unless the engineer said to stop after each stage. Present
that draft as its own review.
