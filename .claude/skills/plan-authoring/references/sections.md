# Plan section rules (schema_version 1)

Single source of truth for the content of `plan.md`. `scripts/sdlc_check.py validate --kind plan`
checks rules marked **[V]**.

## Design target

A plan is good when the weakest model in `executor_min_model` can execute it step by step, without
reading the codebase broadly, without making a choice, and can prove each step done.

## General rules

- G1 **[V]** All template headings exist, in order, exact text. No placeholders, empty bodies, or
  `Pending` at approval.
- G2 **[V]** No hedging or open choice words in steps: `INFERRED`, `TBD`, `TODO`, `as needed`,
  `if needed`, `as appropriate`, `etc.`, `and so on`, `decide`, `choose`, `consider`, `figure out`,
  `some`, `probably`, `possibly`, `maybe`, `about N`.
- G3 Every value a step needs (names, signatures, messages, paths, numbers) is written in the step
  or referenced by spec id. Prefer writing it in the step.
- G4 No new decisions. Every design choice comes from spec S13. A missing decision is a POQ with
  `to: spec`.
- G5 Ids are stable (`ST-n`, `POQ-n`). Never renumber. Retire with `~~ST-n~~` and a reason.
- G6 The plan is immutable during execution. Execution results are recorded by the target project's
  harness outside `plan.md`.
- G7 Remove guidance comments at approval.

## Sections

### P1 Preconditions

Questions: which branch/worktree? Which command proves the baseline builds and existing tests pass?
**[V]** Has **Build and test systems** (plan-authoring Step 2a). Record the project entry points,
evidence, and exact commands. Ask the engineer to resolve missing or ambiguous entries. Build and
test commands run during execution. **Inputs read** lists every source from authoring research
(plan-authoring Step 2). A value in a step that came from research has its source here.

### P2 Execution rules

**[V]** Has the subsections Test strategy, Edit paths, Protected paths, Commit policy, Stop
conditions. **[V]** Test strategy matches front matter. **[V]** The Edit paths code block stands
directly below its label. Its paths are relative to the checkout, without `..`, and a folder ends
with a slash (`src/core/`); without the slash the entry names one file. Test strategy values:

- `red-first` — tests for each T are written first, a red-gate step proves they fail for the
  expected reason, then code makes them pass.
- `test-alongside` — each code step is followed by its test step.
- `test-after` — tests after all code steps, before final verification.
- `none` — only with a reason (for example docs-only change); every SR then needs review evidence.
  Cite the project rule or approved spec when it establishes the strategy. Ask the engineer when
  those sources leave a choice (plan-authoring Step 3).

### P3 Agents and skills

**[V]** Every Owner in P6 is listed here. Questions: does each agent/skill exist (path)? Does its
tool set allow the files it must edit (harness roles)? Is every Owner allowed by the project's
policy to edit each file of its steps, in particular control paths (P2 Protected paths)? A step
whose files need two kinds of role is split into two steps.

### P4 Traceability

**[V]** Every spec SR appears exactly once, and no other id. **[V]** Every step id referenced
exists. **[V]** An SR without T ids has `—` in that cell, a `review:` entry in spec S2, and a step
of type `review` in "Verified in". **[V]** red-first: the T ids of a row are those of the SR's cell
in spec S2, separated by commas, and each has a P5 row with the same T and SR.

### P5 Red tests

**[V]** Required table when `red-first`; `N/A — test_strategy: <value>` otherwise. **[V]** Every T
in the table is in `Implements` of a `test` step before the `red-gate` step. **[V]** Every row is in
the P4 row of its SR. Questions: is the expected failure the right one (assertion failure, not a
compile error in an unrelated file)? If a test cannot fail first (for example a build-matrix check),
start the expected-failure cell with cannot-fail-first — <reason>, as plain text without backticks,
and name a `review` step in "Verified in" of the SR's P4 row. **[V]** The marker has a reason and
that review step.

### P6 Steps

**[V]** Each `### ST-n — title` block has all fields, in order: Type, Depends on, Owner, Implements,
Files, Do, Verify, Expected, Done when, On failure. **[V]** `Depends on` references earlier steps
only. **[V]** Every file in `Files` is inside P2 Edit paths, or the step is a `human-gate`. **[V]**
A `setup`, `test` or `red-gate` step names all its files on the `Files` line itself, separated by
commas; do not wrap that line between files. **[V]** red-first: one `red-gate` step; all `code`
steps come after it. Step sizing:

- One step = one verifiable change. Usually 1–3 files.
- Every step has a command in Verify. `human-gate` and `review` steps use a check the executor can
  run after the human/reviewer (for example `git diff --stat <path>` or a review verdict line).
- Protected paths are changed only by the role the harness allows (P2 Protected paths). A
  `human-gate` step states in its first `Do` item the reason that only the engineer can act: a
  missing value or secret, another machine, or a decision the spec leaves to the engineer. A gate
  that confirms checked evidence, or that only asks to go on, is not allowed.
- `Do` lists numbered, exact instructions. No "update accordingly".
- `On failure` gives one bounded action (re-read X and retry once / revert file Y) and then "stop
  per P2".

### P7 Final verification

**[V]** Every intent AC appears in the acceptance table. Questions: does one command run the full
relevant test set? Are feature-off / alternate-standard builds included where the spec requires?

### P8 Risks

Questions: what can the executor observe that signals the risk? What exact response?

### P9 Open questions

**[V]** `- **POQ-n** [OPEN|RESOLVED] … — to: engineer|spec|intent-owner`. **[V]** count matches
`open_questions`. **[V]** The status is written `[OPEN]` or `[RESOLVED]`: upper case, no spaces
inside the brackets. **[V]** No `- **ID** [OPEN]` entry stands outside P9; a comment is exempt. The
task CLI counts an entry in any letter case and in any section as open and refuses the approval.

### P10 Approval

**[V]** At `stage: approved`: approver, date, `Upstream checksums verified: yes`.
