---
name: spec-authoring
description: Create or revise spec.md (stage 2 of the intent → spec → plan pipeline) in the target project from an approved intent.md. Use when an engineer asks to write, draft, continue, or approve a spec for an intent, or to describe the target shape of a change (interfaces, behavior, contracts, verification design, change map) in a software project.
version: 1.1.0
metadata:
  schema_version: 1
  min_model: sonnet
  requires: approved intent.md (schema_version 1)
---

# Spec authoring

Produce `spec.md`: the approved target SHAPE of the change in this project. Input: approved
`intent.md`. Output: approved `spec.md` in the same folder. Next stage: `plan-authoring` skill.

Follow steps in order. When this file and your own judgment disagree, this file wins.

## When the user asks what this skill can do

Answer from this file only: the `description`, the hard rules and the one-line purpose of each step.
Say what the skill needs (an approved `intent.md`) and what it produces (`spec.md`). Do not start
the procedure, read the repository or run a command until the user asks for a spec.

## Files in this skill

- `templates/spec.md` — the required template for all projects.
- `references/sections.md` — required content, guiding questions, environment profiles.
- `scripts/sdlc_check.py` — shared checks for intent, spec and plan: `validate`, `freeze`, `gate`,
  `link`, `hash`, `digest`, `publish`, `finalize`, `reopen`, `recount` (sets the `open_questions`
  counter from the open items) and `restore` (brings back a superseded spec or plan). Identical copy
  in intent-authoring, spec-authoring and plan-authoring. Python 3.8+, standard library only.
- `scripts/document_approval.py` — approval, digest and publish helpers that `sdlc_check.py`
  imports; not run on its own. Identical copy in the same three skills.
- `examples/approved-sdk-spec.md` — short valid approved example, linked to the intent-authoring
  example. Format only, never content.

`<skill_dir>` below means the directory that holds this file.

## Hard rules

1. **No intent, no spec.** Stop in Step 1 if `intent.md` is missing, not `stage: approved`, or has
   open questions. Tell the engineer to finish it with the `intent-authoring` skill.
2. **Intent is read-only.** Never edit `intent.md`. A conflict or gap in the intent is an `SOQ` with
   `to: intent-owner`. Such an SOQ blocks approval until the intent is revised and re-approved.
3. **No invention, no hedging.** Facts come from the intent, project files you read, sources you
   read, or the engineer. No `INFERRED`, `TBD`, `possibly`, `about N`. Unknown = `SOQ`.
4. **Verified code facts.** Every claim about existing code cites `path:line` read in this session.
5. **Shape, not sequence.** No step order, owners or commands to run. Those go into `plan.md`.
6. **Inaccessible source = stop.** Same blocked report as `intent-authoring` Step 2.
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
9. The approval covers this document only: do not draft another document under it. After the
   approval is recorded, run the project's assess command and write its `next_artifact` (`plan.md`)
   in the same turn, unless the engineer said to stop after each stage. Present that draft as its
   own review.

| Enter plan mode | Done in plan mode                                                                                                        | Present for approval                 | After approval                                          |
| --------------- | ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------ | ------------------------------------------------------- |
| After Step 1    | Step 2 with extra research, Step 3, Step 4, Step 5 (the plan file is the temporary file of Step 5.1), Step 6.1, Step 7.1 | In place of the question in Step 6.2 | Step 7.2, Step 7.3, the recording in Step 6.3, Step 7.4 |

## Step 1 — Inputs and gate

1. Get the intent path from the engineer's message. If missing, look for `intent.md` in the folder
   the engineer names. If still missing, ask.
2. Run `python3 "<skill_dir>/scripts/sdlc_check.py" gate --kind spec "<intent_path>"`. Exit 0:
   continue. Non-zero: quote the output and stop (Hard rule 1).
3. If `spec.md` already exists in the intent folder, this is a resume:
   - Run `validate --kind spec "<spec_path>" --upstream-only`.
   - `intent changed` error: the intent was re-approved after this spec. Tell the engineer, list
     intent sections that differ if visible, re-check every SR against the new intent in Step 3,
     then run `link` again before approval.
   - A spec at `stage: approved` is changed only when the engineer asks; it returns to `draft` and
     any `plan.md` becomes stale.

## Step 2 — Project context

Read and list in S1 everything that constrains the change:

1. Rules: the target project's contributor instructions and any scoped rules for the affected area.
2. Docs: relevant architecture, API and testing guidance.
3. Harness: if configured, read the policy for protected paths, roles, test targets and hooks. List
   the profiles with their `when` text (for the harness CLI:
   `inspect --section profiles --all --json`) and name, for every path in S11, the profiles that
   path requires. List the independent test suites or stages with the coverage label each supplies.
4. Skills and agents available through the current client and project instructions: names and
   purpose only.
5. Code: public headers/types, implementation areas, existing tests and test registration, build
   files. Use a read-only search subagent for wide searches when available. For each T you propose,
   open the existing test closest to it and the helper it calls, and check that the helper runs the
   changed code (a compiled binary does not run a launcher script) before writing the T location.
6. External: for REST-dependent behavior, use the relevant OpenAPI spec from the intent. Ask for a
   URL or file if missing and confirm the method/path when ambiguous. Cite the spec version or
   revision in S5. Apply the blocked report when a required source is inaccessible.

### Extra research

You MAY research beyond the intent's sources when it answers an SOQ or makes a section exact: the
codebase, `docs/**`, git history (`git log`, `git blame`) of affected files, sibling SDK
repositories for naming and parity, public service docs, related GitHub issues/PRs and tickets.

- List every extra source in S1 with its tag. Code facts still cite `path:line`.
- Research informs the shape. It never changes the intent: a finding that conflicts with the intent
  is an SOQ with `to: intent-owner`.
- A finding that implies a design choice becomes a proposed `D-n`, confirmed by the engineer.
- Inaccessible extra source: do not use it, and say so in S1. Apply the blocked report only when a
  section cannot be completed without it.

## Step 3 — Draft

1. Read `templates/spec.md` and `references/sections.md`.
2. Fill front matter: `spec_id` = intent id, `title`, `intent_path` (relative), `author`,
   `target_environment` (copy from intent).
3. Run `python3 "<skill_dir>/scripts/sdlc_check.py" link --kind spec "<temp_file>"` after the first
   temp write. It records `intent_checksum`.
4. Fill S1–S15 using each section's guiding questions and the environment profile.
5. Build S2 first: one SR per behavior, covering every intent `R-n` and `AC-n`. Then S12 so every SR
   has a T or a review entry. When no test can prove an SR, write `review: <reviewer> — <reason>` in
   its Verification cell, with the reason in the cell and not in a note below the table. Then the
   other sections.
6. Every gap becomes `SOQ-n` in S16. The section body says `Pending — see SOQ-n`.
7. Write each design choice as `D-n` in S13 with options and rationale. Ask the engineer to confirm
   every `D-n` you propose (Step 4) — a proposal is an open question until confirmed.

## Step 4 — Question loop

Repeat until every SOQ is `[RESOLVED]`:

1. Ask at most 4 OPEN questions per round, most blocking first. Use a multiple-choice question tool
   when available; offer concrete options from what you found in the code.
2. Write each answer into the SOQ line and into the affected sections.
3. New uncertainty from an answer = new SOQ with the next free id.
4. `to: intent-owner` SOQ: tell the engineer the intent must be revised with `intent-authoring`
   (`resume`), then re-run this skill. Keep the spec in `draft`. Do not mark it resolved yourself.
5. Update `open_questions` after every round.

## Step 5 — Validate

1. Write the draft to `"${TMPDIR:-/tmp}/<spec_id>.spec.md"`. Copy `intent.md` next to it if
   `intent_path` is relative, or pass `--base-dir "<intent_folder>"`.
2. Run
   `python3 "<skill_dir>/scripts/sdlc_check.py" validate --kind spec "<temp_file>" --base-dir "<intent_folder>"`.
3. Fix every error. Re-run until exit 0. Never edit the script to pass.
4. Answer every guiding question in `references/sections.md` for each section. A question you cannot
   answer from the spec is a missing fact: add an SOQ and return to Step 4.

## Step 6 — Approval

1. Resolve the questions and remove template guidance comments. Run
   `finalize --kind spec "<review-copy>" --output "<new-preview>" --approver "<name>" --date YYYY-MM-DD`.
   Pass `--base-dir` for a scratch draft. This verifies upstream checksums, validates, and fills
   S17.
2. Resolve the destination from Step 7. Use `digest` on the preview and destination, and keep both
   results. Show the exact preview, the destination, the diff against the stored draft, and any
   downstream approval affected. Ask once to publish that revision at that path.
3. If the engineer requests changes, or the destination or approved intent changes, present a new
   review. On approval, publish through Step 7, then record the same decision through the project
   workflow when configured. Wait for successful recording before the next stage.
4. On an explicitly requested revision, `reopen --kind spec "<file>"` clears this document's
   approval. Later artifacts are stale until reviewed against the new revision.

## Step 7 — Store

1. Use the workflow-supplied path, or `spec.md` beside the intent.
2. Run `publish --kind spec "<preview>" --output "<destination>"` with `--preview-digest` and
   `--expected-destination` from the review. The command validates upstream and publishes the exact
   bytes. If recording is interrupted, check whether the same revision was already recorded before
   retrying with the original decision.
3. Run `validate` on the stored file.
4. Report in at most 6 lines: path, stage, spec_id, intent checksum (first 12 chars), SR / T counts,
   SOQ resolved/total, next stage `plan-authoring`.
