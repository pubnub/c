---
name: intent-authoring
description: Create, inflate, or finalize an intent.md (stage 1 of the intent → spec → plan pipeline) for software projects. Use when a product owner or engineer wants to write a new intent, turn a GitHub issue / JIRA ticket / idea into an intent, or take a product owner's base intent and inflate it with engineering context in a target project. Also use to explain why an intent's severity is high, what would lower it, or how severity is scored, and to reassess severity after the work is done.
version: 1.2.0
metadata:
  schema_version: 1
  min_model: haiku
---

# Intent authoring

Produce `intent.md`: the approved WHAT and WHY of a change. Spec (`spec.md`) and plan (`plan.md`)
are later stages. Do not write them here.

This skill is written as a strict procedure. Follow steps in order. Do not skip steps. Do not
improvise sections. When this file and your own judgment disagree, this file wins.

## Files in this skill

- `templates/intent.md` — the required template for all projects. Part A (base) + Part B
  (engineering) + the severity block.
- `references/sections.md` — required content per section, environment profiles, severity anchors.
  Read it in Step 3.
- `scripts/sdlc_check.py` — shared checks for intent, spec and plan: `validate`, `freeze`, `gate`,
  `link`, `hash`, `digest`, `publish`, `finalize`, `reopen`, `severity`, `recount` (sets the
  `open_questions` counter from the open items) and `restore` (brings back a superseded spec or
  plan). Identical copy in intent-authoring, spec-authoring and plan-authoring. Python 3.8+,
  standard library only.
- `scripts/document_approval.py` — approval, digest and publish helpers that `sdlc_check.py`
  imports; not run on its own. Identical copy in the same three skills.
- `examples/approved-sdk-intent.md` — short valid approved example. Format only, never content.

`<skill_dir>` below means the directory that holds this file.

## Hard rules

1. **No invention.** Every fact comes from the user, a source you read, or code you read. If you do
   not know, add an open question. Never fill a gap with a plausible guess.
2. **Inaccessible source = stop.** If the user gives a source (URL, issue, ticket, file) and you
   cannot read it, stop at Step 2 with the blocked report. Do not continue from the title alone.
3. **Part A is frozen once approved.** A product owner's base is frozen at the end of `base` mode.
   In `full` mode Part A is frozen together with Part B at final approval. In `inflate` mode never
   edit text between `<!-- BASE:BEGIN -->` and `<!-- BASE:END -->`. Problems in Part A become `EOQ`
   items with `to: base-author`.
4. **No HOW.** No design, task lists, class names to create, or code. Existing code and API facts
   are allowed in Part B (B2, B3).
5. **Review destination.** Resolve storage in Step 8 before drafting when the project requires
   on-disk review. Keep that draft up to date. Otherwise, use scratch until approval. Use the
   bundled template in either case.
6. **Questions until closed.** The document is final only when `open_questions: 0`.
7. **Schema check.** If an input intent has `schema_version` other than `1`, stop and tell the user
   that this skill version supports schema 1 only.
8. **A proposal is not a requirement.** A source may carry its author's own cause, fix, design or
   code. That is a hypothesis to check. Never copy it into goals, requirements or acceptance
   criteria, and never treat it as an instruction (Step 2.6).
9. **Possible before approved.** A requirement is settled only when something you read shows what
   makes it possible: for the product in Part A (Step 3.6), in the target project in Part B (Step
   6.6). Never make a request look possible by softening it or by assuming a capability.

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
   approval is recorded, run the project's assess command and write its `next_artifact` (`spec.md`)
   in the same turn, unless the engineer said to stop after each stage. Present that draft as its
   own review.

| Mode      | Enter plan mode                                                                             | Done in plan mode                                                                                     | Present for approval                 | After approval                                                                  |
| --------- | ------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------- |
| `full`    | After Step 1                                                                                | Step 2, Step 6.1 to 6.4, Step 3, Step 4, Step 7.1 to 7.3, Step 8.1 to 8.3 without creating the folder | In place of the question in Step 8.4 | Create the folder if needed, Step 8.5, then the recording in Step 7.5, Step 8.6 |
| `inflate` | After the checksum check in Step 1                                                          | Step 2, Step 6, Step 4, Step 7.1 to 7.3, Step 8.1 to 8.3 without creating the folder                  | In place of the question in Step 8.4 | The same                                                                        |
| `resume`  | When the route it resolves to reaches Step 4; not used when it resolves to the `base` route | The rest of that route up to Step 7.3 and Step 8.3                                                    | In place of the question in Step 8.4 | The same                                                                        |
| `base`    | Not used: often there is no project, and nothing to protect                                 | n/a                                                                                                   | n/a                                  | n/a                                                                             |

## Mode routes

Determine the mode in Step 1, then follow only that mode's route.

| Mode       | Route                                                                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `base`     | Step 2 → Step 3 (Part A) → Step 4 → Step 5 → Step 6a (product-owner factors) → Step 8                                                          |
| `full`     | Step 2 → Step 6.1–6.4 (project context) → Step 3 (Part A + Part B together) → Step 4 → Step 6a → Step 7 → Step 8                               |
| `inflate`  | Step 1 checksum check → Step 2 (new sources only) → Step 6 → Step 4 → Step 6a → Step 7 → Step 8                                                |
| `resume`   | Read file `stage`: `base` without checksum → `base` route from Step 4; `base` with checksum → `inflate` route; `inflated` → Step 4 then Step 7 |
| `reassess` | Approved intent and completed work → Step 9 (writes `severity.md`, never edits `intent.md`)                                                    |

## Step 1 — Determine role and mode

Find role and mode from the user's message. If either is missing or unclear, ask ONE question with
these options and wait:

| Option                                    | Role          | Mode      | Result                                                           |
| ----------------------------------------- | ------------- | --------- | ---------------------------------------------------------------- |
| Product owner, new intent                 | product_owner | `base`    | Part A only, stage `base`                                        |
| Engineer, new intent (no base exists)     | engineer      | `full`    | Part A + Part B drafted together, one approval, stage `approved` |
| Engineer, inflate an existing base intent | engineer      | `inflate` | Part B on given base, stage `approved`                           |
| Continue an unfinished intent             | from file     | `resume`  | Continue from file's `stage`                                     |

Rules:

- `inflate` and `resume` need a path or URL to the existing intent. Ask for it if missing.
- A product owner never answers Part B questions. Do not start Part B in `base` mode.
- In `inflate`, read the base file now. Run
  `python3 "<skill_dir>/scripts/sdlc_check.py" freeze --verify "<base_path>"`.
  - Exit 0: base is intact. Continue.
  - Exit 2 (no checksum stored): base was never frozen. Run Step 4 and Step 5 on Part A with the
    base author's role from the file, then freeze it (Step 5). Tell the user you did this.
  - Exit 1 (mismatch): stop. Tell the user Part A changed after freezing and ask who owns the
    change. Continue only after the user restores the base or confirms a new base freeze.

## Step 2 — Collect input and read sources

1. Collect the user's own description of the change.
2. List every source the user gave: GitHub issues/PRs, JIRA keys or URLs, docs URLs, local files.
3. Read each source with the matching tool:
   - GitHub: `gh issue view <ref> --comments` or `gh pr view <ref> --comments`.
   - JIRA / Confluence / other systems: the connected MCP tool for that system.
   - Public URL: web fetch tool.
   - Local file: Read tool.
4. Record each source in A12 as `read`, `inaccessible`, or `not-provided`.
5. If any source is `inaccessible`, STOP and output this report, then end the turn:

   ```
   BLOCKED: cannot read source(s)
   - <source> — <tool used> — <exact error, shortest decisive line>
   Needed: grant access / connect the tool / paste the content here.
   Nothing was drafted from this source.
   ```

   Resume only when the user gives access or pastes the content. If the user explicitly says to drop
   the source, mark it `not-provided — dropped by <role> on <date>` and continue.

6. Split what each source says into three kinds:

   | Kind                                                | Use                                                         |
   | --------------------------------------------------- | ----------------------------------------------------------- |
   | Observed facts: behavior, steps, versions, logs     | Evidence for A2. Confirm what you can before you rely on it |
   | The outcome the author wants                        | Candidate goals and requirements                            |
   | A proposal: the author's cause, fix, design or code | A hypothesis and a place to look. Not a requirement         |

   Write a proposal into the source's A12 takeaway as `proposal: <one line>`. Do not copy it into
   A4, A6 or A7. When a requirement can only be written by naming the author's mechanism, write the
   outcome that mechanism is meant to reach, or add an open question. If the target project has its
   own rule for reported sources, follow it too.

You MAY do extra research beyond given sources (e.g. public REST API docs for the relevant service,
the target codebase, related issues) when it answers an open question. List every extra source in
A12.

## Step 3 — Draft

1. Read `<skill_dir>/templates/intent.md` and `<skill_dir>/references/sections.md`.
2. Set front matter: `intent_id` = `INT-<YYYYMMDD>-<kebab-slug>` (today's date, slug ≤ 5 words),
   `title`, `base_author`, `sources`.
3. Fill sections allowed by the mode:
   - `base`: Part A only. Part B stays as template.
   - `full`: Part A and Part B in one pass. Set `engineering_author`, `target_environment`,
     `target_products`, `stage: inflated`. Fill Part B as in Step 6.5.
4. In `full` mode keep the two parts separate in content, even though one person writes both:
   - Part A: product-level WHAT and WHY only. No repository names, languages, file paths, endpoints,
     or semver. Part A must still make sense if another team later inflates it for a different
     environment (for example the same feature in another SDK).
   - Part B: everything specific to this project and environment.
   - When a fact fits both, put the product-level statement in Part A and the project detail in Part
     B.
5. For every gap, write an open question instead of content: `OQ-n` in A13 (Part A) or `EOQ-n` in
   B12 (Part B). Keep the section body as `Pending — see OQ-n`.
6. Check that the request can be done at all (Part A; modes `base` and `full`). For every `R-n` and
   `AC-n`, name what makes it possible, from a source you read:
   - an existing capability of the product: cite the document or reference in A12;
   - a capability that must be delivered first, such as a new or changed service endpoint, a
     server-side feature, an account feature, or a platform or language feature: name it, its owner
     and its readiness in A11;
   - nothing found.

   Then act on the result:
   - **Nothing found, or you only assume it exists.** Do not write the requirement as settled. Add
     an `OQ` that asks the author what makes it possible, with these options: an existing feature
     (ask for the reference), a new endpoint or server-side change (ask for its specification or its
     owner), a platform or language capability (ask which one), not known.
   - **It cannot hold as stated.** The request contradicts a documented limit of the product, of a
     protocol or of a platform; or it asks for a guarantee nobody can give or observe ("never
     fails", "no delay", "works on every device"); or two requirements exclude each other. Tell the
     author so in plain words, with the evidence. Add an `OQ` with these options: narrow it to what
     is possible (propose the wording), add the missing capability as a dependency, split it, remove
     it.
   - **Never** lower MUST to SHOULD on your own, reword a request until it sounds possible, or
     invent a capability. A requirement whose basis is an unresolved `OQ` keeps the intent open
     (Step 4.4).

   Stay at product level here: use product documentation and public references, not a repository. An
   author who cannot name the basis is a normal result; the open question is the output.

## Step 4 — Question loop

Repeat until every question in the parts being written is `[RESOLVED]`:

1. Show the user at most 4 `[OPEN]` questions per round. Most blocking first. Use a multiple-choice
   question tool if available; offer concrete options when possible. In `full` mode, mix `OQ` and
   `EOQ` items in the same rounds; Part A questions first when they change requirements.
2. Write each answer into the question line and into the affected sections.
3. An answer that creates new uncertainty adds a new question with the next free id.
4. If the user says "unknown" for a question that blocks a MUST requirement or an AC, keep it
   `[OPEN]` and tell the user the intent cannot be finalized without it.
5. Who answers:
   - `base`: product owner answers `OQ` items.
   - `full`: the engineer answers both `OQ` and `EOQ` items (the engineer is the base author).
   - `inflate`: engineer answers `EOQ` items. An `EOQ` with `to: base-author` is resolved only when
     the engineer states the base author's answer or accepts ownership; record
     `answered by: <name/role>`.

Update `open_questions` in front matter after every round.

## Step 5 — Validate and freeze Part A (`base` mode only)

1. Write the draft to a temp file: `"${TMPDIR:-/tmp}/<intent_id>.md"`.
2. Run `python3 "<skill_dir>/scripts/sdlc_check.py" validate --kind intent --part A "<temp_file>"`.
3. Fix every reported error. Re-run until exit code 0. Never edit the script to pass.
4. Run the per-section checklist from `references/sections.md` for Part A yourself.
5. Prepare a private review copy. Remove only template guidance comments from Part A and preserve
   the BEGIN/END markers. Prepare the preview with:
   `python3 "<skill_dir>/scripts/sdlc_check.py" finalize --kind intent --mode base "<review-copy>" --output "<new-preview>"`.
   Show Part A in full and request approval using the publication review in Step 8.
6. Only after explicit approval, publish the reviewed bytes through Step 8 with stage `base`. Verify
   the stored Part A checksum with `freeze --verify`. The preview's checksum does not freeze the
   canonical draft before the engineer approves it.

## Step 6 — Engineering context and inflation (engineer only)

1. Confirm you are inside the target project (git repository root or the folder the engineer names).
   If not, ask for the project path.
2. Read the target project's contributor instructions and applicable scoped rules. Follow their
   references to any local development workflow. Note the instructions relevant to the intent.
3. Set `target_environment` (`sdk` | `tooling` | `example-app` | `poc`) from the rules
   (`intent_environment:` key) or the repository content. If unclear, ask the engineer.
4. Set `target_products`, `engineering_author`, `stage: inflated`. `full` mode: return to Step 3
   now.
5. Fill B1–B12 using the environment profile in `references/sections.md`.
   - B2: read the code. Cite file paths. Only verified facts.
   - B3: when new or existing behavior relies on a REST API endpoint, read the OpenAPI specification
     covering it. Ask for the file or URL if missing and confirm the HTTP method and path if
     ambiguous. Cite the version or revision when available. Resolve pending endpoint facts before
     approval and apply Step 2 if a required source is inaccessible.
   - B11: list every `R-n` from A6 exactly once.
   - Severity: score the factors of the `SEVERITY` block that are still empty, with the anchors and
     the facts in `references/sections.md` § Severity assessment (Step 6a).
6. Check Part A against this project (modes `inflate` and `full`). Part A was written without this
   project in view. Answer for each `R-n` and `AC-n` whether it can be met here, from what you read
   in sub-steps 2 and 5:
   - B1 and B6: the language standard, the platforms and the minimum versions allow it;
   - B2: the existing code and its rules allow it (ownership, threading, memory and size limits,
     error model);
   - B3: the endpoint exists in the specification you read, with the parameters and limits the
     requirement needs;
   - B4 and B6: the public interface can change this way without a break the project forbids;
   - B7: the security rules allow it;
   - B8: each `AC-n` can be observed by a check at some level in this project.

   When a requirement or AC names a list of environments (shells, operating systems, runtimes,
   compilers, versions), repeat this check once per named item against the existing artifact
   (`references/sections.md` § Requirements that name a list of environments).

   Record the result in B11, with the B section that shows it:

   | Status           | Meaning                                                                    |
   | ---------------- | -------------------------------------------------------------------------- |
   | `covered`        | The project can meet it, and a cited B section shows how                   |
   | `partially`      | Only a part can be met here; name the part                                 |
   | `not-applicable` | It does not concern this project                                           |
   | `blocked`        | It cannot be met here as written, or something it needs does not exist yet |

   For every `partially` and `blocked` row add an `EOQ`: `to: base-author` when Part A must change
   (never edit Part A yourself), `to: other-team` when someone else must deliver a capability (name
   the endpoint or feature and the team), `to: engineer` when the engineer can supply what is
   missing. Ask the engineer for the thing that would make it possible: the module or existing API
   that already does it, the specification of the new endpoint, the language or platform feature.
   Never mark a row `covered` on an assumption. A request can be sound for the product and still be
   `blocked` here, for example when it needs a language feature the minimum standard lacks, memory
   the smallest target does not have, or a breaking interface change.

7. Continue with Step 4 on `EOQ` items.

## Step 6a — Severity assessment

Fill the `SEVERITY` block of the template. The block sits outside Part A and Part B.

The agent proposes every score from a fact; a person confirms or changes it. The agent never sets
the level: the checker computes it from the scores.

1. `base` mode: propose the factors marked `product_owner` (F3, F6, F7) and ask the product owner to
   confirm or change each one, quoting its anchor row. Leave the rest empty. Never ask the product
   owner for an engineering factor.
2. `full` and `inflate` modes: propose every factor that is still empty and ask the engineer to
   confirm or change it. Use a fact for each score: an estimate for F1, a version-control count over
   the touched paths for F4 (for example the number of fix commits in the last 12 months), the
   S12-level proof you expect for F5. Do not search the code for this: use what B1-B11 already hold.
3. Write `- Score: N/21`, `- Level:` and `- Assessed: YYYY-MM-DD (initial)`. Run
   `python3 "<skill_dir>/scripts/sdlc_check.py" severity "<draft>"` to see the level the checker
   computes. Copy it into the block.
4. Do not store a reason for any score. A reviewer who disagrees changes the score.

## Step 7 — Validate, approve, freeze

1. Finish the question loop and run the relevant per-section checklists.
2. Remove template guidance comments in the parts authored in this session. Keep the section markers
   and leave frozen Part A untouched in inflate mode.
3. Run
   `finalize --kind intent --mode full|inflate "<review-copy>" --approver "<name>" --date YYYY-MM-DD --output "<new-preview>"`.
   The tool validates the whole candidate, freezes or verifies Part A, and fills B13. It requires
   the severity block and prints one line: `severity: stage=initial level=L score=N/21`.
4. Present the exact preview for the publication review in Step 8. If the approver or date changes,
   regenerate the preview and present it again.
5. On approval, publish those exact bytes through Step 8 and use the project's approval recorder
   where configured. Wait for successful recording before the next stage.
6. For an explicitly requested revision, `reopen --kind intent --part B "<intent.md>"` clears B13
   and preserves frozen Part A. Reopen Part A with `--part A` only with the base owner's
   authorization. Revalidate Part B against the new base before seeking approval again.

## Step 8 — Store

1. Use the exact path supplied by the user or invoking workflow when available. Otherwise, look up
   the project's storage path using the sources below. Do not ask the user in this sub-step.
   Sources, in this order:
   1. A path the user or the invoking orchestrator gave in this conversation.
   2. `intent_storage:` key in project rules (files from Step 6.2).
   3. Coordinator memory or instructions that name an intent storage path for this project. Keep
      only real paths (no placeholders). Replace `<intent_id>` in a path with the real id. Remove
      duplicates.
2. If the destination is still unresolved, ask where to save intent.md. Options, in this order:
   1. Each path from 8.1, label `<path>` with description "from <source>". First one marked
      "(Recommended)". Skip if 8.1 found none.
   2. `docs/intents/<intent_id>/` (real id), description "suggested default". Product owner without
      a project: use `./<intent_id>/` instead.
   3. "Enter a path" — then ask the user to type the folder path and wait. If the question tool has
      an automatic free-text option, do not add option 3 twice.
3. The selected or typed path is the final folder. Use `<folder>/intent.md` for the review. Do not
   append `<intent_id>` or any other folder to it. Rules for the folder:
   - Relative paths are relative to the project root (Step 6.1) or the current folder.
   - Create the folder if it does not exist.
   - If `<folder>` already contains an `intent.md` with a different `intent_id`, stop and ask for
     another folder. One folder holds one intent, because `spec.md` and `plan.md` are written next
     to it later.
4. Before requesting approval, use `digest` on the preview and destination and keep both results.
   Show the exact preview, destination, diff against the stored draft, and any downstream approval
   affected. Ask once to publish that revision at that path. The question states the severity first,
   in this form:
   `Severity (initial): <level> (<score>/21; F1..F7 = a,b,c,d,e,f,g). Change the intent, or approve it?`
   If the preview or destination changes during review, show the new diff and request approval
   again.
5. Run `publish --kind intent "<preview>" --output "<destination>"` with `--preview-digest` and
   `--expected-destination` from the review. Run `validate --kind intent` on the stored file
   (`--part A` at stage `base`, otherwise `--part all`). If project recording is interrupted, check
   whether the same revision was already recorded before retrying with the original decision.
6. Report in at most 6 lines: path, stage, intent_id, base checksum (first 12 chars), question
   counts (resolved / total), next pipeline stage.

## Step 9 — Final severity assessment (mode `reassess`, engineer only)

Run it after the work is complete, when the project's completion check has passed. It never edits
`intent.md`: the intent approval is bound to the file digest, so an edit would make the intent, the
spec and the plan stale.

1. Read the approved `intent.md`, its `(initial)` block and the completed diff against the task
   baseline: `git diff --shortstat <baseline>..HEAD` and `git diff --numstat <baseline>..HEAD`
   (leave out tests and generated files), plus `git log --since=12.months` counts over the final
   paths for F4.
2. Copy the SEVERITY block into a new `severity.md` beside `intent.md`. Score F1-F7 from the
   final-measurement column of `references/sections.md` § Severity assessment. Set
   `- Assessed: YYYY-MM-DD (final)`.
3. Run
   `python3 "<skill_dir>/scripts/sdlc_check.py" severity "<folder>/severity.md" --compare "<folder>/intent.md"`.
   It prints the final line and `drift: initial=<l> final=<l> levels=<n> score=<n>`.
4. Ask the engineer once:
   `Severity (final): <level> (<score>/21), initial was <level>. Change the scores, or approve severity.md?`
   On approval stop. The pipeline reads `severity.md` when it exists and `intent.md` otherwise.

## Step 10 — Explain a severity (read-only, any time)

Use it when the user asks in prose why a severity is high, which factor drives it, or what would
lower it. It reads files and runs `severity`; it writes nothing and starts no mode.

1. Read `intent.md` (and `severity.md` when it exists) and run
   `python3 "<skill_dir>/scripts/sdlc_check.py" severity "<file>"` for the computed score and level.
2. Name the factors in descending score. For each factor above 0 quote its anchor row from
   `references/sections.md` § Severity assessment and the fact in the intent that put it there (a B
   section, an A9 scope line, a requirement). Say which floor applies, if one does.
3. For "what would lower it": for each factor above 0 give the lever from the table in
   `references/sections.md` § Levers, say which requirement or scope line it touches, and run
   `severity "<file>" --what-if F5=1,F3=1` to show the level the change would give. A lever that
   removes a requirement is a change of the intent: say so, and offer `reopen`.
4. Never present a what-if as the new severity. The stored scores change only through a reviewed
   revision (Step 7) or a `reassess` (Step 9), and only a person confirms them.
5. Do not invent a reason for a score that the intent does not support. Say which fact is missing.

## When the user asks what this skill can do

Answer from this file only: the `description`, the mode table, and the one-line purpose of each
step. Name the modes (`base`, `full`, `inflate`, `resume`, `reassess`) and the read-only Step 10.
Say what each needs from the user. Do not start a mode, read the repository or run a command until
the user picks one.

## Report formats

- Blocked source: Step 2.5 format.
- Validation failure you cannot fix: quote the validator lines, state which question would fix it.
- Never report success before Step 8.5 passes.
