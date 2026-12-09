# PubNub C SDK

Portable C11 SDK with C99 compatibility, explicit providers, concurrent requests and bounded
embedded memory. Preserve public API/ABI, ownership and the C/C++ boundary. C++ wrappers require
C++11 or later.

This is the shared workflow for every coding client; CLAUDE.md adds only Claude-specific routing and
hook integration. Clients without hooks or subagents run the harness directly, meet the same
verification and completion requirements, and never claim an independent review they did not get.

## Request scope

Explanations, investigations, planning, read-only reviews and commit-message drafts need no task
contract or builds. A dirty checkout or old active task does not expand the current request.
Documentation/configuration edits need checks appropriate to those files, not SDK architecture
reviews. Respect the user's file exclusions and preserve unrelated changes.

## Reporting

Open every implementation, fix or verification report with one verdict line: `Harness: PASSED`,
`FAILED`, `BLOCKED` or `NOT RUN`, naming the profiles and run IDs (for example
`Harness: FAILED phase (socket-tidy) run-123; PASSED tsan run-124`). Write `PASSED` for the task
only when `complete` exits 0; otherwise name the unmet gap. Follow the verdict with a plain-language
summary of what changed and why. Include material interface, logic, and build-option changes, with
the reason for each build-option change. Group affected files by purpose and put a long file list at
the end. Include the four closing fields:

- public API/ABI/wrapper break: yes, no or uncertain, with evidence
- behavior change, however small
- validation run versus skipped or CI-pending
- affected configurations (providers, profiles, targets)

A zero-test, fully skipped, blocked or unrun suite is a validation gap, never a pass. A green host
build does not prove the C++ wrapper, another provider or a real device. Never invent token or cost
savings.

## Validation

- Run every build, test, format and lint step through `bash tools/harness.sh`. Format C and C++ with
  `bash tools/clang-format.sh` (the pinned formatter; owner: tools/clang-format.sh), never plain
  `clang-format`. Never run raw `cmake`, `ctest`, `ninja`, `make`, `gersemi`, `clang-format`,
  `clang-tidy`, `cargo` or `prettier`; the Bash hook denies most of them (owner:
  tools/harness/harness.json § hooks.tool_guard).
- Discover operations with `help --json`, then `help --json --command ID`; discover profiles with
  `plan --all --summary --json`. Read stdout as the result, stderr as diagnostics, and keep the exit
  code.
- Never pipe harness output into `grep`, `head`, `tail`, `cut`, `awk`, `sed` or `tr`: every command
  can return JSON, so read fields with `--json | jq`. Read a failure with
  `explain RUN --stage ID --json | jq -r '.stages[].diagnostics[]'`; for the end of a raw log use
  `explain RUN --stage ID --tail 40`, never shell `tail`.
- Latest run: `progress --wait` without an ID. Use command output to find run IDs.
- Freshness: `status --json | jq '{fresh, last_run}'`.
- Keep harness output redirects inside the runtime directory from `paths --json`. Use `paths --json`
  to locate harness files.
- Result shape: `help --json --command ID | jq .output.schema` names the schema for a command's JSON
  result (`null` means none). Read it with `schema --name NAME`. Files:
  `tools/harness-cli/schemas/`.
- Edit loop: `iterate --profile P --target T --tests REGEX`. Focused profile run:
  `verify --profile P --tests REGEX`, detached as below.
- Run `check`, `iterate` and `verify --profile edit` in the foreground. Start every other `verify`
  (including `--tests` runs) and every `task-verify` with `--detach`. Start exactly one waiter in
  the same step, using `progress --wait RUN` or `job wait JOB_ID` with an explicit timeout; do not
  end a turn with a detached job that has no waiter. If the host moves a call to the background
  anyway, wait with one `progress --wait` instead of polling (owner:
  docs/development/verification.md § Long profiles and final task jobs).
- A commit is a checkpoint: it runs the staged hooks only, not the final profile matrix.
- If no harness operation does what you need, STOP. Write a gap note: the command you tried, the
  capability you expected, and why existing operations cannot do it. Do not run the raw tool and do
  not change the harness unless the task explicitly authorizes harness work. The note format is in
  docs/development/verification.md § Results and failures.
- Before the first edit or verification run of an implementation task: MUST read
  docs/development/verification.md § Choose the moment.
- Before the first `jq` on a harness command in a task: MUST read
  docs/development/harness-machine-interface.md § Cookbook.

## Task workflow

- For SDK implementation, obtain human approval of intent, spec, and plan in order before test
  writing or source edits. Before drafting: MUST read docs/development/task-workflow.md § Before
  editing.
- After an approval, write the next artifact in the same turn and present it for review, or report
  BLOCKED and the reason. Never end a turn with an announced artifact unwritten.
- Every review request for intent.md, spec.md or plan.md gives its full absolute path, a
  one-paragraph summary and the open questions inline.
- On a bare Continue with a pending review for this branch: MUST read
  docs/development/task-workflow.md § Resume from intent.
- For issue intake, PR work, SDK documentation, testing or migration: MUST read
  docs/development/agent-routing.md § C SDK skills.
- Final handoff: `task-plan`, `task-open`, `task-verify`, independent reviews, `task-review`,
  `complete`. Only `complete` exiting 0 is the final gate (owner: docs/development/task-workflow.md
  § Task-aware completion).
- When the engineer asks in the prompt to archive or complete a task ("archive task", "archive it",
  "complete the task"), run `task-outcome`, print the outcome to the console, then run
  `task-archive`. A bare "task completed" runs `complete` only; ask before archiving.
- Preserve pre-existing edits and pass checkpoint and dirty-path information to every worker.
- Before handing a change to a reviewer (reviewers have no shell, so the patch file comes from you):
  MUST read docs/development/agent-routing.md § Review handoff.

## Ask first

Ask before: public API/ABI or ownership changes outside an approved task; new third-party
dependencies or providers; live-service, real-key, real-device or SSH runs; wire-format changes
without a supplied spec; deleting or replacing generated or external checkouts.

Never hand-edit `CHANGELOG.md` or `.pubnub.yml`: the release bot writes them from PR bodies.

## Where to look

- Before editing SDK code or build files: MUST read docs/engineering/README.md § all, then only the
  guide for your topic. Claude Code also loads short summaries from `.claude/rules/`.
- If you need a feature's files, tests, invariants or build boundaries, MAY read
  docs/engineering/module-map.md § all.
- Before delegating work to another agent: MUST read docs/development/agent-routing.md § Decide
  whether to delegate.
- Skills: `.claude/skills/*/SKILL.md`. Clients without skills read the file for the task type.
- Before changing harness configuration, checks, hooks or implementation: MUST read
  tools/harness/docs/maintenance.md § When to read this.
- Before changing AGENTS.md, CLAUDE.md, `.claude/` or the Markdown under `docs/`: MUST read
  docs/development/instruction-maintenance.md § Owner table.

## Model tiers

Skills and docs name capability tiers, not products. Map them to what your tool offers.

| Tier     | Use for                                                            | Claude Code example |
| -------- | ------------------------------------------------------------------ | ------------------- |
| fast     | lookups, evidence gathering, exact mechanical edits, comment edits | haiku               |
| standard | code changes, tests, contract and compatibility reviews            | sonnet              |
| deep     | design-choice drafting, diagnosis after repeated repair failure    | opus                |

The coordinator runs on the session model the engineer selects; no tier is required for it. The deep
tier designs and diagnoses but never edits. Opus is the only deep-tier model; no other model, such
as fable, is used for it. It runs only when the user explicitly asks for Opus or deep-tier analysis
in the prompt, or for the cycle-3 repair diagnosis; agents never pick it on their own. `complete`
exiting 0 is the final acceptance. The coordinator edits policy JSON and Markdown;
main-codegen-architect edits SDK code and harness Rust. Before dispatching a deep-tier seat: MUST
read docs/development/agent-routing.md § Deep-tier seats.

## Conventions

- Quote file paths that contain spaces. New branches start from master.
- Wrap Markdown prose at 100 characters using
  `bash tools/harness.sh check markdown --file F --write`, which preserves code, tables and
  indivisible links.
- Commit messages and PR bodies use the format in `.github/pull_request_template.md`, which also
  defines the only valid types (feat, fix, perf, refactor, style, build, test, docs, ci; there is no
  `chore`; owner: .github/pull_request_template.md).
- When a draft has several change entries, do not paste one block: offer the entries as a checklist
  so the user picks which to include, then build the message from the picks, keeping the type order
  and any `Closes` footer of the entries kept. Claude Code does this with skill
  `draft-commit-message`.
