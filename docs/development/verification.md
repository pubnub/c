# Coding verification workflow

## Choose the moment

- **Individual edit.** Run format/mechanical checks on touched files and inspect hook feedback.
  Evidence role: fast feedback only.
- **Red/green iteration.** Run `iterate` with one explicit build target and named tests. Evidence
  role: never completion evidence.
- **Coherent component milestone.** Run the unfiltered affected profile and the relevant tidy and
  focused sanitizer checks. Evidence role: profile evidence.
- **Incremental commit.** Rely on the existing staged index/static commit checks and preserve work
  in other paths. Evidence role: commit gate only.
- **Final task handoff.** Run every task-required profile, get the independent reviews, then run
  `complete`. Evidence role: task acceptance.
- **CI/release.** Required platform, toolchain, device and service checks. Evidence role:
  merge/release readiness.

Do not run an unfiltered profile after each requirement. Per requirement use `iterate` for SDK code
and the focused profile for harness Rust. Unfiltered profiles run at a component milestone and once
at the freeze, through `task-verify`. The task brief shows how many ran before the freeze.

Use the edit hook result directly. Run a focused test when behavior changes or to reproduce a
failure. Do not run edit, commit or phase as a preflight for git commit. Git runs the staged checks
once: index guard, applicable format, secret and documentation hooks, and mechanical lint for
production C sources and headers. Checkpoint commits do not configure, build or run tests. The
coordinator selects milestone checks from changed behavior; ownership/concurrency changes may need
sanitizer regressions before the final handoff. Required final coverage is never waived.

## Discover and prepare

Use `bash tools/harness.sh help --json` for operations, `plan --all --summary --json` for profiles,
and `plan --profile NAME --details` only when command details are needed. `doctor --profile NAME`
checks prerequisites; it does not verify correctness. task-init resolves its baseline to a commit
hash so incremental commits do not move it. Preserve that baseline through the task; do not reset it
to HEAD at each commit. If the CLI is unavailable, follow the one-time
[setup instructions](task-workflow.md#setup). Ordinary SDK edits do not require rebuilding the CLI.

Tools without Claude hooks or subagents follow this same workflow directly. Read the relevant
engineering references through docs/engineering/README.md; do not rely on Claude path rules being
loaded by another host. One capable session may implement, verify and coordinate acceptance;
independent review remains a distinct responsibility and must be reported unavailable if absent.

## Fast edit and test loop

```sh
bash tools/harness.sh check format --file include/pubnub/cpp/future.hpp
bash tools/harness.sh check lint --file include/pubnub/cpp/future.hpp
bash tools/harness.sh iterate --profile cpp --target test_cpp_future_cxx11 --tests '^test_cpp_future_cxx11$'
```

Use the real CMake target and CTest name from the affected tests; the example is not a discovery
mechanism. `iterate` configures one lane, builds the named target, and runs its test regex. It skips
final-profile consumers, drift and broad lint. Find its report under `iterations/` in the runtime
directory from `paths --json`. Iteration evidence cannot satisfy `complete`. A zero-match,
skipped-only or failed test report is non-success. Choose a single-lane profile:
`plan --all --summary --json` marks the profiles `iterate` accepts with `iterable`, and a refusal
lists them. `--jobs` defaults to the machine's cores, at most 8.

`verify --tests REGEX` retains the profile's complete dependency graph; it is not the default
edit-loop command. If a single-target iteration passes, run the required unfiltered profile at its
milestone. Source changes after verification invalidate final evidence.

## Documentation edits

Use `check markdown --file FILE` to check an affected Markdown file, or add `--write` to format it.
Use focused command help for options and prerequisites. Documentation-only work needs relevant
formatting/link checks; it does not require SDK builds or the harness implementation test suite.

## Long profiles and final task jobs

Run `check`, `iterate` and `verify --profile edit` in the foreground. Start every other `verify`
(including `--tests` runs) and every `task-verify` with `--detach`. Start exactly one waiter in the
same step, using `progress --wait RUN` or `job wait JOB_ID` with an explicit timeout; do not end a
turn with a detached job that has no waiter. If the host moves a call to the background anyway, wait
with one `progress --wait` instead of polling. `harness-shared` takes five to seven minutes and is
required when shared CLI code or build files changed.

For one long profile:

```sh
bash tools/harness.sh verify --profile cpp-tsan --detach
bash tools/harness.sh progress --wait RUN_ID
```

Use the ID printed by the first command. For final task verification, after task-plan/task-open:

```sh
bash tools/harness.sh task-verify --reuse-fresh --detach
bash tools/harness.sh job wait JOB_ID --timeout 3600
```

- **Waiter.** Start exactly one in the same step as the detached start, using the host's background
  completion mechanism. Do not end a turn while a detached job has no waiter. A waiter blocks in
  ordinary code; it does not call a model.
- **Job control.** `job list` shows jobs and the active one; `job status JOB_ID` gives a requested
  checkpoint and `job cancel JOB_ID` requests cancellation. A blocked launch prints the running
  job's ID in `.error.job_id`. A wait timeout does not cancel the worker.
- **Platforms.** Unix supports detach; on Windows use foreground verification through the host's
  supported background-job facility.
- **`--reuse-fresh`.** It reuses only records accepted by the existing freshness evaluator, with the
  task's baseline. Newer failures still invalidate older passes. Omit it for intentional
  repeat/stress runs.
- **Job summary and locks.** The summary distinguishes reused and executed profiles. Profiles remain
  sequential and preserve checkout verification locks; no unrestricted parallel-profile execution is
  introduced.

## Host lifecycle compatibility

Before relying on detach in a new host, start one small job and read it from a later tool call. The
host must preserve worker lifetime and a shared observation context.

- **Executors that kill descendants.** Some tool executors use a new PID namespace per call or kill
  descendants after the command ends; POSIX detach cannot escape that policy. Use foreground
  task-verify/verify inside that host's managed background task, and consume its one completion
  notification instead.
- **Platforms.** On ordinary macOS/Linux shells, named detach is available; Windows uses the
  foreground/host-managed route.
- **Changed PID namespace.** It is reported as unobservable for liveness; cancellation through a
  mismatched local PID is rejected.

## Results and failures

Read the compact verdict. Use `explain RUN_ID --stage STAGE_ID` for bounded diagnostics and
`status --profile NAME` for profile freshness. `job wait` reports task-job results; only `complete`
evaluates acceptance and required reviews. Job status is not review approval.

- **Output.** Never pipe harness output into grep, head, tail, cut, awk, sed or tr, and never
  replace an exit status with a later successful command. Redirects stay inside the runtime
  directory, in the output folder that `paths --json` prints (field `output`) (owner: AGENTS.md §
  Validation). Read a failure from
  `explain RUN_ID --stage STAGE_ID --json | jq -r '.stages[].diagnostics[]'` first; the parsed
  diagnostics usually name the failing test or compiler error. Use `explain ... --tail 40` for the
  end of a raw log and `--offset N --limit N` for a window. Read full logs only for diagnosis.
- **Waiting.** Do not use Monitor, ps/pgrep, temporary output files or sleep loops to wait for
  harness verification. Host-created output files are not a job protocol.
- **Durations.** Use `timings --limit 20` for recorded stage durations; stage-time sums are not
  elapsed wall time.

### Tooling gap

If no harness operation does what you need, STOP. Do not run the raw tool and do not change the
harness unless the task explicitly authorizes harness work (owner: AGENTS.md § Validation). Put this
block in the report; inside a task the same text goes to `<drafts>/ID/tooling-gap.md`:

```text
Tooling gap
- tried: <exact command line, exit code, first stderr line>
- expected: <operation, input, output or JSON field>
- why existing operations cannot do it: <operations checked via help --json / capabilities>
- suspected owner: shared CLI (tools/harness-cli) | SDK checks (tools/harness/checks) |
  repository policy (tools/harness/harness.json) | unknown
```

## Final acceptance and references

Follow [task-workflow.md](task-workflow.md) for requirements, plans and review order. Report local
checks separately from CI-pending checks. A sanitizer failure is retained evidence; a clean rerun
never erases an unresolved race. Reviewers inspect the final source or an explicitly reviewed delta.

Detailed SDK lane coverage: [coverage](../../tools/harness/docs/coverage.md). After a public header
change, the ABI layout check, a stage of the `phase` profile, is described in
[ABI layout report](../../tools/harness/docs/coverage.md#abi-layout-report). Only when changing
harness policy, checks, hooks or implementation, read
[harness maintenance](../../tools/harness/docs/maintenance.md). Running SDK verification does not
require verifying the CLI implementation.

## Feature and dependency changes

Select feature and dependency checks using
[configuration coverage](../../tools/harness/docs/configuration-coverage.md). Curl/socket profiles
cover transports; they do not replace feature-OFF, missing-dependency or provider-compatibility
checks. Use the selected lanes at milestones and final handoff, not each commit.
