# SDK machine interface

## Entry point

Run `bash tools/harness.sh help --json`, then select a command with `help --json --command NAME`.
Returned argv arrays omit the launcher prefix. The launcher selects this SDK configuration and its
repository check utility.

## Field meanings and results

Read the [machine-interface guide](../../tools/harness-cli/docs/machine-interface.md) for JSON
fields, focused discovery, channels, detached acknowledgements and operation-specific success. It is
an operator reference. Do not read shared source or every schema to learn a command.

## Next commands (`next_argv`)

Some results carry `next_argv`: the argv of the command that continues the work, without the
launcher prefix. Prepend `bash tools/harness.sh`. Read it after every call that returns it, then:

- Run it at once, as one step, only when its first word is `job` (`wait` or `status`), `progress`,
  `explain`, `status`, `schema` or `help`. These read or wait; they never start or write.
- Treat every other command as a suggestion. Decide first; never run it unattended. Examples:
  `verify`, `task-verify`, `iterate`, `run`, `task-plan`, `task-open`, `task-review`, `task-init`,
  `bootstrap`, `complete`.
- Give every `job wait` an explicit `--timeout`; the default is 3600 s. Never loop on a wait. A
  timeout does not cancel the job.
- A launch acknowledgement (`kind` `run_started` or `job_started`, `verification_complete` false) is
  not a result. Wait for it, then read the final payload.
- An error without `next_argv` has no suggested continuation. Read `error.message` and fix the
  input.

## Cookbook

Output format: stdout is JSON unless `help --json --command ID | jq -r '.output.default_format'`
prints `text`. Every command accepts `--json`; on a command whose default is already JSON it changes
nothing, so adding it is always safe. Parse stdout separately from stderr and keep the exit code.
The filters below were run in this checkout; each result shape is shown by its field list.

Discovery:

- Command ids: `bash tools/harness.sh help --json | jq -r '.commands[].id'`
- Default format of every command:
  `bash tools/harness.sh help --json | jq -r '.commands[] | "\(.id) \(.default_format)"'`
- Format of one command:
  `bash tools/harness.sh help --json --command verify | jq -r '.output.default_format'` (prints
  `text`; add `--json` to get JSON)
- Result keys of one command, with type and meaning:
  `bash tools/harness.sh help --json --command progress | jq '.output.fields'`
- JSON Schema of a result: `bash tools/harness.sh schema --name status | jq '.schema.required'`
  (prints `["profile","fresh"]`)

Profiles and tasks:

- Profile names: `bash tools/harness.sh plan --all --summary --json | jq -r '.profiles | keys[]'`
- Task kinds: `bash tools/harness.sh plan --all --summary --json | jq -c '.task_kinds'` (prints
  `["cpp-wrapper","sdk"]`)
- Foreground profiles (the rest run detached):
  `bash tools/harness.sh plan --all --summary --json | jq -c '[.profiles | to_entries[] | select(.value.run_mode == "foreground") | .key]'`
  (prints `["commit","edit"]`)
- Coverage a profile supplies:
  `bash tools/harness.sh plan --profile cpp-tidy --json | jq -c '.profiles["cpp-tidy"].coverage'`
- Coverage a task kind requires:
  `bash tools/harness.sh inspect --section tasks --json | jq -c '.task_types["cpp-wrapper"].required_coverage'`
- Profiles that supply a label:
  `bash tools/harness.sh inspect --section tasks --json | jq -c '.coverage_suppliers["cpp-tidy"]'`
  (prints `["cpp-tidy-full"]`)
- Labels no profile supplies (empty when the policy is consistent):
  `bash tools/harness.sh inspect --section tasks --json | jq -c '.unsupplied_labels'`

Failures (no shell `tail`, `head` or `grep` is needed):

- Parsed failure excerpts of a failed stage, read these first:
  `bash tools/harness.sh explain RUN --stage ID --json | jq -r '.stages[].diagnostics[]'`
- End of the raw log of that stage: `bash tools/harness.sh explain RUN --stage ID --tail 40`
- A window of the raw log:
  `bash tools/harness.sh explain RUN --stage ID --json --offset 100 --limit 40 | jq -r '.stages[].logs[].lines[]'`
- Failed stages of the most recently started run:
  `bash tools/harness.sh progress --json | jq -r '.stages[] | select(.status == "failed") | .id'`

Runs and state:

- Is the evidence of a profile fresh:
  `bash tools/harness.sh status --profile edit | jq -c '{fresh, profile, last_run}'`
- Progress of the most recently started run:
  `bash tools/harness.sh progress --json | jq -c '{status, run_id, finished_stages, total_stages}'`
- Newest finished run of a profile, any verdict:
  `bash tools/harness.sh status --profile edit | jq -c '.profile_last_run'`
- Task jobs of this checkout:
  `bash tools/harness.sh job list | jq -c '.jobs[] | {job_id, status, active}'`
- Run of each task profile, failed ones included:
  `bash tools/harness.sh job wait JOB_ID | jq -c '.profiles[] | {profile, run_id, exit_code}'`
- Plan readiness:
  `bash tools/harness.sh task-plan --input T --output P | jq -c '{plan_hash, ready: .assessment.ready}'`
- Past wall time per profile:
  `bash tools/harness.sh timings | jq -c '.runs[] | {profile, wall_seconds}'`
- Tool and profile readiness:
  `bash tools/harness.sh doctor --profile edit | jq -c '{ready, checks}'` and
  `bash tools/harness.sh doctor --tools --json | jq -c '[.tools[] | select(.ready | not) | .name]'`
- Hook and profile health: `bash tools/harness.sh self-check | jq -c '{ready, hooks}'`
- Recorded operations: `bash tools/harness.sh activity | jq -c '.events[] | {operation, status}'`

Choose a filter from `output.fields` of the command, not from a trial `jq 'keys'`. If a command has
no `output.fields`, read its `output.schema` with `schema --name`.
