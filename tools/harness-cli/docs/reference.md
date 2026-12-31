# Command reference

## Authoritative interface

Use help --json for a compact index and help --json --command NAME for focused command metadata. Use
capabilities --adapter LANGUAGE for typed native operations, capabilities --repository for
configured checks, and schema --name NAME for one document schema. Runtime validation and option
metadata share their argument tables. [Machine interface](machine-interface.md) explains the fields.

## Repository discovery

plan --all --summary --json lists profile purposes, evidence labels and task kinds without command
bodies. plan --profile NAME --details gives the selected stage graph. inspect --section tasks,
reviews or tools --json retrieves only that policy area; tools holds tool aliases, the fingerprint
tools whose versions bind evidence and the repository check metadata. recommend uses declared rules;
it does not infer semantic requirements from a ticket. doctor checks prerequisites, not
implementation success. A host policy can deny CLI commands to agents with
hooks.denied_cli_commands. The Bash hook also denies an agent command line that sets HARNESS_BIN,
HARNESS_CONFIG, HARNESS_CLI_EXE, HARNESS_STALE_OK or HARNESS_CLIENT, or that passes --client, or
that passes --root naming another checkout; those choose another binary, policy or checkout, or
switch off a refusal, and are for the engineer's own terminal and for test fixtures. The hook
registrations name the client with the first launcher argument `--client NAME`; HARNESS_CLIENT is
the same choice for the engineer's own terminal. The client is `claude` (the default), `codex`,
`cursor`, or `none` for a host without hooks, and it decides whose hook input the `hook` command
reads, as [install.md](install.md#client-hooks) shows.

## The --json flag

Every command accepts --json. help --json --command NAME reports its effect as
output.json_flag_effect: format (text becomes JSON), no_op (stdout is already JSON or the hook
client protocol) or requires (task-verify needs --detach). Real JSON modes: version, check ACTION,
iterate, run and adapter help; the shapes are in [Machine interface](machine-interface.md).
review-pack and review-record print {written, run_id}; the review-\* commands are profile reviews
(legacy), and task work uses task-brief and task-review.

## Operation results

Read the result format and success_meaning in command metadata. verify --json is a final record;
verify --detach acknowledges launch. progress --json is a named run snapshot. explain RUN --json
returns bounded excerpts and log paths. task-assess can exit zero with ready false. complete reads
evidence/reviews and does not run them. Foreground task-verify retains stage output plus a trailing
summary; discovery explicitly marks that format mixed. Use the named detached job interface for a
small final task-job result. Host hook JSON is interpreted by the host, not a test verdict.

Use a returned run/job ID and one host-managed waiter. A wait timeout does not cancel the worker. Do
not filter stdout through grep/head/tail or monitor host-created console files. Full logs are
retained on disk for targeted diagnosis. Reuse requires fresh accepted records; a newer failure
supersedes an older pass. Recorded timing/usage is not a claim of token/dollar savings.

## Coverage, run mode and review patches

plan --all --summary --json lists coverage labels and run_mode per profile; inspect --section tasks
adds coverage_suppliers and unsupplied_labels. check config fails for a required label that no
profile supplies. task-brief --patch [--split top-level] writes changes.diff and changes.json for
reviewers; task-review records patch_sha256 and complete reports a mismatch. task-brief lists
coverage per requirement from fresh coverage reports, with the changed lines the tests of plan.md P5
did not execute. Field details are in [Machine interface](machine-interface.md).

task-red --input TASK.json --run RUN --case TEST=TEXT records Red for the task's planned tests from
one focused verify run or iterate report. Both carry tree_before and tree_after, hashes of the
tracked and untracked non-ignored files; task-red needs them equal to each other and to the tree
now. task-red needs the approved plan: the input must be the task.json of a draft whose plan
approval is current, and a call that stores no entry writes no record file. It writes the record
that only the harness writes and red-record.md as its view; task-brief lists
tests_changed_since_red.

task-deviation --entry D-n --apply applies an approved class 3d entry as an amendment in the record
that only the harness writes (`records/amendments/<task id>.json`): its Adds paths join the
effective Edit paths and its Test changes rename P5 tests. It refuses without an APPROVE of the
current revision, without `within_intent` and `R-n` ids of the approved intent's A6 table, before
stage ready, for a control path, a release file or a path outside the repository, and for an entry
that names profiles, evidence labels or a Red marker. From rules version 4 an added production path
(one a protected source can match that is not a test source the tests role may edit) needs the
entry's Requirements line to name tested plan requirement ids (a reviewed-only one is refused); the
path then waits for their Red like a path of their coverage_paths. --revoke removes it; when a later
amendment renamed the same test again, revoke that one first. The frozen plan binds the file, so run
task-plan and task-open again after either; task-brief lists amendments.

task-deviation --entry D-n [--reviewer-report AGENT_ID] records the harness-deviation-reviewer's
verdict on the newest `## D-n rK` block of the active task's deviations.md. It reads the reply that
the SubagentStop hook stored, needs the reply's revision_sha256 to equal the hash of the block as it
is now, and appends the verdict to the deviation record that only the harness writes. Any verdict is
recorded; a repeat is not appended. complete refuses an entry whose newest block is applied without
an APPROVE of its current text. Changing only the status value from proposed or approved to applied
keeps the verdict; any other change of the block needs a new review. A block needs exactly one
`- **Status:**` line with proposed, approved, applied, rejected or abandoned: without it the entry
is a gap in task-assess and complete, and task-deviation refuses it. task-brief lists the entries
under deviations, and task-outcome lists them under Deviations and counts failed runs under Repair
history.

task-attempt --input TASK.json --loop requirement|verification|review --item ITEM records one repair
approach (--result failed with --hypothesis and --change, or --result passed), the diagnosis
(--diagnosis) or an engineer extension (--extend --decision TEXT) in the attempt record that only
the harness writes, and rewrites attempts.md next to task.json. --item is the requirement id,
profile/stage for verification, or the finding id. Two failed approaches make the diagnosis due: the
next record must be --diagnosis, which reads the newest stored reply of repair-diagnostician since
the second failure (or the one named by --reviewer-report). The reply is exactly one fenced json
block with role, loop, item, result, root_cause, recommendation, confirming_evidence and
needs_engineer; a reply that is malformed or names another role, loop or item is refused and the
state stays. A recommendation gives one final attempt; an inconclusive reply, an empty
recommendation, needs_engineer true or a missing receipt blocks the problem, and a failed final
attempt blocks it too. A blocked requirement closes the production paths its coverage_paths cover
(rule repair-limit) until the engineer extends it; an attempt record that cannot be read closes them
too. A passed result ends the count. It is accepted only when a verification run (a focused --tests
run counts) passed for the present tree with at least one stage that ran (not every stage not
applicable) and started after the problem's last failed approach; the attempt stores that run id as
evidence_run. Refusals exit 1 and write nothing, except a --diagnosis without a receipt, which exits
1 and records the problem as blocked; --list prints the problems. The Bash hook refuses a
task-attempt call whose options are not written literally (rule repair-extend). A refreeze or a plan
re-approval does not reset the record.

The policy key repair_extensions decides whether --extend is granted: "ask" (default) grants it and
leaves the question to the host's permission rule, "never" refuses it, and a whole number N grants
at most N extensions per problem (loop and item), counted from the attempt record; 0 is the same as
"never". The key is read from the checkout at every call and is not stored with the task. A refused
extension exits 1 and writes nothing: stop repairing the item and report it. Each extension stores
policy (the value that granted it) and ordinal (its number for the problem); records written earlier
lack both and still count. --list --json, attempts.md, task-outcome and the attempts field of a
task-history entry show them, and self-check shows the value in force.

## Result fields, schemas and the markdown check

help --json lists default_format, json_flag_effect and schema per command; help --json --command
NAME adds output.schema and, for the commands agents read most, output.fields. schema --name now
also resolves status, progress, job, explain, timings, activity, self-check, doctor, task-brief,
profiles and task-policy. A denied filter on harness output names the command's structured option,
and each pre-tool denial leaves a hook-decision receipt (decision, rule, reason_id, tool, session,
role, program and, for a harness call, harness_command) in activity; hook:pre-tool receipts hold
tool and session, and hook:session-start receipts the policy_hash. paths --json reports runtime,
output, drafts and shared; output is the folder `<runtime>/out`, created when paths runs, and is the
only place in the runtime folder that a shell command may write. A redirect of harness output
elsewhere is denied with rule output-filter, and the message names the output folder; any other
shell write into the runtime folder is denied with rule git-metadata and the message "Harness
records are written by the harness. Send command output to the output folder that `paths --json`
reports (field output)." check markdown looks for prettier in HARNESS_PRETTIER, then PATH, then
.git/harness/tools/node_modules/.bin; a missing or wrong version is blocked with reason
prettier-missing or prettier-version. See [Machine interface](machine-interface.md).

## Reading a failed stage

explain RUN --stage ID prints the parsed diagnostics first and then a log excerpt; --tail N shows
the last N lines of each log instead of starting at --offset, and the two options cannot be
combined. With --json, stages[].diagnostics holds the parsed failures and each log entry has
total_lines and tail. See [Machine interface](machine-interface.md).

## Configuration validation

`check config --json` validates policy shape, include fragments, expanded templates and dependency
graphs without running configured commands. See the [schema guide](../schemas/README.md) for inline
profile and stage descriptions and result semantics.

## Measurement

These commands measure; none of them is verification evidence. Each reads only what it is given.

| Command                                                                                                                                                                             | Input                                                                                                                                           | Output                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Does not prove                                                                                          |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `compare --input FILE [--output FILE]`                                                                                                                                              | `{"cases":[{"id","plain":[argv],"filtered":[argv],"exit_code","required_strings"}]}`                                                            | Per command: `bytes`, `seconds`, `exit_code`, `information_checks_passed`, `missing_strings`, `sha256`; per case `byte_reduction_percent`; `all_checks_passed`                                                                                                                                                                                                                                                                                                      | Token counts; that the two outputs mean the same                                                        |
| `cost-report --input FILE [--output FILE]`                                                                                                                                          | `{"attempts":[{"task","strategy","cost_usd","verified"}]}`                                                                                      | Per strategy: `total_cost_usd`, `verified_tasks`, `cost_per_verified_task_usd`                                                                                                                                                                                                                                                                                                                                                                                      | That the supplied `verified` flags are true                                                             |
| `usage-report --input FILE…`                                                                                                                                                        | Transcript files, one JSON object per line with `message.id` and `message.usage`                                                                | Input, output, cache-read and cache-creation tokens; for a repeated message id the largest value is taken                                                                                                                                                                                                                                                                                                                                                           | Billing; requests not in the supplied files                                                             |
| `timings [--limit N] [--steps --run RUN --stage ID --top N]`                                                                                                                        | Run records in the runtime folder                                                                                                               | Per run `wall_seconds` and `stage_seconds_sum`; with `--steps`, the slowest steps                                                                                                                                                                                                                                                                                                                                                                                   | That the sum of stage seconds is elapsed time; use `wall_seconds`                                       |
| `task-stats --id TASK`                                                                                                                                                              | The timeline record of the draft `TASK`, else the newest archive entry of that id that holds a timeline; the measurement ledger of the checkout | Per stage `wall_seconds`, `intervals`, `events` and `failed`; the rows as `events`; `sessions` and `clients`; `usage` (tokens in total, per stage, agent and model), `turns` (agent and waiting seconds per stage), `episodes` (each failed task command run and each deviation with its state, reasons, tries, and the tokens and agent seconds of its window), `cost` (the stored estimate of an archived task, when its entry holds one) and `overlapping_tasks` | Billing; requests outside the recorded sessions; clients without a reader. Wall time includes idle time |
| `task-retro --id TASK (--list \| --episode ID --failed TEXT --should-have-been TEXT --category CATEGORY [--target TARGET] [--change-class CLASS --change-file PATH --replay TEXT])` | The statistics of the draft `TASK` (as `task-stats`) and its retrospective record                                                               | With `--list`, the id, kind, event and state of each episode and whether it has a conclusion; otherwise it stores one conclusion for the episode, replacing an earlier one                                                                                                                                                                                                                                                                                          | That the conclusion is right, or that a policy change was applied; it stores the engineer's text only   |

`task-stats` and the outcome list five more kinds of episode besides failed task commands and
deviations: `verify` (a failed run of a profile up to its next pass), `repair` (a repair problem
from its first failed approach), `review` (a `REVISE` verdict up to the next `APPROVED` of the
scope), `denial` (a denied tool call up to the next call of that tool in the session) and
`tool-error` (a failed tool call up to the next success, for clients that report failures). A
`verify` episode needs a profile of the task: only runs of the profiles that the task contract lists
count, so a focused loop run is no episode. A `tool-error` episode is listed only when it holds two
or more failed calls in a row or is still open; a failed call that the next call of the same tool
fixed is counted in `routine_tool_errors` and shown in one outcome line,
`N single retries not listed`. Every episode has an `id`, fixed reason ids, tries, and the tokens
and agent time of its window; the numbers of episodes may overlap and are not summed. A kind whose
source is absent or unreadable is listed as `not recorded`. `turns` counts only the sessions that
ran the task's commands, and holds `tool_seconds`, the time of tool calls with a recorded duration
inside agent time; a wait for approval cannot be told from execution. `task-retro` stores a
conclusion per episode in the task's record, `task-archive` moves them into the entry as `retro`,
and the outcome renders `## Retrospective` and `## Policy changes` from them (owner:
docs/development/task-workflow.md § Retrospective and policy repair).

`cost-report` sums the USD that the caller supplies and reads no price page. `task-outcome` and
`task-archive` convert the tokens of a task into an estimated cost themselves: they read the price
page of the client's provider with `curl` and write `## Cost`, and the archive entry stores the
rates, the page address, the time of the reading and a digest of the page text. A failed read gives
`cost not computed` and never fails the command. `task-stats` fetches nothing; for an archived task
it prints the stored `cost`. The ledger keeps four counters per model request. The Claude Code
reader also stores how many cache-write tokens the client reported as kept for 5 minutes and for 1
hour (`cache_creation_5m_input_tokens` and `cache_creation_1h_input_tokens`), and `task-stats` shows
them when they are not both 0; those tokens are priced exactly and the rest of the cache writes stay
a range. Codex and Cursor report no lifetime. The ledger also keeps one `tool` row per tool call
(tool name, request or turn id, result size in bytes, error flag and duration where the client
reports them, the harness command word of a shell call, the skill of a `Skill` call and an
allowlisted instruction path or `other`) and one `instruction` row per loaded rule file, never any
text. `task-stats` holds `usage.splits`, the tokens split by tool, harness command, skill and
instruction file, and the outcome has `## Where tokens went` with the method of every row. The rows
add up to the totals; Cursor tokens are `not attributed`, and a client without the data reads
`not recorded` (owner: docs/development/task-workflow.md § Task cost report).

`compare` runs both commands of each case, one after the other, and exits 1 when a case misses its
exit code or a required string. With `cmp.json`:

```json
{
  "cases": [
    {
      "id": "status",
      "plain": ["git", "status"],
      "filtered": ["git", "status", "--short"],
      "exit_code": 0,
      "required_strings": []
    }
  ]
}
```

`compare --input cmp.json` prints `all_checks_passed: true` and, for the case, the bytes of each
command and `byte_reduction_percent`. Its logs stay in the runtime folder.

`cost-report` keeps failed attempts in the cost. With `costs.json`:

```json
{
  "attempts": [
    { "task": "GH-1", "strategy": "single", "cost_usd": 1.5, "verified": true },
    { "task": "GH-2", "strategy": "single", "cost_usd": 0.5, "verified": false }
  ]
}
```

`cost-report --input costs.json` prints for `single` a `total_cost_usd` of 2.0, one verified task
and a `cost_per_verified_task_usd` of 2.0.

`usage-report` merges repeated message ids. With `session.jsonl`:

```text
{"message":{"id":"m1","usage":{"input_tokens":10,"output_tokens":2}}}
{"message":{"id":"m1","usage":{"input_tokens":10,"output_tokens":5}}}
```

`usage-report --input session.jsonl` prints `observed_message_steps: 1` and `usage` with
`input_tokens: 10` and `output_tokens: 5`; `--input` can be repeated.

`timings --limit 1` prints the newest run with its `wall_seconds`, `stage_seconds_sum` and the
seconds of each stage. `timings --steps --run RUN --stage ID --top 5` prints the five largest gaps
between timestamped log lines of that stage; add `--json` for the same as JSON.

Each task command that changes a task stores one row with its time, result and client session id in
`<runtime>/records/timeline/<task id>.json`, and `task-stats` counts the time between two
neighbouring rows for the stage of the later row. The timeline is measurement only: no command reads
it to allow or refuse anything, a row that cannot be stored is dropped without changing the
command's result, and an unreadable record is no gap.

The Claude Code hooks also store numbers in a ledger of the checkout,
`<runtime>/measure/ledger.jsonl`: `prompt-start` and `stop` the start and end of a turn,
`subagent-start` and `subagent-stop` the start and end of a subagent, and `stop`, `subagent-stop`
and `session-end` one row per model response that is new in the session's transcript and in its
subagent transcripts, with the response's time, message id, model name and four token counters.
`<runtime>/measure/offsets.json` keeps how far each transcript was read. The Codex hooks store the
same turn and subagent rows, and `model-request` one row per model response from the `token_usage`
of the hook input; no transcript is read for Codex. Codex counts cached input inside its
`input_tokens`: the row stores the uncached part as `input_tokens`, `cached_input_tokens` as
`cache_read_input_tokens` and `cache_write_input_tokens` as `cache_creation_input_tokens`, so each
column means the same for every client. The Cursor hooks store the same turn and subagent rows, and
`stop` one row with the counters of its hook input (`cache_read_tokens`, which Cursor counts inside
`input_tokens`, as `cache_read_input_tokens`, and `cache_write_tokens` as
`cache_creation_input_tokens`); token usage of a Cursor subagent is not available. No text of a
message, a tool input or a prompt is stored. `task-stats` reports the rows inside the task's time
window, from its first timeline row to its last, to the archive time of an archived task and to now
for a task that is not archived:

- `usage`: `totals`, `by_stage`, `by_agent` (`main` and each subagent type) and `by_model`, each
  with `input_tokens`, `output_tokens`, `cache_read_input_tokens` and `cache_creation_input_tokens`,
  and `coverage` with the clients, the number of sessions and whether subagent rows are among them.
  A message id that was read twice counts once, with the largest value of each counter.
- `turns`: `agent_seconds` and `waiting_seconds` in total and per stage. A turn runs from a prompt
  to the last end of turn before the next prompt of that session. Agent time is the part of the
  turns inside a stage's intervals and waiting time is the rest.
- `overlapping_tasks`: the other tasks whose time window intersects this one. A row inside the
  window of two tasks counts for both.

A row after the last task command of a task that is not archived has the stage `in-progress`.
Without a row inside the window, `usage` or `turns` is `{"available": false, "reason": …}`; the
harness never estimates. `task-archive` stores the same summary in the entry's `stats`, and the
outcome adds the agent time to each stage line of `## Time` and a `Tokens` line with one line per
agent.

What these numbers do not prove: they are the counters that the client wrote into its transcripts,
not a bill; requests of sessions whose hooks did not run in this checkout are missing, and so are
requests of a client that has no reader (Claude Code, Codex and Cursor have one); a session that was
killed before its next `stop` leaves its last responses unread until a later hook of that session
runs; and a turn that goes on after a `stop` hook asked the agent to continue is counted only to
that `stop`. Like the timeline, the ledger is measurement only: no hook decision, hook output, exit
code or command result depends on it, and a row that cannot be stored is dropped.

## Retention of runtime folders

```text
prune [--runs-keep N] [--jobs-keep N] [--iterations-keep N] [--edit-calls-days D]
      [--commands-days D] [--activity-max-bytes B] [--apply] [--json]
```

`prune` lists what it would remove from the runtime folder and removes it only with `--apply`. The
defaults are 50 runs, 50 jobs, 20 iterations, edit-call and command folders older than 14 days, and
no activity limit. It removes only folders directly inside `runs`, `jobs`, `iterations`,
`edit-calls` and `commands`. It never touches `records`, `tasks`, `out`, `edits`, `sessions`,
`backups` or the shared store, never follows or removes a symbolic link, and skips a folder that
resolves outside the runtime folder.

What stays beyond the limits, with the reason in `kept_because_referenced`:

- a run whose `verify.json` `base_commit` is the resolved baseline of an open task (`open-task`),
  that the active job names (`active-job`), or whose record cannot be read (`unreadable`);
- a job that is active or still running (`active-job`), that names a kept run (`kept-run`), or whose
  `status.json` cannot be read;
- an iteration without a readable `iteration.json`;
- any run, job or iteration that a record file, a task draft, a runtime pointer file or the shared
  store (receipts, review texts, history entries) names (`open-task` with the task id when the file
  belongs to an open task, otherwise `record`);
- a run that is newer than a kept run with the same fingerprint (`newer-evidence`), because a newer
  failed run cancels an older pass of the same tree state;
- every run, job and iteration while one of those files, an open task's baseline, or the `task.json`
  of a draft that is not archived cannot be read (`unreadable`).

Edit-call and command folders go by the newest time of the folder and the files directly in it. The
log paths that `check` and `run` print lie in a command folder (`<runtime>/commands/…`), so once
that folder is older than the limit, `prune --apply` removes the logs and the printed paths no
longer exist; copy a log that must be kept. Nothing runs `prune` on its own. `--activity-max-bytes`
renames a larger `activity.jsonl` to `activity.jsonl.YYYYMMDD` (UTC) and does not rotate while a
task is open. `prune` never removes a rotated file, and `activity`, `self-check` and review receipts
read only the current file. A failed removal keeps the entry, is reported on stderr and does not
change the exit code. An invalid number exits 2.

`prune` does not list or remove `<runtime>/measure/`. The ledger grows by one short line per model
response and per turn or subagent boundary, a few hundred bytes each, and nothing shortens it.

## Legacy and special-purpose commands

| Command                                                                                          | Use                                                                                                                                                                             |
| ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `review-pack --profile P`, `review-record --profile P --input FILE`, `review-status --profile P` | Profile reviews for repositories without tasks: prepare the review material for a fresh run, record the verdict, and check that an approved review is current for the fresh run |
| `task-status`                                                                                    | The completion evaluator with explicit inputs (`--input`, `--plan`, `--review`); its output has the schema of `complete` (`completion`)                                         |
| `run -- ARGV`                                                                                    | Any command with captured logs; it supplies no verification evidence                                                                                                            |

`help --json --command ID` gives each one's `summary` and `output.success_meaning`.
