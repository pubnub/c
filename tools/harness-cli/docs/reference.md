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
implementation success.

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
reviewers; task-review records patch_sha256 and complete reports a mismatch. Field details are in
[Machine interface](machine-interface.md).

## Result fields, schemas and the markdown check

help --json lists default_format, json_flag_effect and schema per command; help --json --command
NAME adds output.schema and, for the commands agents read most, output.fields. schema --name now
also resolves status, progress, job, explain, timings, activity, self-check, doctor, task-brief,
profiles and task-policy. A denied filter on harness output names the command's structured option,
and each pre-tool denial leaves a hook-decision receipt (decision, rule, tool) in activity. check
markdown looks for prettier in HARNESS_PRETTIER, then PATH, then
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
