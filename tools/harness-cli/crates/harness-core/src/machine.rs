//! Compact machine-readable discovery. Option names come from the runtime validation table.
//! A catalogue is navigation; per-command details explain success semantics and output channels.
use crate::*;
pub const COMMANDS: &[&str] = &[
    "help",
    "version",
    "capabilities",
    "adapter",
    "schema",
    "plan",
    "inspect",
    "recommend",
    "doctor",
    "verify",
    "status",
    "explain",
    "run",
    "check",
    "iterate",
    "task-init",
    "task-approve",
    "task-red",
    "task-deviation",
    "task-attempt",
    "task-retro",
    "paths",
    "task-history",
    "task-archive",
    "task-outcome",
    "task-stats",
    "task-assess",
    "task-plan",
    "task-open",
    "task-verify",
    "task-brief",
    "task-review",
    "task-status",
    "complete",
    "review-pack",
    "review-record",
    "review-status",
    "progress",
    "job",
    "timings",
    "prune",
    "usage-report",
    "activity",
    "checkpoint",
    "restore",
    "hook",
    "self-check",
    "compare",
    "cost-report",
];
const PASSTHROUGH_SUMMARY: &str =
    "Repository-owned operation forwarded to the repository executable";
fn summary(command: &str) -> &'static str {
    match command {
        "help" => "Discover commands without running verification",
        "version" => "Identify the installed runner",
        "capabilities" => "Discover typed language operations and selected repository checks",
        "adapter" => "Plan or execute a typed native-tool operation; initialize repository policy",
        "schema" => "Read a selected configuration, request or evidence schema",
        "plan" | "inspect" => "Inspect repository profiles and their stage graphs",
        "recommend" => "Recommend profiles from declared repository rules and changed paths",
        "doctor" => "Check prerequisites, not implementation correctness",
        "verify" => "Run a configured profile and record source-bound evidence",
        "status" => "Check freshness of stored profile evidence",
        "explain" => "Read bounded diagnostics for a recorded verification run",
        "run" => "Execute direct argv with compact logs; supplies no verification coverage",
        "check" => "Run a shared maintenance check or a configured repository check",
        "iterate" => "Run focused edit-loop checks; never final acceptance evidence",
        "task-init" => "Scaffold an incomplete task contract and checkpoint existing work",
        "task-approve" => "Record a human approval of the exact intent, spec or plan file",
        "task-red" => "Record Red for the planned tests from one focused run, bound to the tree it ran on",
        "task-deviation" => "Record the deviation reviewer's verdict on the exact text of one deviations.md entry",
        "task-attempt" => "Record a repair approach, the diagnosis or an engineer extension; enforces two approaches, one diagnosis, one final attempt",
        "task-retro" => "List the failure episodes of a task, or record the retrospective conclusion of one episode (what failed, what should have been done, a category, a target and an optional policy change); the outcome renders the conclusions",
        "paths" => "Locate runtime, the output folder, task drafts, and shared evidence",
        "task-history" => "List, read, or explicitly prune archived completions",
        "task-archive" => "Archive a successful current completion and its Markdown handoff",
        "task-outcome" => "Print and store the Markdown outcome of the active task from its records",
        "task-stats" => "Wall time per stage of one task from its timeline of task commands, with the tokens and agent-working time that client hooks recorded inside its time window; measurement, not evidence",
        "task-assess" => "List explicit decision and configured-evidence gaps",
        "task-plan" => "Bind acceptance criteria to current policy, baseline and source state",
        "task-open" => "Select a current ready task plan for this checkout; refuses to replace another open task without --replace",
        "task-verify" => "Run the active task's profiles; does not approve reviews",
        "task-brief" => {
            "Build a reviewer handoff from requirements and current records; --patch also writes the review patch"
        }
        "task-review" => "Record an actual reviewer's verdict; does not perform a review",
        "task-status" | "complete" => {
            "Evaluate current evidence and required review approvals; run no tests"
        }
        "review-pack" => "Prepare profile review material",
        "review-record" => "Record a profile review",
        "review-status" => "Check profile review freshness",
        "progress" => "Inspect or block on one named verification run",
        "job" => "List task-verification jobs; inspect, wait for or cancel a named one",
        "timings" => {
            "Summarize recorded stage and run timings; --steps lists the largest gaps between timestamped stage log lines (a gap is the time between a line and the next one; a long gap usually means the process was working silently: download, compile, link; it does not mean the line was slow)"
        }
        "prune" => "Preview, or with --apply remove, expired runs, jobs, iterations, edit-call and command folders of this checkout's runtime directory; referenced and unreadable entries are kept",
        "usage-report" => "Deduplicate observed transcript usage; not authoritative billing",
        "activity" => "Inspect operation receipts of this checkout and the shared store; not authenticated identity",
        "checkpoint" => "Snapshot working-tree contents without staging the user's index",
        "restore" => "List or restore declared backups/checkpoint contents",
        "hook" => "Translate one selected host event; not a standalone sandbox",
        "self-check" => "Check runner installation and hook observations; not project correctness",
        "compare" => "Measure explicitly supplied command pairs",
        "cost-report" => "Summarize supplied costs, retaining failed attempts",
        _ => "",
    }
}
/// What `--json` does for a command: `format` switches the stdout format, `no_op` is accepted
/// because stdout is already JSON (or the client protocol), `requires` needs the flags named in
/// `output.json_requires` and is rejected without them.
pub fn json_flag_effect(command: &str) -> &'static str {
    match command {
        "task-verify" => "requires",
        "help" | "verify" | "explain" | "progress" | "version" | "check" | "iterate" | "run"
        | "adapter" | "prune" => "format",
        _ => "no_op",
    }
}
/// What every failing command prints with `--json` instead of its result: read `error.message`
/// and follow `error.next_argv` when present; the command's own result keys are absent.
fn error_shape() -> Value {
    json!({"kind":"error","schema":"error","schema_argv":["schema","--name","error"],"keys":["success","error.code","error.message","exit_code"],"optional_keys":["error.reason","error.next_argv","error.job_id"]})
}
fn output(command: &str) -> Value {
    let (format,flag,meaning)=match command {
        "help"=>("text",Some("--json"),"Discovery succeeded; no verification was performed"),
        "verify"=>("text",Some("--json"),"Foreground exit 0 requires a passing profile; --detach only acknowledges launch"),
        "progress"=>("text",Some("--json"),"Exit 0 requires the named run to pass; timeout is not cancellation"),
        "explain"=>("text",Some("--json"),"Diagnostics were read; this does not change the run's verdict"),
        "task-history"=>("json",None,"Exit 0 means the history operation completed; archived outcomes are historical"),
        "task-archive"=>("json",None,"Exit 0 means the currently verified plan has an archive entry; for a task.json in the drafts folder --id must name the active task. The entry stores the approved documents, approvals, deviations, amendments, Red, attempts, breaking changes, reviews and the commit"),
        "task-stats"=>("json",None,"Exit 0 means the timeline of the draft, or of the newest archive entry of that id that holds one, was read and summed per stage; idle time is included and nothing is verified. usage and turns come from the measurement ledger of this checkout and are not available without rows inside the task's time window. Exit 2 means no timeline is recorded for the id"),
        "task-outcome"=>("text",None,"Exit 0 means the Markdown outcome was printed and stored in the task folder; it approves nothing. --json is accepted and changes nothing"),
        "task-assess"=>("json",None,"Exit 0 means assessment ran; inspect ready and gaps"),
        "task-plan"=>("json",None,"Exit 0 requires a ready plan; edits can make it stale"),
        "task-approve"=>("json",None,"Exit 0 means the approval was written to the task's approval record file (schema --name approval-records), never to task.json; it records the human's decision and approves nothing itself. Exit 2 means nothing was written"),
        "task-deviation"=>("text",Some("--json"),"Exit 0 means the stored reply of the deviation reviewer for the entry's current text was recorded (or was already); any verdict is recorded, and only an APPROVE of the current text lets an applied entry pass complete. Exit 2 means nothing was written"),
        "task-attempt"=>("text",Some("--json"),"Exit 0 means the approach, diagnosis or extension was recorded in the task's attempt record and attempts.md was rewritten, or --list printed the problems. Exit 1 is a refusal (the sequence does not accept the input now, the diagnosis reply is not valid, or the policy value repair_extensions refuses the extension) with the message on standard error; a missing diagnosis receipt exits 1 and records blocked. Exit 2 is a usage error"),
        "task-retro"=>("text",Some("--json"),"Exit 0 means the conclusion of one episode was stored in the task's retro record (an earlier conclusion of the same episode is replaced), or --list printed the episodes of the task. Exit 2 is a refusal (an unknown episode, a value outside its limit, a missing option or a task without a timeline) with the message on standard error; nothing is stored. Only the text of the conclusion is stored; write no log line and no personal data"),
        "task-red"=>("json",None,"Exit 0 means every planned test has a valid Red entry in the task's Red record, or its P5 row is cannot-fail-first, or is already-satisfied with a valid green entry; 1 lists the tests without one in problems; 2 means nothing was written (unknown planned test, missing or unmatched --case, run missing or not bound to the tree now, task.json not in a direct child folder of the drafts root, plan approval absent or not current). It judges only the class and the named case, not whether the failure is the right one"),
        "complete"|"task-status"=>("json",None,"Exit 0 requires complete=true and missing=[]; no tests or reviews are executed"),
        "status"=>("json",None,"Exit 0 requires fresh=true for the requested profile and environment"),
        "doctor"=>("json",None,"Exit 0 for profile inspection means prerequisites are ready, not that tests passed; --tools/--fix are repository recipe output"),
        "task-verify"=>("mixed",Some("--json"),"Foreground ends with JSON; --detach returns a job ID. Neither supplies independent review approval"),
        "version"=>("text",Some("--json"),"The installed runner was identified; this says nothing about source freshness (see source_hash)"),
        "check"=>("text",Some("--json"),"Exit 0 means the selected check passed; --json wraps the same verdict (status, exit_code, files, diagnostics, log paths) in one object"),
        "iterate"=>("text",Some("--json"),"Exit 0 means the focused loop passed; the result is never completion evidence (evidence_role never_completion)"),
        "run"=>("json",Some("--json"),"Exit 0 means the child exited 0 and supplies no verification coverage; --json selects the stable run envelope"),
        "hook"=>("client_protocol",None,"Hook decisions live in the client-protocol JSON fields, not exit 0 alone; --json is accepted and changes nothing"),
        "adapter"=>("subcommand_specific",Some("--json"),"capabilities/schema/plan/run/init return JSON; adapter help --json returns the command catalog; query the typed operation schema"),
        "review-pack"|"review-record"=>("json",None,"Exit 0 means the file was written; stdout is {written, run_id}, not an approval"),
        "review-status"=>("json",None,"Exit 0 means the stored profile review is APPROVED for the current fresh run (current_approval=true), 1 that it is not; it is not verification evidence and approves no task"),
        "compare"=>("json",None,"Exit 0 means every supplied case met its exit code and required strings (all_checks_passed=true), 1 that one did not; byte counts are not tokens and this is not verification evidence"),
        "cost-report"=>("json",None,"Exit 0 means the supplied cost rows were summarized per strategy; the verified flags are taken as given and this is not verification evidence"),
        "usage-report"=>("json",None,"Exit 0 means the supplied transcripts were read and their usage counters summed; it is not billing and not verification evidence"),
        "prune"=>("text",Some("--json"),"Exit 0 means the runtime folders were read and the listed entries would be removed (removed with --apply); kept_because_referenced names what stays; it is not verification evidence"),
        "timings"=>("json",None,"Exit 0 means the recorded run timings were read (text with --steps unless --json); use wall_seconds for elapsed time; it is not verification evidence"),
        _=>("json",None,"Inspect both process status and semantic result fields"),
    };
    let mut out = json!({"default_format":format,"json_flag":flag,"json_flag_effect":json_flag_effect(command),"stdout":"declared result format","stderr":"diagnostics and notices; never parse as the result","success_meaning":meaning,"error_exit":2,"error_shape":error_shape(),"json_requires":if command=="task-verify"{json!(["--detach"])}else{json!([])},"variants":if matches!(command,"verify"|"task-verify"){json!([{"when":["--detach","--json"],"format":"json_launch_ack","success":"launch acknowledged only","next":"follow next_argv and inspect the final payload"}])}else if command=="job"{json!([{"when":["list"],"format":"json","schema":"job-list","schema_argv":["schema","--name","job-list"],"success":"inspection only; exit 0"}])}else{json!([])}});
    out["schema"] = schema_name(command).map_or(Value::Null, |name| json!(name));
    out["schema_argv"] =
        schema_name(command).map_or(Value::Null, |name| json!(["schema", "--name", name]));
    if let Some(fields) = fields(command) {
        out["fields"] = fields;
    }
    out
}
/// Every name `schema --name` resolves; the contract test checks the runtime bundle against it.
pub const SCHEMA_NAMES: [&str; 32] = [
    "repository",
    "request",
    "assessment",
    "task",
    "plan",
    "review",
    "evidence",
    "completion",
    "discovery",
    "repository-tool",
    "status",
    "progress",
    "job",
    "explain",
    "timings",
    "activity",
    "self-check",
    "doctor",
    "task-brief",
    "task-approve",
    "task-red",
    "profiles",
    "task-policy",
    "error",
    "job-list",
    "bootstrap",
    "approval-records",
    "task-deviation",
    "task-attempt",
    "prune",
    "task-stats",
    "task-retro",
];
/// Name of the `schema --name` document that describes a command's JSON result, when one exists.
/// `inspect` is described for its tasks section; other sections are not covered by a schema.
pub fn schema_name(command: &str) -> Option<&'static str> {
    Some(match command {
        "plan" => "profiles",
        "inspect" => "task-policy",
        "status" => "status",
        "progress" => "progress",
        "explain" => "explain",
        "doctor" => "doctor",
        "self-check" => "self-check",
        "timings" => "timings",
        "prune" => "prune",
        "activity" => "activity",
        "job" => "job",
        "task-assess" => "assessment",
        "task-plan" => "plan",
        "task-status" | "complete" => "completion",
        "task-brief" => "task-brief",
        "task-approve" => "task-approve",
        "task-red" => "task-red",
        "task-deviation" => "task-deviation",
        "task-attempt" => "task-attempt",
        "task-stats" => "task-stats",
        "task-retro" => "task-retro",
        _ => return None,
    })
}
/// Key, type and one-line meaning of the fields an agent reads most. The `schema` has the rest.
fn fields(command: &str) -> Option<Value> {
    let rows: &[(&str, &str, &str)] = match command {
        "plan" => &[
            ("profiles", "object", "Profiles by name; the summary view has description, coverage, run_mode, stage_count, iterable, details_argv"),
            ("profiles.NAME.coverage", "array<string>", "Evidence labels the profile supplies; task coverage requirements are checked against them"),
            ("profiles.NAME.run_mode", "string|null", "foreground or detach advice; null when the policy sets none"),
            ("task_kinds", "array<string>", "Task kinds the policy defines"),
            ("completion_profile", "string", "Profile task completion requires"),
            ("intents", "array<string>", "Intents that recommend rules recognize"),
        ],
        "inspect" => &[
            ("task_types", "object", "Task kinds with required_decisions, fixed_decisions, required_coverage and required_reviews (section tasks)"),
            ("coverage_suppliers", "object", "Coverage label mapped to the profiles that supply it (section tasks)"),
            ("unsupplied_labels", "array<string>", "Required labels no profile supplies; a policy error (section tasks)"),
            ("completion_profile", "string", "Profile task completion requires (section tasks)"),
        ],
        "status" => &[
            ("fresh", "boolean", "A passing record matches current sources, policy and tools; exit 0 only then"),
            ("profile", "string", "Profile that was checked"),
            ("matched_run", "string|null", "Run that matched, or null"),
            ("last_run", "string|null", "Most recently finished run of any profile, or null"),
            ("profile_last_run", "object|null", "Newest finished run of this profile, any verdict: run_id and status; null when none"),
        ],
        "progress" => &[
            ("status", "string", "running, or the final verdict of the run"),
            ("run_id", "string", "Run the snapshot describes"),
            ("finished_stages", "integer", "Stages with a result; not a test count"),
            ("total_stages", "integer", "Stages selected for the profile"),
            ("stages", "array<object>", "Per-stage id and status"),
            ("orphaned", "boolean", "Present and true when the owner process died mid-run"),
            ("timed_out", "boolean", "Present and true when a wait timed out; the run keeps going"),
        ],
        "explain" => &[
            ("status", "string", "Recorded verdict of the run"),
            ("stages", "array<object>", "Selected stages: id, status, exit_code, diagnostics, logs"),
            ("stages[].diagnostics", "array<string>", "Parsed failure excerpts; read these before the log"),
            ("stages[].logs[].lines", "array<string>", "Bounded log excerpt; more says whether lines remain"),
            ("stages[].logs[].total_lines", "integer", "Lines in the whole log; with offset and limit it locates the excerpt"),
            ("stages[].logs[].tail", "boolean", "True when the excerpt is the last lines (--tail N) rather than from --offset"),
            ("stale_binary", "boolean", "True when the run used a binary older than the sources"),
        ],
        "doctor" => &[
            ("ready", "boolean", "Every listed prerequisite is present; not a test result"),
            ("checks", "object", "Prerequisite mapped to true when satisfied"),
            ("resolved", "object", "Details of resolved tools and selected operations"),
        ],
        "self-check" => &[
            ("ready", "boolean", "Installation, Git baseline, required hooks and project permission rules look usable, and local settings hold no broad allow rule"),
            ("hooks", "object", "Per host event: configured and observed"),
            ("repair_extensions", "string|integer", "Policy value in force for task-attempt --extend: ask, never, or the most extensions per item"),
            ("profiles", "array<string>", "Configured profile names"),
        ],
        "timings" => &[
            ("runs", "array<object>", "Newest first: run_id, profile, status, wall_seconds, stage_seconds_sum, stages"),
            ("runs[].wall_seconds", "number|null", "Elapsed time; stage_seconds_sum is not elapsed time"),
            ("steps", "object", "With --steps --json: run_id, top, stages[] of stage, timestamps, first, last, span_seconds, gaps[] of gap_seconds, stage, stream, after"),
        ],
        "activity" => &[
            ("events", "array<object>", "Receipts oldest first: store, time_unix_ms, pid, operation, status"),
            ("events[].store", "string", "local (this checkout) or shared (all worktrees of the repository)"),
            ("events[].decision", "string", "hook-decision receipts only: deny"),
            ("events[].rule", "string", "hook-decision receipts only: the guard rule that fired"),
        ],
        "task-assess" => &[
            ("ready", "boolean", "No decision, coverage or scope gaps"),
            ("stage", "string", "First approval stage missing or stale, in order intent, spec, plan; ready when all three are current (the ready boolean still reports remaining gaps)"),
            ("next_artifact", "string|null", "intent.md, spec.md or plan.md for that stage; task.json when stage is ready and gaps remain; else null. Write one artifact, ask the user questions, stop for approval"),
            ("next", "string", "One-line instruction for the next step"),
            ("gaps", "array<string>", "Unmet requirements: missing approvals, placeholders not replaced, plan.md (required whenever a task is assessed) Edit paths, P4/P5 test mappings and P4/P6 review steps per requirement ID, spec.md IDs and outcomes, red baseline rows, coverage (gaps name the supplying profiles). Fix each named item, then rerun. A task.json requirement that carries the removed keys tests, verification or exception_reason exits 2 with the moves to plan.md"),
            ("available_coverage", "array<string>", "Labels the task's profiles supply"),
            ("unverified_static", "array<object>", "Planned CTest names (plan.md P5 Red tests, matched by exact equality with junit testcase names) that are not a literal in tests/ CMake files (requirement, test, note). Not a gap: generated or configure-dependent names are authoritatively checked by the junit match in complete; correct a name only if it is a typo, in plan.md"),
            ("transition", "object", "Resume state, derived: phase (archived, blocked, intent, spec, plan, red, implementation, frozen, verified, reviewed, accepted), next_action, freeze (none, stale, current), requirements (id, red, production_edits_allowed), deviations (entry, status, verdict, current), amendments, repair (loop, item, state), missing (the gaps)"),
        ],
        "task-status" | "complete" => &[
            ("complete", "boolean", "Evidence and reviews satisfy the plan; exit 0 only then"),
            ("missing", "array<string>", "Unmet conditions, including review patch mismatches and 'changed outside plan edit paths: PATH' (move the change into the plan's Edit paths with a re-approved plan, or revert it)"),
            ("requirements", "array<object>", "Per requirement: verified, planned tests (plan.md P5 Red tests, exact CTest name) and its artifacts"),
            ("reviews", "array<object>", "Per review scope: status, run_id, provenance"),
        ],
        "task-brief" => &[
            ("requirements", "array<object>", "Task requirements with verification, tests and exception_reason derived from plan.md, not read from task.json"),
            ("runs", "array<object>", "Per task profile: run_id, status, evidence, or missing"),
            ("amendments", "array<object>", "Per active amendment (task-deviation --apply): entry, revision, added_paths, test_changes and the verdict of the applied revision"),
            ("deviations", "array<object>", "Per deviations.md entry: class, status, newest revision and its hash, verdict, and whether the verdict covers the current text; rejected and abandoned entries are history; unclassified for a file without D-n blocks"),
            ("unfiltered_runs_before_freeze", "object", "Per profile: runs on the task baseline without a tests filter that finished before task-open (start of the run id plus wall_seconds of timing.json; the start alone without that file); failed runs count. Information only, never a gap"),
            ("changed", "array<string>", "Paths changed since the baseline"),
            ("abi_comparison", "object|null", "The ABI record's comparison: status COMPARED, or NOT-COMPARED with the reason; null without a record"),
            ("review_scopes", "array<object>", "Required scopes with the task-review command for each"),
            ("patch", "object", "Only with --patch: written files, sha256, bytes, source_fingerprint"),
            ("approved_artifacts", "array<object>", "Per recorded approval stage (intent, spec, plan) plus plan.md and deviations.md when they exist: path, recorded_digest, current_digest, matches. Give reviewers the paths to read; nothing is inlined. matches=false means the file changed after approval: stop and get it approved again"),
            ("gaps", "array<string>", "Everything a reviewer must treat as unresolved: changed approved files, assessment gaps, changed paths outside the plan's Edit paths. Resolve each before review; empty means none known"),
            ("edit_paths", "array<string>|null", "Paths and DIR/ prefixes the plan allows changing; null when no plan.md applies. A changed path outside them is a gap"),
            ("tests_changed_since_red", "array<string>", "Test files named in the task's Red record whose Git blob now differs from the one recorded with Red; empty without a record"),
            ("coverage", "array<object>", "Per requirement a fresh coverage report names: id, result (covered by test, reason not covered, unavailable), uncovered file:line list, reason for unavailable; empty without a coverage run"),
        ],
        "task-red" => &[
            ("entries", "array<object>", "One per planned test: requirement, test, class (red, build-red, green, skipped, not-run), failing_case, failure, run, production, valid, invalid_reason. not-run entries are not stored"),
            ("problems", "array<string>", "One line per planned test without a valid stored entry; empty means exit 0"),
            ("notes", "array<string>", "One line per planned test whose P5 row is cannot-fail-first: no Red entry is written for it; always present, empty without such a row"),
        ],
        "task-approve" => &[
            ("stage", "string", "The stage that was recorded: intent, spec or plan"),
            ("path", "string", "Document that was hashed, relative to the drafts root (ID/STAGE.md); edit it after approval and the approval goes stale"),
            ("digest", "string", "Git blob digest recorded for the document; assessment re-computes it on every plan"),
            ("prerequisites", "array<string>", "Digests of the earlier approved stages, in order; re-approving an earlier stage stales this record"),
            ("authority", "string", "Who decided: engineer"),
            ("provenance", "string", "How the approval is known: caller-attested or host-approved"),
            ("selection_digest", "string", "Plan stage only: SHA-256 of the canonical verification selection, stored in the plan approval; a later change to it makes the plan approval stale"),
            ("selection", "object", "Plan stage only: the canonical verification selection that plan approval binds (profiles, evidence labels, coverage paths and mode, declared breaking changes)"),
            ("decision_recorded", "boolean", "Always true on exit 0: the decision text and approver_ref are stored in task.json. On exit 2 nothing was stored; fix the named input and rerun"),
        ],
        "task-plan" => &[
            ("plan_hash", "string", "Hash of this plan; reviews and task jobs bind to it. Schema plan is the task plan document, not the plan command (schema profiles)"),
            ("assessment.ready", "boolean", "Exit 0 only when true; the top-level object has no ready key (task-assess has one)"),
            ("assessment.gaps", "array<string>", "Unmet decisions and coverage requirements"),
            ("requirements", "array<object>", "Task requirements with verification (tested or reviewed_only), tests (CTest names in row order) and exception_reason derived from plan.md P4/P5 test mappings and P4/P6 review steps; bound by plan_hash"),
            ("assessment.unverified_static", "array<object>", "Planned tests not found as literals in tests/ CMake files; informational, completion junit match decides"),
            ("documents", "object", "Digests of task.json, plan.md and the approval records when the plan was written; task-open refuses with 'plan stale: FILE changed' when one differs. Rerun task-plan after editing any of them"),
            ("edit_paths", "array<string>|null", "Edit paths parsed from plan.md; task-brief and complete flag changed paths outside them. Null when no plan.md applies"),
            ("profiles", "array<string>", "Profiles the task runs"),
            ("review_scopes", "array<string>", "Review scopes the task requires"),
        ],
        "task-open" => &[
            ("active", "boolean", "True when the task is now the active task of this checkout. Another task that is still active here is replaced only with --replace"),
            ("task", "string", "Absolute path of the task contract"),
            ("reviews", "array<string>", "Review file path per required scope"),
        ],
        "task-verify" => &[
            ("job_id", "string", "Launch acknowledgement (--detach --json): job to follow with job wait"),
            ("next_argv", "array<string>", "Launch acknowledgement: the command that waits for the job"),
            ("verification_complete", "boolean", "Launch acknowledgement: always false; the launch verified nothing"),
            ("all_passed", "boolean", "Final payload (foreground stdout or the job's stdout.log): every profile passed"),
            ("profiles", "array<object>", "Final payload: profile, exit_code, run_id, fresh_run_id, reused, next_argv for a failed row"),
            ("profiles[].run_id", "string|null", "Run that executed the profile, failed ones included; explain it with explain RUN --json"),
        ],
        "job" => &[
            ("status", "string", "running, passed, failed, cancelled or orphaned; job status and wait exit 0 only for passed"),
            ("profiles", "array<object>", "Per profile: profile, exit_code, run_id, fresh_run_id, reused, next_argv for a failed row"),
            ("profiles[].run_id", "string|null", "Run that executed the profile, failed ones included"),
            ("wait_timed_out", "boolean", "Present after job wait when the wait timed out; the worker keeps running"),
            ("error", "string|null", "Why the worker stopped without a verdict"),
            ("jobs", "array<object>", "job list only: newest first, with job_id, status, active, profiles, next_argv"),
            ("active_job_id", "string|null", "job list only: the running job, or null"),
        ],
        "task-init" => &[
            ("created", "string", "Path of the new task.json"),
            ("task_dir", "string", "Absolute task folder; write intent.md, spec.md and plan.md beside task.json"),
            ("drafts_dir", "string", "Absolute drafts root that holds every task folder"),
            ("preexisting", "object", "Path to blob hash of files kept out of scope by --preexisting carry; empty otherwise"),
            ("assessment", "object", "Assessment of the scaffold; placeholders are gaps"),
            ("checkpoint", "object", "Working-tree snapshot with dirty_protected_files to hand to every worker"),
            ("next", "array<string>", "Ordered follow-up steps"),
        ],
        "task-review" => &[
            ("written", "string", "Review file that was written"),
            ("scope", "string", "Review scope that was recorded"),
            ("status", "string", "APPROVED or REVISE, as supplied"),
            ("run_id", "string", "Verification run the review binds to"),
            ("provenance", "object", "Role receipt check for the scope"),
        ],
        "review-pack" | "review-record" => &[
            ("written", "string", "File that was written"),
            ("run_id", "string", "Fresh verification run the file belongs to"),
        ],
        "review-status" => &[
            ("current_approval", "boolean", "The review is APPROVED for the fresh run; exit 0 only then"),
            ("review", "object", "The stored review"),
        ],
        "recommend" => &[
            ("recommendations", "array<object>", "Profiles recommended for the changed paths, with reasons"),
            ("recommendations[].profile", "string", "Profile to run"),
            ("base_commit", "string", "Baseline the changed paths were measured against"),
            ("changed_path_count", "integer", "Number of changed paths considered"),
            ("limitations", "array<string>", "What the recommendation cannot know"),
        ],
        "verify" => &[
            ("run_id", "string", "Run that was recorded (--json foreground), or the run started (--detach --json)"),
            ("status", "string", "Verdict of the profile run: passed, failed, stale or cancelled"),
            ("stages", "array<object>", "Foreground --json: per-stage id, status, exit_code, diagnostics"),
            ("next_argv", "array<string>", "--detach --json: the command that waits for the run"),
        ],
        "iterate" => &[
            ("status", "string", "passed or failed for the focused loop"),
            ("exit_code", "integer", "Exit code of the loop"),
            ("tests", "object", "selected, passed, failed and skipped counts, or nulls when no report"),
            ("evidence_role", "string", "Always never_completion"),
            ("logs", "object", "stdout and stderr log paths"),
        ],
        "check" => &[
            ("status", "string", "passed or failed for the selected check"),
            ("exit_code", "integer", "Exit code of the check"),
            ("files", "array<string>", "Files the check reported on"),
            ("diagnostics", "array<object>", "file, line and message of each finding"),
            ("logs", "object", "stdout and stderr log paths"),
        ],
        "run" => &[
            ("status", "string", "passed or failed"),
            ("exit_code", "integer", "Exit code of the child"),
            ("stdout_log", "string", "Path of the captured stdout"),
            ("stderr_log", "string", "Path of the captured stderr"),
            ("diagnostics", "array<string>", "Parsed failure excerpts"),
        ],
        "paths" => &[
            ("runtime", "string", "Checkout-private runtime directory"),
            ("output", "string", "Output folder in the runtime directory, created if missing; the only place there a shell command may write, such as a redirect of harness output"),
            ("drafts", "string", "Checkout-local editable task directory"),
            ("shared", "string", "Worktree-shared evidence directory"),
        ],
        "task-history" => &[
            ("entries", "array<object>", "Newest first; includes the summary and archived verdict only with --entry"),
            ("entries[].entry", "string", "Archive entry ID accepted by --entry"),
            ("entries[].task_id", "string", "Ticket or local task identifier at archival time"),
            ("entries[].completed_at_ms", "integer", "Archive time in Unix milliseconds"),
            ("preview", "boolean", "True for a prune preview without --apply"),
            ("candidates", "array<object>", "Entries older than the newest keep count"),
            ("removed", "array<string>", "Archive IDs removed with --apply"),
        ],
        "task-stats" => &[
            ("archived", "boolean", "True when the timeline was read from an archive entry"),
            ("wall_seconds", "number", "Seconds from the first task command to the last, or to the archive time; idle time is included"),
            ("stages[].stage", "string", "intent, spec, plan, red, deviation, repair, implementation, verification or handoff; only stages with an interval"),
            ("stages[].wall_seconds", "number", "Seconds before the commands of this stage, each counted from the command before it"),
            ("stages[].failed", "integer", "Commands of this stage that exited nonzero"),
            ("events", "array<object>", "One row per task command: time_unix_ms, event, result, detail, session, client"),
            ("turns.available", "boolean", "False with a reason when no turn event of a client hook lies inside the task's time window"),
            ("turns.by_stage[]", "object", "stage, agent_seconds (turns inside the stage's intervals), tool_seconds (the tool calls with a duration inside the agent time, or null) and waiting_seconds (the rest); in-progress is the time after the last command of a task that is not archived"),
            ("turns.tool_seconds", "number|null", "Tool time inside the agent time of the sessions that ran the task's commands; null when no tool row has a duration. It includes any wait for approval"),
            ("episodes[]", "object", "id (KIND:SUBJECT:STARTED_AT_MS), kind (command, deviation, verify, repair, review, denial, tool-error), event, state, failures, reasons (fixed identifiers), times, tokens and agent_seconds of the window"),
            ("episode_notes", "array<string>", "Episode kinds whose data is not recorded or could not be read; only when there are such kinds"),
            ("retro", "array<object>|null", "Archived task only: the conclusions that task-retro stored, one per episode"),
            ("usage.available", "boolean", "False with a reason when no usage row lies inside the task's time window; never an estimate"),
            ("usage.totals", "object", "input_tokens, output_tokens, cache_read_input_tokens, cache_creation_input_tokens; the same four in by_stage[], by_agent[] and by_model[]"),
            ("usage.coverage", "object", "clients and number of sessions that the rows come from, and whether subagent rows are among them"),
            ("overlapping_tasks", "array<string>", "Other tasks whose time window intersects this one; rows inside both windows count for both"),
        ],
        "task-archive" => &[
            ("entry", "string", "Archive entry ID derived from task ID and plan hash"),
            ("created", "boolean", "True when this invocation created the entry"),
        ],
        "help" => &[
            ("commands", "array<object>", "Catalog: id, summary, default_format, json_flag_effect, schema"),
            ("commands[].id", "string", "Command identifier to pass to help --json --command"),
            ("shared_checks", "array<string>", "Catalog only: the shared maintenance checks `check ACTION` accepts in every repository (rustfmt, markdown, index, junit, config); repository checks come from capabilities --repository"),
            ("detail_argv_template", "array<string>", "Command that describes one command; with --command the object is that command's detail"),
            ("output", "object", "Detail only: default_format, schema, schema_argv, fields, variants and error_shape"),
        ],
        "version" => &[
            ("runner_version", "string", "Version of the installed runner"),
            ("source_hash", "string", "Hash of the sources the runner was built from"),
        ],
        "schema" => &[
            ("name", "string", "Schema that was selected"),
            ("schema", "object", "The JSON Schema document; keys are under schema.properties"),
        ],
        "capabilities" | "adapter" => &[
            ("operations", "object", "Typed operations by language (capabilities)"),
            ("workflow_commands", "array<string>", "Commands of the shared workflow"),
            ("repository_adapter", "object", "Repository check utility, when installed"),
        ],
        "checkpoint" => &[
            ("ref", "string", "Git ref that holds the snapshot; an existing name is refused, never overwritten"),
            ("commit", "string", "Snapshot commit"),
            ("dirty_protected_files", "array<string>", "Protected files with uncommitted work that Git cannot restore; hand them to every worker and change them only with small Edit calls. --dirty returns only this field and writes no ref"),
            ("restore", "string", "Command that restores one file from this snapshot"),
            ("checkpoints", "array<string>", "--list only: existing checkpoint refs"),
        ],
        "restore" => &[
            ("backups", "array<object>", "--list: id, time_unix_ms, lines and bytes of each backup, oldest first"),
            ("restored", "string", "--apply: the file that was restored"),
        ],
        "usage-report" => &[
            ("observed_message_steps", "integer", "Messages with usage in the supplied transcripts"),
            ("usage", "object", "Summed token counters; not authoritative billing"),
        ],
        "compare" => &[
            ("all_checks_passed", "boolean", "Every supplied case passed its explicit checks"),
            ("cases", "array<object>", "Per case: id, checks_passed, byte_reduction_percent, measurements"),
        ],
        "cost-report" => &[
            ("strategies", "array<object>", "Per strategy: total_cost_usd, verified_tasks, cost_per_verified_task_usd"),
        ],
        _ => return None,
    };
    Some(json!(rows
        .iter()
        .map(|(key, kind, meaning)| json!({"key":key,"type":kind,"meaning":meaning}))
        .collect::<Vec<_>>()))
}
fn side_effects(command: &str) -> Vec<&'static str> {
    match command {
        "verify" | "task-verify" | "iterate" | "run" | "check" => {
            vec!["executes_tools", "writes_logs_or_evidence"]
        }
        "task-init" | "checkpoint" => vec!["writes_local_state", "writes_checkpoint_ref"],
        "task-approve" | "task-red" | "task-deviation" | "task-attempt" | "task-retro" => {
            vec!["writes_local_state"]
        }
        "task-plan" | "task-open" | "task-review" | "review-pack" | "review-record" => {
            vec!["writes_local_state"]
        }
        // Plain task-brief writes nothing; --patch writes changes.diff and changes.json.
        "task-brief" => vec!["reads_metadata_or_records", "writes_local_state"],
        "restore" => vec!["may_replace_files"],
        "job" => vec!["list/status/wait read job state; cancel requests worker cancellation"],
        "doctor" => vec![
            "profile_checks_prerequisites",
            "fix_requires_explicit_repository_recipe",
        ],
        "adapter" => vec!["depends_on_subcommand; plan is dry; run executes; init writes_policy"],
        "hook" => vec!["host_event_dependent"],
        "compare" => vec!["executes_supplied_commands"],
        "prune" => vec!["removes_runtime_entries_with_apply"],
        _ => vec!["reads_metadata_or_records"],
    }
}
fn value_type(name: &str, command: &str) -> Value {
    match name {
        "--jobs" => {
            json!({"type":"integer","minimum":1,"maximum":64,"note":"Default: machine cores, at most 8."})
        }
        "--tail" => {
            json!({"type":"integer","minimum":1,"maximum":500,"note":"Last N lines of each selected stage log; mutually exclusive with --offset."})
        }
        "--timeout" | "--offset" | "--limit" => {
            json!({"type":"integer","note":"Bounds/defaults are operation-specific; inspect runtime errors."})
        }
        "--top" => {
            json!({"type":"integer","minimum":1,"maximum":200,"default":10,"note":"Largest gaps per stage; requires --steps."})
        }
        "--run" if command == "timings" => {
            json!({"type":"string","note":"Run ID for --steps; default is the latest finished run."})
        }
        "--tests" => json!({"type":"regex","note":"Focused feedback is not final evidence."}),
        "--profile" => json!({"type":"string","choices_argv":["plan","--all","--summary"]}),
        "--kind" => {
            json!({"type":"string","choices_argv":["inspect","--section","tasks","--json"]})
        }
        "--scope" => json!({"type":"string","choices_argv":["task-brief"]}),
        "--preexisting" => {
            json!({"type":"string","enum":["adopt","carry"],"note":"Only when the tree already holds uncommitted changes. adopt makes them task changes; carry keeps them out of scope while their bytes stay as recorded and requires the HEAD baseline."})
        }
        "--stage" if command == "task-approve" => {
            json!({"type":"string","enum":["intent","spec","plan"],"note":"Earlier stages must already be recorded and current."})
        }
        "--case" if command == "task-red" => {
            json!({"type":"string","note":"TEST=TEXT: for one planned test, a string the run's logs contain (the failing case, or the missing symbol of a build failure). Repeat per test; required for a red or build-red test."})
        }
        "--entry" if command == "task-deviation" => {
            json!({"type":"string","note":"Entry id D-n of the active task's deviations.md; the newest ## D-n rK block is judged."})
        }
        "--apply" if command == "task-deviation" => {
            json!({"type":"flag","note":"Apply the class 3d entry as an amendment: adds its edit paths and P5 renames after the CLI checks the limits. Run task-plan and task-open again after it."})
        }
        "--replace" if command == "task-open" => {
            json!({"type":"flag","note":"Replace another unarchived task that is active in this checkout; without it task-open refuses."})
        }
        "--revoke" if command == "task-deviation" => {
            json!({"type":"flag","note":"Remove the entry's amendment; its paths are out of scope again."})
        }
        "--reviewer-report" if command == "task-deviation" => {
            json!({"type":"string","note":"Agent id of one harness-deviation-reviewer receipt; without it the newest receipt whose reply names the entry and its current hash is used."})
        }
        "--loop" if command == "task-attempt" => {
            json!({"type":"string","enum":["requirement","verification","review"]})
        }
        "--item" if command == "task-attempt" => {
            json!({"type":"string","note":"Requirement id, profile/stage of a verification problem, or the finding id of a review problem."})
        }
        "--result" if command == "task-attempt" => {
            json!({"type":"string","enum":["failed","passed"],"note":"failed needs --hypothesis and --change; passed needs a passed verification run of the present tree that started after the last failure. Expected Red, a stale freeze, a missing tool or a blocked stage, an interrupted job, waiting, an evidence request and reruns of an intermittent failure are not approaches."})
        }
        "--diagnosis" if command == "task-attempt" => {
            json!({"type":"flag","note":"Record the stored reply of repair-diagnostician (one fenced json block) after two failed approaches."})
        }
        "--extend" if command == "task-attempt" => {
            json!({"type":"flag","note":"Engineer decision only: returns a blocked problem to its final attempt. Needs --decision. Subject to the policy value repair_extensions: never or 0 refuses it, a number N refuses it after N extensions of the item; a refusal exits 1 and means stop repairing the item and report BLOCKED."})
        }
        "--list" if command == "task-attempt" => {
            json!({"type":"flag","note":"Print every stored problem of the task."})
        }
        "--reviewer-report" if command == "task-attempt" => {
            json!({"type":"string","note":"Agent id of one repair-diagnostician receipt; without it the newest receipt since the second failed approach is used."})
        }
        "--list" if command == "task-retro" => {
            json!({"type":"flag","note":"Print the id, kind, event and state of every episode of the task, and whether it has a conclusion; stores nothing."})
        }
        "--episode" if command == "task-retro" => {
            json!({"type":"string","note":"Id of one episode of the task, as --list prints it (KIND:SUBJECT:STARTED_AT_MS). An unknown id is refused."})
        }
        "--failed" if command == "task-retro" => {
            json!({"type":"string","note":"What failed: 1 to 400 characters on one line, without a control character. Write no log line and no personal data."})
        }
        "--should-have-been" if command == "task-retro" => {
            json!({"type":"string","note":"What should have been done: 1 to 400 characters on one line, without a control character."})
        }
        "--category" if command == "task-retro" => {
            json!({"type":"string","enum":["stale-binary","test-run-setup","test-defect","agent-deviation","enforcement-gap","cli-gap","wrong-instruction","missing-instruction","unclear-instruction"]})
        }
        "--target" if command == "task-retro" => {
            json!({"type":"string","note":"none (default) or `PATH § HEADING`: a path of letters, digits, '.', '_', '-' and '/', then the heading of 1 to 120 characters."})
        }
        "--change-class" if command == "task-retro" => {
            json!({"type":"string","enum":["none","applied","weakening"],"note":"none (default); applied or weakening need --change-file and --replay. A weakening change waits for the engineer."})
        }
        "--change-file" if command == "task-retro" => {
            json!({"type":"string","note":"Path of the file the policy change touches; with --change-class applied or weakening."})
        }
        "--replay" if command == "task-retro" => {
            json!({"type":"string","note":"How to replay the failure against the change: 1 to 400 characters on one line; with --change-class applied or weakening."})
        }
        "--run" if command == "task-red" => {
            json!({"type":"string","note":"A focused verify run ID or an iterate report path; the run must carry tree_before and tree_after equal to the tree now."})
        }
        "--expected-digest" if command == "task-approve" => {
            json!({"type":"string","note":"Git blob digest of the reviewed preview. Rejects a different document before changing approval or downstream records."})
        }
        "--split" => {
            json!({"type":"string","enum":["top-level"],"note":"Requires --patch; adds one patch per top-level directory."})
        }
        "--status" if command == "task-review" => {
            json!({"type":"string","enum":["APPROVED","REVISE"]})
        }
        "--section" => json!({"type":"string","enum":["profiles","tasks","reviews","tools"]}),
        "--command" => {
            json!({"type":"string","choices_argv":["help","--json"],"also_accepts":["check ACTION","adapter SUBCOMMAND"]})
        }
        "--name" if command == "schema" => {
            json!({"type":"string","enum":SCHEMA_NAMES})
        }
        _ => json!({"type":"string"}),
    }
}
pub fn command(command: &str) -> Result<Value> {
    if let Some(action) = command.strip_prefix("check ") {
        if let Some(repo) = extensions::repository() {
            if let Some(row) = repo.capabilities()["commands"]
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"] == command))
                .cloned()
            {
                let mut row = row;
                row["schema_version"] = json!(1);
                row["kind"] = json!("command");
                row["output"] = output("check");
                row["side_effects"] = json!(["executes_repository_check"]);
                return Ok(row);
            }
        }
        if action == "config" {
            return Ok(
                json!({"schema_version":1,"kind":"command","id":"check config","argv":["check","config"],"scope":"shared","options":[{"name":"--json","takes_value":false}],"output":{"default_format":"text","json_flag":"--json","json_flag_effect":"format","success_meaning":"Selected policy, include fragments, expanded stages and dependency graph are valid; no verification stages ran."},"exit_codes":{"0":"valid configuration","1":"schema or semantic validation failed","2":"invalid invocation, malformed JSON or unreadable inputs"},"side_effects":["reads_policy"]}),
            );
        }
        if matches!(action, "rustfmt" | "markdown" | "index" | "junit") {
            return Ok(
                json!({"schema_version":1,"kind":"command","id":command,"argv":["check",action],"scope":"shared","options":checks::maintenance_options(action).unwrap().iter().map(|name|json!({"name":name,"takes_value":*name!="--write","required":*name=="--file"&&action=="markdown","repeatable":*name=="--file"})).collect::<Vec<_>>(),"positionals":if action=="junit"{json!([{"name":"report","required":true}])}else{json!([])},"output":output("check"),"note":"Use check rustfmt --manifest-path FILE [--write], check markdown --file FILE [--write], check index, or check junit REPORT.xml. These checks are shared maintenance operations."}),
            );
        }
        return Err(format!(
            "unknown or unavailable check {action}; use capabilities --repository"
        )
        .into());
    }
    if let Some(sub) = command.strip_prefix("adapter ") {
        return extensions::services()?
            .languages
            .describe(sub)
            .ok_or_else(|| "unknown adapter subcommand".into());
    }

    if extensions::passthrough(command) {
        return Ok(
            json!({"schema_version":1,"kind":"command","id":command,"argv":[command],"scope":"repository","summary":PASSTHROUGH_SUMMARY,"options":[],"delegated_options":true,"output":{"default_format":"text","schema":null,"success_meaning":"Exit 0 is the repository operation's own verdict; arguments and output belong to the repository executable."},"side_effects":["executes_repository_operation"],"note":"Arguments are forwarded verbatim; read the repository documentation for this operation."}),
        );
    }
    if !COMMANDS.contains(&command) {
        return Err(format!("unknown discovery command {command}").into());
    }
    let (values, flags) = cli::argument_spec(command);
    let required: &[&str] = match command {
        "task-init" => &["--kind"],
        "task-approve" => &["--input", "--stage", "--approver-ref", "--decision"],
        "task-red" => &["--input", "--run"],
        "task-deviation" => &["--entry"],
        "task-attempt" => &["--input"],
        "task-retro" => &["--id"],
        "task-archive" => &["--id", "--summary"],
        "task-outcome" | "task-stats" => &["--id"],
        "task-assess" => &["--input"],
        "task-plan" => &["--input", "--output"],
        "task-open" => &["--input", "--plan", "--reviews-dir"],
        "task-status" => &["--input", "--plan"],
        "task-review" => &["--scope", "--status"],
        "iterate" => &["--profile", "--target", "--tests"],
        "compare" | "cost-report" | "review-record" => &["--input"],
        _ => &[],
    };
    let options:Vec<Value>=values.iter().map(|name|json!({"name":name,"takes_value":true,"value":value_type(name,command),"required":required.contains(name),"repeatable":matches!(*name,"--review"|"--intent"|"--input")&&matches!(command,"task-status"|"recommend"|"usage-report")}))
        .chain(flags.iter().map(|name|{
            let mut flag=json!({"name":name,"takes_value":false,"required":false,"repeatable":false,"available":*name!="--detach"||cfg!(unix)});
            // A flag whose entry in `value_type` is a `flag` carries its note.
            let declared=value_type(name,command);
            if declared["type"]=="flag" { if let Some(note)=declared.get("note") { flag["note"]=note.clone(); } }
            flag
        })).collect();
    let positionals = match command {
        "explain" => json!([{"name":"run_id","required":true}]),
        "progress" => json!([{"name":"run_id","required":false}]),
        "job" => {
            json!([{"name":"action","enum":["status","wait","cancel","list"],"required":true},{"name":"job_id","required":true,"required_unless_action":["list"]}])
        }
        "restore" => json!([{"name":"file","required":true}]),
        "run" => {
            json!([{"name":"executable_and_args","after":"--","required":true,"variadic":true}])
        }
        "hook" => json!([{"name":"event","required":true}]),
        _ => json!([]),
    };
    let examples = match command {
        "verify" => json!([["verify", "--profile", "PROFILE"]]),
        "task-assess" => json!([["task-assess", "--input", "TASK.json"]]),
        "schema" => json!([["schema", "--name", "task"]]),
        "check" => json!([
            ["check", "config", "--json"],
            ["check", "rustfmt"],
            ["capabilities", "--repository"]
        ]),
        "job" => json!([
            ["job", "list"],
            ["job", "wait", "JOB_ID", "--timeout", "3600"]
        ]),
        _ => json!([]),
    };
    Ok(
        json!({"schema_version":1,"kind":"command","id":command,"summary":summary(command),"options":options,"positionals":positionals,"exit_codes":{"0":"Read output.success_meaning; not a universal verification pass","1":"Unmet condition or failed operation, where applicable","2":"Invalid input or blocked execution"},"output":output(command),"side_effects":side_effects(command),"examples_argv":examples,"delegated_options":matches!(command,"check"|"run"|"adapter"|"capabilities"|"schema"),"note":"Option names use the runtime parser table. Delegated operations have their own schemas. PROFILE and IDs are placeholders, not inferred defaults."}),
    )
}
/// Compact index by default; detail is requested explicitly to avoid loading the whole interface.
pub fn help(selected: Option<&str>) -> Result<Value> {
    if let Some(command) = selected {
        return self::command(command);
    }
    let mut commands = COMMANDS
        .iter()
        .map(|id|json!({"id":id,"summary":summary(id),"default_format":output(id)["default_format"],"json_flag_effect":json_flag_effect(id),"schema":schema_name(id)}))
        .collect::<Vec<_>>();
    // Repository-declared passthrough operations are runnable commands, so the catalog lists them.
    if let Some(repo) = extensions::repository() {
        for name in repo.capabilities()["operations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if extensions::passthrough(name) {
                commands.push(json!({"id":name,"summary":PASSTHROUGH_SUMMARY,"default_format":"text","json_flag_effect":"no_op","schema":null}));
            }
        }
    }
    Ok(
        json!({"schema_version":1,"kind":"command_catalog","runner_version":env!("CARGO_PKG_VERSION"),"platform":{"os":env::consts::OS,"architecture":env::consts::ARCH},"commands":commands,"detail_argv_template":["help","--json","--command","COMMAND_ID"],"shared_checks":checks::SHARED_CHECKS,"global_options":[{"name":"--root","takes_value":true},{"name":"--config","takes_value":true}],"repository_discovery_argv":["plan","--all","--summary"],"language_discovery_argv":["capabilities","--adapter","LANGUAGE"],"repository_checks_argv":["capabilities","--repository"],"consumption":"Choose a command ID, substitute its ID in detail_argv_template, then discover repository names or typed operations. argv arrays exclude the executable/launcher prefix. Do not treat metadata or exit 0 as verification evidence."}),
    )
}
