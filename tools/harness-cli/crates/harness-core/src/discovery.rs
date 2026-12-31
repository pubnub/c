//! Read-only profile inspection and advisory recommendations.
//!
//! Path/intent matches propose profiles; they neither execute verification nor prove coverage.
//! Detailed plans expose environment key names rather than configured environment values.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh plan --all
//! bash tools/harness.sh recommend --intent concurrency
//! ```

use crate::{model::Config, select, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Plain-text command summary. Each command line starts with two spaces and its command id;
/// continuation lines use four. A contract test requires one line per command id.
pub const HELP: &str = r#"harness [--root DIR] [--config PATH] COMMAND [OPTIONS]

help --json is the machine catalog: `help --json` indexes every command and
`help --json --command NAME` gives one contract, including output.default_format and
output.json_flag_effect. Every command accepts --json. It is a no-op where stdout is already JSON
(or the client protocol); help, verify, explain, progress, version, check, iterate, run and
adapter help switch from text to JSON; task-verify needs --detach.

Workflow:
  iterate --profile P --target TARGET --tests REGEX [--jobs N] [--json]
    Configure one lane, build one target, run selected tests; never completion evidence.
  task-verify [--jobs N] [--reuse-fresh] [--detach [--json]]
    Run EVERY profile of the active task with its baseline; --reuse-fresh uses existing accepted
    evidence. Unix --detach returns a job ID.
  job list [--limit N] | status|wait|cancel JOB_ID [--timeout SECONDS] [--json]
    Named task-job lifecycle; a wait timeout does not stop the worker.
  timings [--limit N] [--json]   Recorded wall/stage times; stage sums are not elapsed wall time.
                                 With --steps [--run RUN] [--stage ID] [--top N]: largest gaps
                                 between timestamped log lines per stage.
    Largest gaps between timestamped stage log lines (default top 10; text unless --json). A gap
    is the time from a line to the next one; a long gap usually means silent work (download,
    compile, link), not a slow line.
  prune [--runs-keep N] [--jobs-keep N] [--iterations-keep N] [--edit-calls-days D]
        [--commands-days D] [--activity-max-bytes B] [--apply] [--json]
    Preview (removal only with --apply) of expired runs, jobs, iterations, edit-call and command
    folders; defaults 50, 50, 20, 14, 14, no activity limit. Referenced or unreadable entries stay.
  usage-report --input FILE [--input FILE ...] [--json]
    Deduplicated observed message usage, not billing.
  progress [--wait] [--timeout SECONDS] [--json] [RUN]
    Atomic stage snapshot, not live test totals. --wait blocks until the run ends or its owner dies;
    RUN defaults to the latest. Prints one verdict line (PASSED|FAILED|ORPHANED|TIMED_OUT profile=P
    run=RUN stages=N/M; evidence=PATH) plus one line per failed stage; --json prints the full
    snapshot. Exits 0 only for a passed run. verify --detach starts the run in the background,
    prints its id and the follow-up command.

Task operations:
  self-check [--json]   Installation and hook receipts, not build verification.
  task-open --input TASK.json --plan PLAN.json --reviews-dir DIR [--replace] [--json]
    Refuses while another unarchived task is active in this checkout; --replace selects this one.
  complete [--json]   Evaluate active task, verification and all reviews; read-only.
  activity [--limit N] [--json]   Recent CLI and hook receipts.
  compare --input PAIRS.json [--output REPORT.json] [--json]
    Execute paired commands and measure bytes, time, status and retained strings.
  cost-report --input ACTUAL_COSTS.json [--output REPORT.json] [--json]
    Include failed attempts in actual cost per verified task.
  task-assess --input TASK.json [--json]
  task-plan --input TASK.json --output PLAN.json [--json]
  task-status --input TASK.json --plan PLAN.json [--review REVIEW.json ...] [--json]
  paths [--json]
    Locate runtime, the output folder for command output, task drafts, and shared evidence.
  task-archive --id TASK --summary FILE [--json]
    Copy the Markdown handoff and passing evidence for the current plan to shared local history.
  task-outcome --id TASK [--json]
    Render the active task's outcome from its records only (requirements with test results and
    run IDs, profiles, plan hash, changed paths, deviations of this task), print it and store
    outcome.md in the task folder. task-archive runs this step first and stores it in the entry.
  task-stats --id TASK [--json]
    Wall time per stage of one task, from the time of each task command (a draft's timeline, else
    its newest archive entry). Idle time is included; it is measurement and gates nothing.
  task-history [--limit N] [--task ID] [--json]
    To preview retention use --prune-keep N; add --apply to prune.
    List archived completions. Use --entry ENTRY by itself to read the full handoff.
  task-init --kind KIND [--id ID] [--baseline REF] [--preexisting adopt|carry] [--json]
    Scaffold DRAFTS/ID/task.json (DRAFTS is the drafts root from `paths`); placeholders stay
    assessment gaps. Also checkpoints the working tree and lists protected files holding
    uncommitted work. A tree with uncommitted changes is refused (reason dirty_tree) unless
    --preexisting adopt (they become task changes) or carry (they stay out of scope while their
    bytes are unchanged; needs the HEAD baseline) is given.
  task-approve --input TASK.json --stage intent|spec|plan --approver-ref REF --decision TEXT [--json]
    Record the human's approval of DRAFTS/ID/STAGE.md in task.json (path relative to DRAFTS,
    digest, prerequisites, decision). Run it only after the human approved that exact file; earlier
    stages must be recorded and current. The plan stage also refuses changes outside the plan's
    Edit paths and a red baseline that cannot be verified. It never approves anything by itself.
  task-red --input TASK.json --run RUN --case TEST=TEXT [--case TEST=TEXT]... [--json]
    Record Red from one focused verify run or iterate report: each planned test is classified
    red, build-red, green, skipped or not-run; the named case must be in the run's logs, and the
    run must be bound to the tree as it is now. Writes the task's Red record and red-record.md.
    Exit 1 lists the planned tests without a valid entry.
  task-deviation --entry D-n [--reviewer-report AGENT_ID | --apply | --revoke] [--json]
    Record the harness-deviation-reviewer's stored reply for the newest ## D-n rK block of the
    active task's deviations.md, bound to the block's SHA-256. Any verdict is recorded; complete
    refuses an applied entry without an APPROVE of its current text. Exit 2 writes nothing.
    --apply applies an approved class 3d entry as an amendment (its Adds paths and Test changes)
    after the CLI checks the limits. --revoke removes the amendment of the entry; an entry whose
    renamed test a later amendment renamed again is revoked after that one. Run task-plan and
    task-open again after either.
  task-retro --id TASK (--list | --episode ID --failed TEXT --should-have-been TEXT
      --category CATEGORY [--target none|PATH § HEADING]
      [--change-class none|applied|weakening --change-file PATH --replay TEXT]) [--json]
    List the failure episodes of the task with their ids (--list), or store the conclusion of one
    episode for the retrospective: what failed, what should have been done, a category, a target
    and an optional policy change. A second call for the episode replaces the first; a refusal
    (exit 2) stores nothing. The outcome renders the conclusions and task-archive keeps them.
    Write no log lines and no personal data in the texts.
  task-attempt --input TASK.json (--loop requirement|verification|review --item ITEM
      (--result failed|passed [--hypothesis TEXT --change TEXT] [--run RUN] [--stage STAGE]
      | --diagnosis [--reviewer-report AGENT_ID] | --extend --decision TEXT) | --list) [--json]
    Record one repair approach on a problem: a requirement id, profile/stage for verification, or
    a review finding id. After two failed approaches the problem needs the stored reply of the
    repair-diagnostician seat (--diagnosis); after a failed final attempt, or a diagnosis that is
    inconclusive, has no receipt or needs the engineer, it is blocked and only the engineer
    extends it (--extend). The policy value repair_extensions can refuse an extension: stop
    repairing the item then and report it. Whether a change was a new approach is the recorder's
    decision.
    Expected Red, a stale freeze record, a missing tool or a blocked stage, an interrupted job,
    waiting, an evidence request and reruns of an intermittent failure are not approaches; do not
    record them as failed. --result passed needs a verification run that passed for the present
    tree with at least one stage that ran (not all not applicable) and started after the
    problem's last failure (a focused --tests run counts); the attempt
    stores its id. Rewrites attempts.md. A refusal exits 1 and writes nothing.
  checkpoint [--id NAME | --list | --dirty] [--json]
    Commit the whole working tree to refs/harness/checkpoint/NAME. A name is create-only: an
    existing one is refused (exit 2). --dirty only lists the protected files holding uncommitted
    work and writes nothing; use it to refresh the list before each handoff.
  restore FILE --list | --apply ID | --checkpoint NAME [--json]
    List per-edit backups or restore a file.
  task-brief [--patch [--split top-level]] [--json]
    Reviewer handoff for the active task: requirements, run IDs, evidence, changes. Read-only
    unless --patch: that writes DRAFTS/ID/changes.diff (baseline to worktree, untracked
    files included, real Git index untouched) and changes.json (fingerprint, sha256, bytes per
    path); --split adds one patch per top-level directory. task-review records the patch sha256
    and complete reports a mismatch.
  task-review --scope S --status APPROVED|REVISE [--findings FILE] [--reviewer-report AGENT_ID] [--json]
    Write the active task's review file with identity copied from plan and fresh run. With
    require_review_provenance, the harness reads the reviewer's final text (one json envelope) from
    the newest post-verification SubagentStop receipt of the scope's role; AGENT_ID only selects
    which receipt when several match and never supplies content.

Profile reviews (legacy; task work uses task-brief and task-review):
  review-pack [--profile NAME] [--since REF] [--staged] [--json]
    Write the review manifest; prints {written, run_id}.
  review-record --input FILE [--profile NAME] [--since REF] [--staged] [--json]
    Record a profile review; prints {written, run_id}.
  review-status [--profile NAME] [--since REF] [--staged] [--json]

Machine discovery:
  help [--json] [--command NAME]   Text help, or the JSON command index / one command contract.
  inspect [--section profiles|tasks|reviews|tools] [--profile NAME] [--all] [--json]
    Read only the needed policy area. tools holds the configured tool aliases, the fingerprint
    tools whose versions bind evidence, and the repository check/operation metadata.

Language/repository adapters:
  capabilities [--adapter LANGUAGE] [--operation NAME] [--repository] [--summary] [--json]
    Atomic operation schemas and shared workflow options.
  adapter help|capabilities|schema|init|plan|run [--json]
    adapter help --json returns the adapter command catalog.
  schema [--name NAME] [--json]   One selected schema, or the legacy full bundle.

Discovery (does not run verification):
  plan [--profile NAME] [--all] [--details] [--summary] [--json]
    Summaries, coverage labels, run_mode, prerequisites and limitations; --details adds
    argv/dependencies. verify of a run_mode=detach profile in the foreground prints a notice.
  recommend [--since REF] [--staged] [--intent NAME ...] [--json]
    Explain additional profiles using repository rules and explicit task intent.
  doctor [--profile NAME] [--tools | --fix [--yes|-y] [--allow-root]] [--json]
    Environment readiness, not correctness. --tools inspects selected language/repository
    prerequisites; --fix is an opt-in repository installation recipe, when provided.
  version [--json]   Installed runner; --json adds runner_version and the build source_hash.

Verification:
  verify [--profile NAME] [--since REF] [--staged] [--jobs N] [--tests REGEX] [--clean] [--json]
         [--detach]
    --tests REGEX uses the registered test adapter filter (focused red/green loop); the record is
    not completion evidence for the profile.
    Defaults: configured completion profile, HEAD baseline, jobs: machine cores, at most 8.
    --since changes analysis scope; it does not narrow the configured test suites.
    --staged selects index paths; builds still use worktree files (check index first).
    --clean removes only selected, declared harness-owned build directories.
  status [--profile NAME] [--since REF] [--staged] [--json]
  explain RUN_ID [--stage ID] [--offset N | --tail N] [--limit N] [--json]
    Parsed diagnostics first, then the log excerpt. --tail N reads the last N lines of each log.
  run [--json] -- EXECUTABLE [ARGS...]
    Compact output; does not establish verification coverage.

Checks (each accepts --json and then prints one {kind:"check"} object with status, exit_code,
files, diagnostics and log paths):
  check config [--json]   Validate policy schema, includes, expanded stages and dependency graph.
  check rustfmt --manifest-path FILE [--write]
    Check or format Rust without assembling cargo arguments.
  check markdown --file F [--file F ...] [--write]   Pinned installed prettier; explicit files only.
  check index   Staged snapshot matches the worktree; no untracked build inputs.
  check junit REPORT.xml   Count tests of a JUnit report.
  Repository-specific checks are advertised by the selected adapter (capabilities --repository).

Host events:
  hook session-start|prompt-start|pre-tool|post-edit|stop|session-end|subagent-start|subagent-stop|plan-approved|model-request [--json]
    Translate one host event; stdout is the client protocol, --json changes nothing.

Use the configured repository launcher or installed harness executable.
Profiles and recommendation rules live in the active harness.json policy; use --config to select it.
"#;

/// Validate discovery metadata and recommendation references without executing commands.
///
/// # Parameters
/// - `c`: Loaded repository policy.
pub fn validate(c: &Config) -> Result<()> {
    for profile in c.profile_info.keys().chain(
        c.recommendation_rules
            .iter()
            .flat_map(|r| r.profiles.iter()),
    ) {
        if !c.profiles.contains_key(profile) {
            return Err(format!("discovery policy references unknown profile {profile}").into());
        }
    }
    for (name, info) in &c.profile_info {
        if let Some(mode) = &info.run_mode {
            if !matches!(mode.as_str(), "foreground" | "detach") {
                return Err(format!(
                    "profile {name} run_mode must be foreground or detach, not {mode:?}"
                )
                .into());
            }
        }
    }
    for rule in &c.recommendation_rules {
        if rule.profiles.is_empty()
            || rule.reason.trim().is_empty()
            || (rule.prefixes.is_empty()
                && rule.suffixes.is_empty()
                && rule.names.is_empty()
                && rule.intents.is_empty())
        {
            return Err(
                "recommendation rules require profiles, a reason and at least one matcher".into(),
            );
        }
    }
    if c.require_review_provenance {
        // Provenance proves the reviewer of each required scope ran; without a role the proof has
        // no owner, and completion would wait on a reviewer nobody can name.
        for (kind, task) in &c.task_types {
            for scope in &task.required_reviews {
                if !c.review_roles.contains_key(scope) {
                    return Err(format!(
                        "require_review_provenance needs a review_roles entry for scope {scope} (task type {kind})"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

/// Invert policy: for each coverage label, the profiles whose selected stages supply it.
///
/// Computed from the loaded policy only, so it cannot drift from the stages that declare labels.
pub fn coverage_suppliers(c: &Config) -> Result<BTreeMap<String, Vec<String>>> {
    let mut suppliers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in c.profiles.keys() {
        let labels: BTreeSet<&String> = select(c, name)?
            .iter()
            .flat_map(|id| c.stages[id].coverage.iter())
            .collect();
        for label in labels {
            suppliers
                .entry(label.clone())
                .or_default()
                .push(name.clone());
        }
    }
    Ok(suppliers)
}

/// Labels that a task type requires and no profile supplies, as `(task_type, label)` pairs.
pub fn unsupplied_required_labels(
    c: &Config,
    suppliers: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, String)> {
    c.task_types
        .iter()
        .flat_map(|(kind, policy)| {
            policy
                .required_coverage
                .iter()
                .filter(|label| !suppliers.contains_key(*label))
                .map(move |label| (kind.clone(), label.clone()))
        })
        .collect()
}

/// Describe selected profiles and optional command details without executing stages.
///
/// # Parameters
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
/// - `all`: Select every applicable entry/profile instead of only the requested subset.
/// - `details`: Include command templates and dependencies in plan output.
/// # Returns
/// JSON profile descriptions, coverage and prerequisites, or an error for an unknown profile.
///
/// # Example
/// ```text
/// let description = plan(&config, "phase", false, true)?;
/// ```
pub fn plan(c: &Config, profile: &str, all: bool, details: bool) -> Result<Value> {
    let names: Vec<&str> = if all {
        c.profiles.keys().map(String::as_str).collect()
    } else {
        vec![profile]
    };
    let mut profiles = BTreeMap::new();
    let iterable = crate::config::iterable_profiles(c);
    for name in names {
        let selected = select(c, name)?;
        let mut coverage = BTreeSet::new();
        let mut required_env = BTreeSet::new();
        let mut stages = Vec::new();
        for id in &selected {
            let stage = &c.stages[id];
            coverage.extend(stage.coverage.iter());
            required_env.extend(stage.require_env.iter());
            if details {
                stages.push(json!({"id":id,"description":stage.description,"argv":stage.argv,"needs":stage.needs,"timeout_seconds":stage.timeout_seconds,"require_env":stage.require_env,"environment_keys":stage.env.keys().collect::<Vec<_>>(),"coverage":stage.coverage,"report":stage.report}));
            }
        }
        profiles.insert(name, json!({"info":c.profile_info.get(name),"run_mode":c.profile_info.get(name).and_then(|i|i.run_mode.as_deref()),"stages":selected,"stage_details":if details {Some(stages)} else {None},"coverage":coverage,"require_env":required_env,"iterable":iterable.iter().any(|p| p == name)}));
    }
    Ok(
        json!({"schema_version":1,"kind":"profiles","task_kinds":c.task_types.keys().collect::<Vec<_>>(),"completion_profile":c.completion_profile,"defaults":{"baseline":"HEAD","jobs":"machine cores, at most 8"},"profiles":profiles,"intents":c.recommendation_rules.iter().flat_map(|r| &r.intents).collect::<BTreeSet<_>>(),"configuration":"tools/harness/harness.json","note":"Stages are a dependency graph; array order is not execution order. Commands contain placeholders. No checks were executed."}),
    )
}

/// Propose profiles from changed paths and declared intents, retaining the resolved baseline and staged mode in suggested argv.
///
/// # Parameters
/// - `c`: Loaded repository policy.
/// - `files`: Selected changed file paths.
/// - `intents`: Explicit task-risk labels matched against repository rules.
/// - `base`: Resolved baseline commit recorded in recommendations.
/// - `staged`: Use index path selection rather than worktree change selection.
pub fn recommend(
    c: &Config,
    files: &[String],
    intents: &[String],
    base: &str,
    staged: bool,
) -> Result<Value> {
    let known: BTreeSet<_> = c
        .recommendation_rules
        .iter()
        .flat_map(|r| &r.intents)
        .collect();
    for intent in intents {
        if !known.contains(intent) {
            return Err(format!(
                "unknown intent {intent:?}; inspect plan --all for configured intents"
            )
            .into());
        }
    }
    let mut reasons: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    reasons
        .entry(c.completion_profile.clone())
        .or_default()
        .push(json!({"reason":"Configured completion requirement"}));
    for rule in &c.recommendation_rules {
        let matched: Vec<_> = files
            .iter()
            .filter(|path| rule.matches_path(path))
            .collect();
        let intent_match: Vec<_> = intents
            .iter()
            .filter(|i| rule.intents.contains(i))
            .collect();
        if !matched.is_empty() || !intent_match.is_empty() {
            for profile in &rule.profiles {
                let mut reason = json!({"reason":rule.reason,"matched_path_count":matched.len(),"matched_paths":matched.iter().take(10).collect::<Vec<_>>(),"matched_intents":intent_match});
                if rule.required {
                    // `complete` refuses a task whose changed paths match without this profile.
                    reason["required"] = json!(true);
                }
                reasons.entry(profile.clone()).or_default().push(reason);
            }
        }
    }
    let profiles: Vec<_> = reasons
        .into_iter()
        .map(|(name, reasons)| {
            let mut argv = vec![
                "bash".to_owned(),
                "tools/harness.sh".into(),
                "verify".into(),
                "--profile".into(),
                name.clone(),
                "--since".into(),
                base.into(),
            ];
            if staged {
                argv.push("--staged".into());
            }
            json!({"profile":name,"info":c.profile_info.get(&name),"reasons":reasons,"argv":argv})
        })
        .collect();
    Ok(
        json!({"base_commit":base,"staged":staged,"changed_path_count":files.len(),"recommendations":profiles,"advisory":true,"limitations":["Path rules and declared intent cannot infer all semantic risks; add profiles required by the task.","No commands executed, credentials accessed, or verification evidence created.","C++ source handling is not proof of wrapper compilation or consumer compatibility."]}),
    )
}
