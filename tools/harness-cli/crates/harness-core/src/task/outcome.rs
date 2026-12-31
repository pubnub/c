//! `task-outcome`: render what a task achieved from its recorded evidence only.
//!
//! The Markdown lists each requirement with its test results and run IDs, the profiles, the plan
//! hash, the changed paths and the deviations of the current task. It reads task, plan, approval
//! and run records and states nothing they do not hold. `task-archive` runs the same step first.

use super::{contract::read_for, documents};
use crate::{
    cli::value,
    evidence::{base_commit, fresh_record},
    model::{Config, Record},
    Result,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Name of the stored outcome in the task folder.
pub(super) const FILE: &str = "outcome.md";

/// A task id is one folder name under the drafts root.
fn folder_name(id: &str) -> Result<&str> {
    if id.trim().is_empty() || id.contains(['/', '\\']) || id == "." || id == ".." {
        return Err("--id must name one task folder".into());
    }
    Ok(id)
}

/// `task-outcome --id TASK [--json]`: print the outcome of the active task and store it in the
/// task folder. The output is Markdown; `--json` is accepted and changes nothing.
pub(super) fn run(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let id = value(args, "--id").ok_or("task-outcome requires --id TASK")?;
    folder_name(&id)?;
    let active = active_input(root)?;
    let result = super::completion(root, c)?;
    let text = render(root, c, &id, &active, &result)?;
    store(root, &id, &text, true)?;
    println!("{text}");
    Ok(0)
}

/// Task file of the checkout's active task.
pub(super) fn active_input(root: &Path) -> Result<String> {
    let pointer = crate::state::directory(root).join("active-task.json");
    let active: Value = serde_json::from_slice(&fs::read(&pointer).map_err(|_| {
        "task-outcome needs an active task: run task-open --input TASK --plan PLAN --reviews-dir DIR"
    })?)?;
    Ok(active["input"]
        .as_str()
        .ok_or("active task missing input")?
        .to_owned())
}

/// Write the outcome into the task folder. `create` makes the folder when it is missing;
/// without it a missing folder stores nothing. Returns the path written.
pub(super) fn store(root: &Path, id: &str, text: &str, create: bool) -> Result<Option<PathBuf>> {
    let folder = documents::drafts_root(root).join(folder_name(id)?);
    if !folder.is_dir() {
        if !create {
            return Ok(None);
        }
        fs::create_dir_all(&folder)?;
    }
    let path = folder.join(FILE);
    fs::write(&path, format!("{}\n", text.trim_end()))?;
    Ok(Some(path))
}

/// Render the outcome of the task whose evaluated completion is `result`.
pub(super) fn render(
    root: &Path,
    c: &Config,
    id: &str,
    input: &str,
    result: &Value,
) -> Result<String> {
    render_with_cost(root, c, id, input, result).map(|(text, _)| text)
}

/// [`render`], and the cost record that the `## Cost` section was made from; null when the task
/// has no draft folder, no usage or no model. Each price page is read at most once.
pub(super) fn render_with_cost(
    root: &Path,
    c: &Config,
    id: &str,
    input: &str,
    result: &Value,
) -> Result<(String, Value)> {
    let task = read_for(root, input, c)?;
    let requested_base = base_commit(root, Some(&task.baseline)).ok();
    let mut green: BTreeMap<String, Record> = BTreeMap::new();
    for profile in &task.profiles {
        if let Ok(Some(record)) = fresh_record(root, c, profile, Some(&task.baseline), false) {
            green.insert(profile.clone(), record);
        }
    }
    let mut out = String::new();
    out.push_str(&format!("# Outcome: {id}\n\n"));
    out.push_str(&format!(
        "- Complete: {}\n- Plan hash: `{}`\n- Task hash: `{}`\n- Kind: {}\n- Baseline: `{}`\n",
        if result["complete"] == true {
            "yes"
        } else {
            "no"
        },
        result["plan_hash"].as_str().unwrap_or("none"),
        result["task_hash"].as_str().unwrap_or("none"),
        task.kind,
        task.baseline
    ));
    if let Some(missing) = result["missing"].as_array().filter(|m| !m.is_empty()) {
        out.push_str("\n## Missing evidence\n\n");
        for item in missing.iter().filter_map(Value::as_str) {
            out.push_str(&format!("- {item}\n"));
        }
    }

    out.push_str("\n## Requirements\n");
    for r in result["requirements"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\n### {} - {}\n\n- Verification: {}{}\n- Verified: {}\n",
            r["id"].as_str().unwrap_or("?"),
            r["outcome"].as_str().unwrap_or(""),
            r["verification"].as_str().unwrap_or("unknown"),
            r["exception_reason"]
                .as_str()
                .map(|why| format!(" ({why})"))
                .unwrap_or_default(),
            if r["verified"] == true { "yes" } else { "no" }
        ));
        for test in r["tests"].as_array().into_iter().flatten() {
            let name = test["name"].as_str().unwrap_or("?");
            let runs = passing_runs(r, name);
            let line = match (test["passed"] == true, runs.is_empty()) {
                (true, false) => format!("passed, run {}", runs.join(", ")),
                (true, true) => "passed".to_owned(),
                (false, _) => "no passing result".to_owned(),
            };
            out.push_str(&format!("- Test `{name}`: {line}\n"));
        }
        let runs: BTreeSet<&str> = r["artifacts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a["run_id"].as_str())
            .collect();
        if !runs.is_empty() {
            out.push_str(&format!(
                "- Evidence runs: {}\n",
                runs.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
    }

    out.push_str("\n## Profiles\n\n");
    for profile in &task.profiles {
        match green.get(profile) {
            Some(record) => out.push_str(&format!(
                "- {profile}: {} in run {}\n",
                record.status, record.run_id
            )),
            None => out.push_str(&format!("- {profile}: no current passing run\n")),
        }
    }
    if let Some(reviews) = result["reviews"].as_array().filter(|r| !r.is_empty()) {
        out.push_str("\n## Reviews\n\n");
        for review in reviews {
            out.push_str(&format!(
                "- {}: {} (run {})\n",
                review["scope"].as_str().unwrap_or("?"),
                review["status"].as_str().unwrap_or("?"),
                review["run_id"].as_str().unwrap_or("?")
            ));
        }
    }

    out.push_str("\n## Plan and approvals\n\n");
    out.push_str(&format!(
        "- Plan hash: `{}`\n",
        result["plan_hash"].as_str().unwrap_or("none")
    ));
    for stage in ["intent", "spec", "plan"] {
        match task.approvals.as_ref().and_then(|a| a.get(stage)) {
            Some(a) => out.push_str(&format!(
                "- Approval {stage}: {} (reference {}, digest `{}`, authority {}, provenance {})\n",
                a.decision.as_deref().unwrap_or("no decision text"),
                a.approver_ref,
                a.digest,
                a.authority(),
                a.provenance()
            )),
            None => out.push_str(&format!("- Approval {stage}: not recorded\n")),
        }
    }

    let changed = changed_paths(&green);
    out.push_str("\n## Changed paths\n\n");
    if green.is_empty() {
        out.push_str("- Unknown: no current verification run records them.\n");
    } else if changed.is_empty() {
        out.push_str("- None recorded.\n");
    }
    for (path, run) in &changed {
        out.push_str(&format!("- {path} (run {run})\n"));
    }

    out.push_str("\n## Deviations\n\n");
    let deviations = deviations(root, id, input, &task, result, &changed);
    if deviations.is_empty() {
        out.push_str("None recorded.\n");
    }
    for (n, text) in deviations.iter().enumerate() {
        out.push_str(&format!("{}. {text}\n", n + 1));
    }
    out.push_str("\n## Repair history\n\n");
    let history = repair_history(root, &green, requested_base.as_deref());
    // Only a draft has a timeline of its own: a task.json kept elsewhere shares its record name.
    let failed_commands = if documents::task_directory(root, input).is_some() {
        super::timeline::failed_command_lines(root, input)
    } else {
        Vec::new()
    };
    out.push_str(&repair_history_text(&history, &failed_commands));
    for line in super::attempt::extension_lines(root, input) {
        out.push_str(&format!("- {line}\n"));
    }
    // Only a draft has a timeline of its own: a task.json kept elsewhere shares its record name.
    let mut cost = Value::Null;
    // The statistics that the retrospective is made from; null without a timeline.
    let mut episode_stats = Value::Null;
    if documents::task_directory(root, input).is_some() {
        if let Some((time, usage, stats)) = super::timeline::outcome_section(root, input, id) {
            episode_stats = stats;
            out.push_str(&time);
            if usage["available"] == true {
                let record = super::cost::estimate(
                    &usage,
                    crate::measure::now_ms(),
                    crate::extensions::price_setups(),
                    &|url| crate::price::fetch(url),
                );
                let text = super::cost::section(&record, &usage);
                let tokens = super::tokens::section(&usage, &record);
                if !text.is_empty() {
                    out.push('\n');
                    out.push_str(&text);
                }
                if !tokens.is_empty() {
                    out.push('\n');
                    out.push_str(&tokens);
                }
                if !text.is_empty() {
                    cost = record;
                }
            }
        }
    }
    let breaking = super::contract::breaking_statuses(root, input, &task);
    if !breaking.is_empty() {
        out.push_str("\n## Breaking changes\n\n");
        for change in &breaking {
            out.push_str(&format!(
                "- breaking change: {}: {}{}\n",
                change["subject"].as_str().unwrap_or("?"),
                change["status"].as_str().unwrap_or("declared"),
                change["finding"]
                    .as_str()
                    .map(|f| format!(" ({f})"))
                    .unwrap_or_default()
            ));
        }
    }
    let comparison = super::contract::abi_comparison(root, input);
    if comparison["status"] == "NOT-COMPARED" {
        out.push_str(&format!(
            "\n## ABI layout\n\n- NOT-COMPARED: {}; the layout was not compared with the previous release\n",
            comparison["reason"].as_str().unwrap_or("no reason recorded")
        ));
    }
    // The conclusions of the retrospective come last, made of the same statistics.
    out.push_str(&super::retro::section(
        &super::retro::conclusions(root, input),
        &episode_stats,
    ));
    Ok((out, cost))
}

/// Runs in which the test `name` passed, from the stage reports attached to the requirement.
fn passing_runs(requirement: &Value, name: &str) -> Vec<String> {
    let mut runs = BTreeSet::new();
    for artifact in requirement["artifacts"].as_array().into_iter().flatten() {
        let passed = artifact["report"]["tests"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|t| t["name"] == name && t["status"] == "passed");
        if let (true, Some(run)) = (passed, artifact["run_id"].as_str()) {
            runs.insert(run.to_owned());
        }
    }
    runs.into_iter().collect()
}

/// Paths changed since the baseline as the passing runs saw them, with the run that saw each.
fn changed_paths(green: &BTreeMap<String, Record>) -> BTreeMap<String, String> {
    let mut paths = BTreeMap::new();
    for record in green.values() {
        for path in &record.changed {
            paths
                .entry(path.clone())
                .or_insert_with(|| record.run_id.clone());
        }
    }
    paths
}

/// One recorded difference, with the seconds since the epoch of its event; `None` for a
/// difference observed in the current state, which has no event time.
type Deviation = (Option<i64>, String);

/// Failed runs of the task's profiles before the final passing run, counted per profile and per
/// failed stage: `(profile, stage) -> (count, final passing run)`. A run without a failed stage
/// counts under stage `none`.
fn repair_history(
    root: &Path,
    green: &BTreeMap<String, Record>,
    requested_base: Option<&str>,
) -> BTreeMap<(String, String), (usize, String)> {
    let mut counts: BTreeMap<(String, String), (usize, String)> = BTreeMap::new();
    let state = crate::state::directory(root).join("runs");
    for dir in fs::read_dir(state).into_iter().flatten().flatten() {
        let Ok(bytes) = fs::read(dir.path().join("verify.json")) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Record>(&bytes) else {
            continue;
        };
        let Some(pass) = green.get(&record.profile) else {
            continue;
        };
        if record.status != "passed"
            && record.run_id < pass.run_id
            && requested_base.is_none_or(|base| record.base_commit == base)
        {
            let mut stages: Vec<String> = record
                .stages
                .iter()
                .filter(|s| s.status != "passed")
                .map(|s| s.id.clone())
                .collect();
            if stages.is_empty() {
                stages.push("none".into());
            }
            for stage in stages {
                let entry = counts
                    .entry((record.profile.clone(), stage))
                    .or_insert((0, pass.run_id.clone()));
                entry.0 += 1;
            }
        }
    }
    counts
}

/// Body of `## Repair history` before the extension lines: one line per failed verification run
/// group of `runs`, then one per entry of `commands` (the lines of failed task commands), and the
/// sentence that nothing failed only when both are empty.
fn repair_history_text(
    runs: &BTreeMap<(String, String), (usize, String)>,
    commands: &[String],
) -> String {
    if runs.is_empty() && commands.is_empty() {
        return "No failed runs before the final passing run.\n".to_owned();
    }
    let mut out = String::new();
    for ((profile, stage), (count, pass)) in runs {
        let word = if *count == 1 { "run" } else { "runs" };
        out.push_str(&format!(
            "- profile {profile}, stage {stage}: {count} failed {word} before the final passing run {pass}\n"
        ));
    }
    for line in commands {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Differences between the approved plan and the work done, in the order the events happened;
/// differences of the current state follow the timed events. Superseded plan content is never
/// read, only the fact that it was superseded.
#[allow(clippy::too_many_arguments)]
fn deviations(
    root: &Path,
    id: &str,
    input: &str,
    task: &super::contract::Contract,
    result: &Value,
    changed: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut found: Vec<Deviation> = Vec::new();
    let folder = documents::drafts_root(root).join(id);

    // Plan re-approvals and regenerations: each record the approval chain moved aside.
    let mut names: Vec<String> = fs::read_dir(folder.join(super::approve::SUPERSEDED))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|f| f.path().is_file())
        .filter_map(|f| f.file_name().into_string().ok())
        .collect();
    names.sort();
    for name in names {
        let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
        let Some((stage, stamp)) = stem.split_once('-') else {
            continue;
        };
        let approval = task
            .decisions
            .get(&format!("{}{stem}", super::approve::SUPERSEDED_KEY))
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .and_then(|a| a["approver_ref"].as_str().map(str::to_owned));
        let kind = if stage == "red-baseline" {
            "regenerated"
        } else {
            "re-approved after"
        };
        found.push((
            stamp_seconds(stamp),
            format!(
                "{stage} {kind} a change; the earlier record moved to superseded/{name} (approval record: {})",
                approval.as_deref().unwrap_or("none kept")
            ),
        ));
    }
    if let Some(text) = fs::read_to_string(folder.join("red-baseline.md"))
        .ok()
        .filter(|t| t.starts_with(super::approve::STALE_MARK))
    {
        let first = text.lines().next().unwrap_or_default();
        found.push((
            None,
            format!(
                "red-baseline.md is stale and awaits regeneration ({})",
                first.trim_start_matches("<!-- ").trim_end_matches(" -->")
            ),
        ));
    }

    found.sort_by_key(|(when, _)| when.unwrap_or(i64::MAX));
    // The architect's entries in deviations.md come first.
    let mut entries: Vec<Deviation> =
        super::deviation::outcome_lines(root, input, &folder.join("deviations.md"))
            .into_iter()
            .map(|line| (None, line))
            .collect();
    entries.extend(
        super::amendment::outcome_lines(root, input)
            .into_iter()
            .map(|line| (None, line)),
    );
    entries.append(&mut found);
    let mut found = entries;

    // Changed paths outside the plan's Edit paths, named with the run that saw them.
    if let Some(entries) = documents::plan_edit_paths(root, task, input) {
        for (path, run) in changed {
            if !documents::covered(&entries, path) && !task.preexisting.contains_key(path) {
                found.push((
                    None,
                    format!("{path} changed outside the plan's Edit paths (run {run})"),
                ));
            }
        }
    }

    // Red targets added or removed: the plan's rows against the rows of the red baseline.
    let planned: BTreeSet<(String, String)> = result["requirements"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| {
            let id = r["id"].as_str().unwrap_or_default().to_owned();
            r["tests"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(move |t| Some((id.clone(), t["name"].as_str()?.to_owned())))
        })
        .collect();
    let baseline = documents::plan_file(root, task, input)
        .and_then(|plan| fs::read_to_string(plan.parent()?.join("red-baseline.md")).ok())
        .map(|text| red_rows(&text));
    if let Some(rows) = baseline {
        let approval = task
            .approvals
            .as_ref()
            .and_then(|a| a.plan.as_ref())
            .map_or_else(
                || "no plan approval recorded".to_owned(),
                |a| format!("approval record: plan {}", a.approver_ref),
            );
        let recorded: BTreeSet<(String, String)> = rows
            .iter()
            .map(|(r, t, _)| (r.clone(), t.clone()))
            .collect();
        for (requirement, test) in planned.difference(&recorded) {
            found.push((
                None,
                format!(
                    "Red target {test} ({requirement}) was added; the red baseline has no row for it ({approval})"
                ),
            ));
        }
        for (requirement, test, run) in rows
            .iter()
            .filter(|(r, t, _)| !planned.contains(&(r.clone(), t.clone())))
        {
            found.push((
                None,
                format!(
                    "Red target {test} ({requirement}) was removed from the plan; the red baseline recorded it in run {run} ({approval})"
                ),
            ));
        }
    }
    found.into_iter().map(|(_, text)| text).collect()
}

/// `(requirement, test, run)` of each data row of a red baseline table.
fn red_rows(text: &str) -> Vec<(String, String, String)> {
    documents::table_rows(text.lines())
        .into_iter()
        .filter(|row| row.len() >= 4)
        .filter(|row| {
            !row[0].is_empty()
                && !row[0].eq_ignore_ascii_case("requirement")
                && !row[0].chars().all(|ch| ch == '-' || ch == ':')
                && !row[1].is_empty()
        })
        .map(|row| (row[0].clone(), row[1].clone(), row[3].clone()))
        .collect()
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Seconds since the epoch of a `YYYYMMDDTHHMMSS...` stamp, as superseded records are named.
fn stamp_seconds(stamp: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| stamp.get(range)?.parse::<i64>().ok();
    if stamp.get(8..9)? != "T" {
        return None;
    }
    Some(
        days_from_civil(number(0..4)?, number(4..6)?, number(6..8)?) * 86_400
            + number(9..11)? * 3600
            + number(11..13)? * 60
            + number(13..15)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_history_lists_failed_task_commands() {
        let line = "- task command task-red: 4 failed, later succeeded";
        let text = repair_history_text(&BTreeMap::new(), &[line.to_owned()]);
        assert!(text.contains(line), "failed command line missing: {text}");
        assert!(
            !text.contains("No failed runs before the final passing run."),
            "failed command line missing: {text}"
        );
        let none = repair_history_text(&BTreeMap::new(), &[]);
        assert!(
            none.contains("No failed runs before the final passing run."),
            "failed command line missing: {none}"
        );
    }
}
