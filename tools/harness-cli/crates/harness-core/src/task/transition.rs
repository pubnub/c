//! The `transition` object of `task-assess`: where a resuming session stands and what it does next.
//!
//! Everything is derived from what the other readers already hold: the assessment, the approval,
//! Red, deviation, amendment and attempt records, the archive history, the active-task pointer and
//! the completion evaluation. Nothing is stored.

use super::{
    amendment, attempt,
    contract::Contract,
    deviation,
    documents::document_directory,
    plan,
    proof::{plan_exception, resolve, Resolved},
    red, status,
};
use crate::model::Config;
use serde_json::{json, Value};
use std::{fs, path::Path};

/// Rules version from which a tested requirement needs Red before implementation.
const RED_RULES: u32 = 1;
/// Rules version from which the edit gate closes a covered production path until Red.
const RED_GATE_RULES: u32 = 2;

/// The `transition` object for the task at `input`, given its `task-assess` output `assessment`.
pub(super) fn transition(
    root: &Path,
    c: &Config,
    task: &Contract,
    input: &str,
    assessment: &Value,
) -> Value {
    let id = Path::new(input)
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let rules = task
        .approvals
        .as_ref()
        .and_then(|a| a.intent.as_ref())
        .and_then(|i| i.rules)
        .unwrap_or(0);
    let repair = attempt::problem_states(root, input);
    // With more than one ready draft the edit gate grants no task's paths (`waiver::ready_task`).
    let ready: Vec<String> = status::drafts(root)
        .into_iter()
        .filter(|d| !d.archived && d.stage == "ready")
        .map(|d| d.id)
        .collect();
    let several_ready = ready.len() > 1;
    let mut requirements = requirement_rows(root, c, task, input, rules, repair.as_deref());
    if several_ready {
        for row in &mut requirements {
            row["production_edits_allowed"] = json!(false);
        }
    }
    let deviations = deviation::resume_rows(root, input);
    let repair_rows: Vec<Value> = repair
        .iter()
        .flatten()
        .map(|(lp, item, state)| json!({"loop": lp, "item": item, "state": state}))
        .collect();
    let freeze = freeze(root, c, task, input);
    let state_is = |wanted: &str| repair.iter().flatten().any(|(_, _, s)| s == wanted);
    let stage = assessment["stage"].as_str().unwrap_or("intent");
    let document = |name: &str| {
        document_directory(root, input).is_some_and(|d| d.join(format!("{name}.md")).is_file())
    };
    let (phase, next_action) = if status::archived(root, &id, Path::new(input)) {
        ("archived", "none")
    } else if state_is("blocked") {
        ("blocked", "await_engineer_decision")
    } else if let Some(at) = ["intent", "spec", "plan"].iter().position(|s| *s == stage) {
        let actions = [
            ("intent", "write_intent", "await_intent_approval"),
            ("spec", "write_spec", "await_spec_approval"),
            ("plan", "write_plan", "await_plan_approval"),
        ][at];
        (
            actions.0,
            if document(stage) {
                actions.2
            } else {
                actions.1
            },
        )
    } else if rules >= RED_RULES
        && requirements
            .iter()
            .any(|r| matches!(r["red"].as_str(), Some("missing" | "invalid")))
    {
        ("red", "record_red")
    } else if freeze.0 != "current" {
        let unjudged = deviations.iter().any(|d| {
            matches!(
                d["status"].as_str(),
                Some("proposed" | "approved" | "applied")
            ) && d["current"] == false
        });
        // A record or file the gates read but cannot parse closes edits; it is repaired first.
        let unreadable = repair.is_none()
            || matches!(
                deviation::entries(root, input),
                deviation::Entries::Invalid(_)
            );
        (
            "implementation",
            if unreadable {
                "repair_record"
            } else if state_is("diagnosis_due") {
                "record_diagnosis"
            } else if unjudged {
                "record_deviation_verdict"
            } else {
                "implement_then_freeze"
            },
        )
    } else {
        completion_phase(task, &freeze.1)
    };
    let mut missing = assessment["gaps"].clone();
    if several_ready {
        if !missing.is_array() {
            missing = json!([]);
        }
        if let Some(list) = missing.as_array_mut() {
            list.push(json!(format!(
                "more than one task is ready in this checkout ({}): the edit gate closes every production path; archive the others or work on each in its own worktree",
                ready.join(", ")
            )));
        }
    }
    json!({
        "phase": phase,
        "next_action": next_action,
        "freeze": freeze.0,
        "requirements": requirements,
        "deviations": deviations,
        "amendments": amendment::active(root, input).len(),
        "repair": repair_rows,
        "missing": missing,
    })
}

/// Rows 8 to 11: the phase after a current freeze, read from the completion output.
fn completion_phase(task: &Contract, done: &Value) -> (&'static str, &'static str) {
    let unverified = done["missing"].as_array().into_iter().flatten().any(|m| {
        m.as_str()
            .is_some_and(|m| m.starts_with("missing fresh verification:"))
    });
    let reviews: Vec<&Value> = done["reviews"].as_array().into_iter().flatten().collect();
    let unreviewed = task.review_scopes.iter().any(|scope| {
        !reviews
            .iter()
            .any(|r| r["scope"] == scope.as_str() && r["status"] == "APPROVED")
    });
    if unverified {
        ("frozen", "verify")
    } else if unreviewed {
        ("verified", "review")
    } else if done["complete"] != true {
        ("reviewed", "resolve_gaps")
    } else {
        ("accepted", "outcome_and_archive")
    }
}

/// `current` with the completion output when the active-task pointer names this task, its plan
/// file equals the plan as it would be written now, the plan is ready and completion can be
/// evaluated; `stale` when the pointer names this task otherwise; `none` without such a pointer.
fn freeze(root: &Path, c: &Config, task: &Contract, input: &str) -> (&'static str, Value) {
    let none = ("none", Value::Null);
    let Ok(canonical) = crate::paths::canonicalize(input) else {
        return none;
    };
    let Some(active) = fs::read(crate::state::directory(root).join("active-task.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return none;
    };
    if active["input"].as_str().map(Path::new) != Some(canonical.as_path()) {
        return none;
    }
    let stale = ("stale", Value::Null);
    let Some(stored) = active["plan"]
        .as_str()
        .and_then(|p| fs::read(p).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return stale;
    };
    let current = plan(root, c, task, &canonical.to_string_lossy());
    if current.ok().as_ref() != Some(&stored) || stored["assessment"]["ready"] != true {
        return stale;
    }
    match super::completion(root, c) {
        Ok(done) => ("current", done),
        Err(_) => stale,
    }
}

/// Per requirement: its Red state and whether the edit gate lets production code under its
/// `coverage_paths` be changed.
fn requirement_rows(
    root: &Path,
    c: &Config,
    task: &Contract,
    input: &str,
    rules: u32,
    repair: Option<&[(String, String, String)]>,
) -> Vec<Value> {
    let (resolved, _) = resolve(root, c.task_types.get(&task.kind), task, input);
    let entries = match red::load(root, input) {
        red::Loaded::Present(record) => record.entries,
        red::Loaded::Absent | red::Loaded::Invalid => vec![],
    };
    resolved
        .iter()
        .map(|r| {
            let id = r.id();
            let tested = r.verification == "tested";
            let red = if rules < RED_RULES || !tested {
                "not-required"
            } else {
                red_state(r, &entries)
            };
            // As the edit gate decides: only a tested requirement with coverage_paths closes a path.
            let gated = tested && r.requirement.coverage_paths.is_some();
            let blocked = match repair {
                Some(problems) => problems.iter().any(|(lp, item, state)| {
                    lp == "requirement" && item == id && state == "blocked"
                }),
                None => true,
            };
            let red_open = rules < RED_GATE_RULES
                || (!r.tests.is_empty()
                    && r.tests.iter().all(|test| {
                        entries
                            .iter()
                            .any(|e| e.requirement == id && e.test == *test && e.valid)
                            || plan_exception(r, test)
                    }));
            json!({
                "id": id,
                "red": red,
                "production_edits_allowed": !gated || (!blocked && red_open),
            })
        })
        .collect()
}

/// `valid`, `exception`, `invalid` or `missing` for a tested requirement, decided per planned test.
fn red_state(r: &Resolved, entries: &[red::RedEntry]) -> &'static str {
    let mut by_marker = false;
    let mut invalid = false;
    let mut unsatisfied = r.tests.is_empty();
    for test in &r.tests {
        let own: Vec<&red::RedEntry> = entries
            .iter()
            .filter(|e| e.requirement == r.id() && e.test == *test)
            .collect();
        let planned = red::Planned {
            id: r.id().to_owned(),
            test: test.clone(),
            exception: r.exceptions.get(test).cloned(),
        };
        // A marked row as `task-red` and `red_run_gaps` judge it; else any valid entry.
        let satisfied = match red::marked_problem(&planned, entries) {
            Some(problem) => problem.is_none(),
            None => own.iter().any(|e| e.valid),
        };
        if satisfied {
            by_marker |= r.exceptions.contains_key(test);
        } else {
            unsatisfied = true;
            invalid |= !own.is_empty() && own.iter().any(|e| !e.valid);
        }
    }
    match (unsatisfied, invalid, by_marker) {
        (false, _, true) => "exception",
        (false, _, false) => "valid",
        (true, true, _) => "invalid",
        (true, false, _) => "missing",
    }
}
