//! `prune`: retention for the runtime folders `runs`, `jobs`, `iterations`, `edit-calls`,
//! `commands` and the rotation of `activity.jsonl`.
//!
//! Fail safe: an entry whose record, time or references cannot be read is kept, and a step that
//! fails never fails the command. Only direct child folders of those five folders are removed;
//! a link, or a folder that resolves outside the runtime directory, is never followed or removed.
//! Records, task drafts, the output folder, edit batches, sessions, backups and the shared store
//! are not touched.
use crate::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Files that may name a run, job or iteration: the records, the task drafts, the runtime
/// pointer files and the shared store. Each holds references only as text.
const REFERENCE_FILES: &[&str] = &[
    "active-task.json",
    "task.json",
    "plan.json",
    "current",
    "latest",
    "latest-profile",
    "commit-selection.json",
];
/// Largest file read for references; a larger one counts as unreadable.
const MAX_REFERENCE_BYTES: u64 = 64 * 1024 * 1024;

struct Options {
    runs_keep: usize,
    jobs_keep: usize,
    iterations_keep: usize,
    edit_calls_days: u64,
    commands_days: u64,
    activity_max_bytes: Option<u64>,
    apply: bool,
    json: bool,
}

fn number<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> Result<T> {
    match cli::value(args, name) {
        None => Ok(default),
        Some(text) => text
            .parse::<T>()
            .map_err(|_| format!("{name} needs a whole number, got {text:?}").into()),
    }
}

fn options(args: &[String]) -> Result<Options> {
    let days = |name: &str| -> Result<u64> {
        let value = number(args, name, 14u64)?;
        if value == 0 {
            return Err(format!("{name} must be at least 1").into());
        }
        Ok(value)
    };
    Ok(Options {
        runs_keep: number(args, "--runs-keep", 50)?,
        jobs_keep: number(args, "--jobs-keep", 50)?,
        iterations_keep: number(args, "--iterations-keep", 20)?,
        edit_calls_days: days("--edit-calls-days")?,
        commands_days: days("--commands-days")?,
        activity_max_bytes: match cli::value(args, "--activity-max-bytes") {
            None => None,
            Some(_) => Some(number(args, "--activity-max-bytes", 0u64)?),
        },
        apply: args.iter().any(|a| a == "--apply"),
        json: args.iter().any(|a| a == "--json"),
    })
}

/// Why an entry is kept although it is beyond its limit.
#[derive(Clone)]
struct Kept {
    by: &'static str,
    task: Option<String>,
}

/// References to runs, jobs and iterations found in the files that may name them.
#[derive(Default)]
struct References {
    /// Identifier to the task whose draft or record names it; None for other files.
    named: BTreeMap<String, Option<String>>,
    /// A file that may hold references could not be read: keep every run, job and iteration.
    unreadable: bool,
}

fn identifiers(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|word| {
            ["run-", "job-", "iteration-"].iter().any(|prefix| {
                word.strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            })
        })
}

impl References {
    fn add_text(&mut self, text: &str, task: Option<&str>) {
        for id in identifiers(text) {
            let entry = self.named.entry(id.to_owned()).or_insert(None);
            if entry.is_none() {
                *entry = task.map(str::to_owned);
            }
        }
    }
    /// Read one file, or every file below a folder, without following links.
    fn add_path(&mut self, path: &Path, task: Option<&str>, depth: usize) {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(_) => {
                self.unreadable = true;
                return;
            }
        };
        if meta.file_type().is_symlink() {
            // A link is not followed; what it names is unknown, so nothing may go.
            self.unreadable = true;
        } else if meta.is_dir() {
            if depth > 8 {
                self.unreadable = true;
                return;
            }
            let Ok(entries) = fs::read_dir(path) else {
                self.unreadable = true;
                return;
            };
            for entry in entries {
                match entry {
                    Ok(entry) => self.add_path(&entry.path(), task, depth + 1),
                    Err(_) => self.unreadable = true,
                }
            }
        } else if meta.len() > MAX_REFERENCE_BYTES {
            self.unreadable = true;
        } else {
            match fs::read(path) {
                Ok(bytes) => self.add_text(&String::from_utf8_lossy(&bytes), task),
                Err(_) => self.unreadable = true,
            }
        }
    }
}

fn references(root: &Path, runtime: &Path, open: &BTreeSet<String>) -> References {
    let mut refs = References::default();
    // Records name their task by file name; drafts by folder name.
    if let Ok(kinds) = fs::read_dir(runtime.join("records")) {
        for kind in kinds {
            let Ok(files) = kind.and_then(|kind| fs::read_dir(kind.path())) else {
                refs.unreadable = true;
                continue;
            };
            for file in files {
                let Ok(file) = file else {
                    refs.unreadable = true;
                    continue;
                };
                let path = file.path();
                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let task = open.contains(stem).then_some(stem);
                refs.add_path(&path, task, 2);
            }
        }
    } else if runtime.join("records").exists() {
        refs.unreadable = true;
    }
    if let Ok(tasks) = fs::read_dir(runtime.join("tasks")) {
        for task in tasks {
            let Ok(task) = task else {
                refs.unreadable = true;
                continue;
            };
            let name = task.file_name().to_string_lossy().into_owned();
            let id = open.contains(&name).then_some(name.as_str());
            refs.add_path(&task.path(), id, 1);
        }
    } else if runtime.join("tasks").exists() {
        refs.unreadable = true;
    }
    for name in REFERENCE_FILES {
        refs.add_path(&runtime.join(name), None, 0);
    }
    refs.add_path(&operations::shared_dir(root), None, 0);
    refs
}

/// Nanosecond stamp of an id `PREFIX<ns>` or `PREFIX<ns>-<pid>`.
fn stamp(id: &str, prefix: &str) -> Option<u128> {
    id.strip_prefix(prefix)?.split('-').next()?.parse().ok()
}

/// Direct child folders of a kind folder, or None when the folder is a link, is not a folder,
/// resolves outside the runtime directory or cannot be listed in full. Links among the children are
/// reported separately, so they are kept.
struct Listing {
    folder: PathBuf,
    folders: Vec<String>,
    links: Vec<String>,
}

fn listing(runtime: &Path, kind: &str) -> Option<Listing> {
    let folder = runtime.join(kind);
    let meta = fs::symlink_metadata(&folder).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let real_runtime = crate::paths::canonicalize(runtime).ok()?;
    if !crate::paths::directly_in(&crate::paths::canonicalize(&folder).ok()?, &real_runtime) {
        return None;
    }
    let mut out = Listing {
        folder: folder.clone(),
        folders: vec![],
        links: vec![],
    };
    for entry in fs::read_dir(&folder).ok()? {
        // An entry that cannot be read makes the whole folder unknown: nothing in it may go.
        let entry = entry.ok()?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        match entry.file_type() {
            Ok(t) if t.is_symlink() => out.links.push(name),
            Ok(t) if t.is_dir() => out.folders.push(name),
            _ => {}
        }
    }
    out.folders.sort();
    out.links.sort();
    Some(out)
}

/// Newest modification time of a folder and the entries directly inside it.
fn newest_time(dir: &Path) -> Option<SystemTime> {
    let mut newest = fs::symlink_metadata(dir).ok()?.modified().ok()?;
    for entry in fs::read_dir(dir).ok()? {
        let time = entry.ok()?.metadata().ok()?.modified().ok()?;
        newest = newest.max(time);
    }
    Some(newest)
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn job_runs(state: &Value) -> Vec<String> {
    let mut out = vec![];
    for row in state["profiles"].as_array().into_iter().flatten() {
        for key in ["run_id", "fresh_run_id"] {
            if let Some(id) = row[key].as_str() {
                out.push(id.to_owned());
            }
        }
    }
    out
}

/// Split entries into kept and listed: `protected` first, then the newest `keep` of the rest.
fn select(
    names: Vec<(String, u128)>,
    keep: usize,
    kept: &mut Vec<(String, Kept)>,
    protected: impl Fn(&str) -> Option<Kept>,
) -> (Vec<String>, Vec<String>) {
    let mut rest = vec![];
    let mut survivors = vec![];
    for (name, time) in names {
        match protected(&name) {
            Some(reason) => {
                survivors.push(name.clone());
                kept.push((name, reason));
            }
            None => rest.push((name, time)),
        }
    }
    rest.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
    let mut listed = vec![];
    for (i, (name, _)) in rest.into_iter().enumerate() {
        if i < keep {
            survivors.push(name);
        } else {
            listed.push(name);
        }
    }
    (survivors, listed)
}

fn unreadable() -> Kept {
    Kept {
        by: "unreadable",
        task: None,
    }
}

fn referenced(refs: &References, id: &str) -> Option<Kept> {
    if refs.unreadable {
        return Some(unreadable());
    }
    refs.named.get(id).map(|task| match task {
        Some(task) => Kept {
            by: "open-task",
            task: Some(task.clone()),
        },
        None => Kept {
            by: "record",
            task: None,
        },
    })
}

/// Ids of the tasks that have an entry in the shared completion history.
fn archived_ids(root: &Path) -> BTreeSet<String> {
    fs::read_dir(operations::shared_dir(root).join("history"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| read_json(&entry.path()))
        .filter_map(|row| row["task_id"].as_str().map(str::to_owned))
        .collect()
}

/// True when the drafts folder holds a child folder that is neither a readable open draft nor
/// archived: its `task.json` is missing, unreadable or malformed, so its baseline and what it
/// still needs are unknown.
fn unreadable_draft(root: &Path, runtime: &Path, open: &BTreeSet<String>) -> bool {
    let entries = match fs::read_dir(runtime.join("tasks")) {
        Ok(entries) => entries,
        Err(e) => return e.kind() != io::ErrorKind::NotFound,
    };
    let archived = archived_ids(root);
    for entry in entries {
        let Ok(entry) = entry else { return true };
        let Ok(name) = entry.file_name().into_string() else {
            return true;
        };
        match entry.file_type() {
            Ok(t) if t.is_dir() => {}
            Ok(t) if t.is_symlink() => return true,
            Ok(_) => continue,
            Err(_) => return true,
        }
        if !open.contains(&name) && !archived.contains(&name) {
            return true;
        }
    }
    false
}

/// Move to the kept runs every listed run that is newer than a kept run with the same
/// fingerprint, until nothing changes. The freshness reader walks the runs newest first and a
/// newer failed run cancels an older pass of the same tree state, so removing the newer run
/// alone would turn the older one back into fresh evidence.
fn keep_newer_evidence(
    info: &BTreeMap<String, (u128, String)>,
    survivors: &mut Vec<String>,
    listed: &mut Vec<String>,
    kept: &mut Vec<(String, Kept)>,
) {
    loop {
        let mut oldest: BTreeMap<&str, u128> = BTreeMap::new();
        for (time, fingerprint) in survivors.iter().filter_map(|name| info.get(name)) {
            let entry = oldest.entry(fingerprint.as_str()).or_insert(*time);
            *entry = (*entry).min(*time);
        }
        let (stay, go): (Vec<String>, Vec<String>) = listed.drain(..).partition(|name| {
            info.get(name).is_some_and(|(time, fingerprint)| {
                oldest
                    .get(fingerprint.as_str())
                    .is_some_and(|kept_time| kept_time <= time)
            })
        });
        *listed = go;
        if stay.is_empty() {
            return;
        }
        for name in stay {
            kept.push((
                name.clone(),
                Kept {
                    by: "newer-evidence",
                    task: None,
                },
            ));
            survivors.push(name);
        }
    }
}

/// UTC calendar date `YYYYMMDD` of a time, without a date crate.
fn utc_date(time: SystemTime) -> String {
    let days = (time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86_400) as i64;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}")
}

/// Remove one listed folder after checking again that it is a real folder inside `folder`.
fn remove(folder: &Path, name: &str) -> Result<()> {
    let path = folder.join(name);
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("not a folder".into());
    }
    if !crate::paths::directly_in(
        &crate::paths::canonicalize(&path)?,
        &crate::paths::canonicalize(folder)?,
    ) {
        return Err("resolves outside its folder".into());
    }
    fs::remove_dir_all(&path)?;
    Ok(())
}

/// Preview, or with `--apply` remove, expired runtime entries. Exit 0 unless an option is invalid.
pub fn prune(root: &Path, args: &[String]) -> Result<i32> {
    let o = options(args)?;
    let runtime = crate::state::directory(root);
    // Every kind folder is checked against the resolved runtime folder; a runtime folder that is
    // itself a link would move that check to wherever the link points.
    if fs::symlink_metadata(&runtime).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "{} is a symbolic link; prune removes nothing",
            runtime.display()
        )
        .into());
    }
    let mut kept: Vec<(String, Kept)> = vec![];

    // Open tasks: unarchived drafts, with their resolved baselines.
    let drafts: Vec<_> = crate::task::drafts(root)
        .into_iter()
        .filter(|d| !d.archived)
        .collect();
    let open: BTreeSet<String> = drafts.iter().map(|d| d.id.clone()).collect();
    let mut baselines: BTreeMap<String, String> = BTreeMap::new();
    let mut baseline_unresolved = false;
    for id in &open {
        let task = read_json(&runtime.join("tasks").join(id).join("task.json"));
        let resolved = task
            .as_ref()
            .and_then(|t| t["baseline"].as_str().map(str::to_owned))
            .and_then(|b| crate::base_commit(root, Some(&b)).ok());
        match resolved {
            Some(sha) => {
                baselines.entry(sha).or_insert_with(|| id.clone());
            }
            None => baseline_unresolved = true,
        }
    }
    // A draft that cannot be read is an open task whose baseline and references are unknown.
    let draft_unreadable = unreadable_draft(root, &runtime, &open);
    baseline_unresolved |= draft_unreadable;
    let mut refs = references(root, &runtime, &open);
    refs.unreadable |= draft_unreadable;

    // The active job and the runs it names.
    let active_job = read_json(&runtime.join("jobs/active.json"))
        .and_then(|v| v["job_id"].as_str().map(str::to_owned));
    let jobs_listing = listing(&runtime, "jobs");
    let active_unreadable = runtime.join("jobs/active.json").exists() && active_job.is_none();
    let mut active_runs: BTreeSet<String> = BTreeSet::new();
    let mut active_job_unreadable = active_unreadable;
    if let Some(job) = &active_job {
        match read_json(&runtime.join("jobs").join(job).join("status.json")) {
            Some(state) => active_runs.extend(job_runs(&state)),
            None => active_job_unreadable = true,
        }
    }

    // Runs.
    let mut runs_listed = vec![];
    let mut runs_folder = None;
    let mut surviving_runs: BTreeSet<String> = BTreeSet::new();
    let runs_listing = listing(&runtime, "runs");
    // Runs that exist but cannot be listed in full: which runs survive is unknown.
    let runs_unknown = runs_listing.is_none() && fs::symlink_metadata(runtime.join("runs")).is_ok();
    if let Some(l) = runs_listing {
        for link in &l.links {
            kept.push((link.clone(), unreadable()));
            surviving_runs.insert(link.clone());
        }
        let mut names = vec![];
        for name in &l.folders {
            let Some(time) = stamp(name, "run-") else {
                kept.push((name.clone(), unreadable()));
                surviving_runs.insert(name.clone());
                continue;
            };
            names.push((name.clone(), time));
        }
        let folder = l.folder.clone();
        // Time and fingerprint of each run whose record can be read.
        let mut info: BTreeMap<String, (u128, String)> = BTreeMap::new();
        let (mut survivors, mut listed) = select(names.clone(), o.runs_keep, &mut kept, |name| {
            let Some(record) = read_json(&folder.join(name).join("verify.json")) else {
                return Some(unreadable());
            };
            let (Some(base), Some(_)) = (
                record["base_commit"].as_str(),
                record["fingerprint"].as_str(),
            ) else {
                return Some(unreadable());
            };
            if baseline_unresolved || active_job_unreadable {
                return Some(unreadable());
            }
            if let Some(task) = baselines.get(base) {
                return Some(Kept {
                    by: "open-task",
                    task: Some(task.clone()),
                });
            }
            if active_runs.contains(name) {
                return Some(Kept {
                    by: "active-job",
                    task: None,
                });
            }
            referenced(&refs, name)
        });
        for (name, time) in names {
            let fingerprint = read_json(&folder.join(&name).join("verify.json"))
                .and_then(|record| record["fingerprint"].as_str().map(str::to_owned));
            if let Some(fingerprint) = fingerprint {
                info.insert(name, (time, fingerprint));
            }
        }
        keep_newer_evidence(&info, &mut survivors, &mut listed, &mut kept);
        surviving_runs.extend(survivors);
        runs_listed = listed;
        runs_folder = Some(l.folder);
    }

    // Jobs.
    let mut jobs_listed = vec![];
    if let Some(l) = &jobs_listing {
        for link in &l.links {
            kept.push((link.clone(), unreadable()));
        }
        let mut names = vec![];
        for name in &l.folders {
            if !l.folder.join(name).join("status.json").exists() {
                continue;
            }
            match stamp(name, "job-") {
                Some(time) => names.push((name.clone(), time)),
                None => kept.push((name.clone(), unreadable())),
            }
        }
        let folder = l.folder.clone();
        let (_, listed) = select(names, o.jobs_keep, &mut kept, |name| {
            let active = Kept {
                by: "active-job",
                task: None,
            };
            if active_job.as_deref() == Some(name) || active_unreadable {
                return Some(active);
            }
            let Some(state) = read_json(&folder.join(name).join("status.json")) else {
                return Some(unreadable());
            };
            match state["status"].as_str() {
                Some("passed" | "failed" | "blocked" | "cancelled") => {}
                Some("running")
                    if !crate::jobs::alive(state["owner_pid"].as_i64().unwrap_or(0)) => {}
                _ => return Some(active),
            }
            if runs_unknown {
                return Some(unreadable());
            }
            if job_runs(&state).iter().any(|r| surviving_runs.contains(r)) {
                return Some(Kept {
                    by: "kept-run",
                    task: None,
                });
            }
            referenced(&refs, name)
        });
        jobs_listed = listed;
    }

    // Iterations.
    let mut iterations_listed = vec![];
    let mut iterations_folder = None;
    if let Some(l) = listing(&runtime, "iterations") {
        for link in &l.links {
            kept.push((link.clone(), unreadable()));
        }
        let mut names = vec![];
        for name in &l.folders {
            match stamp(name, "iteration-") {
                Some(time) => names.push((name.clone(), time)),
                None => kept.push((name.clone(), unreadable())),
            }
        }
        let folder = l.folder.clone();
        let (_, listed) = select(names, o.iterations_keep, &mut kept, |name| {
            // An iteration still being written has no report yet.
            if read_json(&folder.join(name).join("iteration.json")).is_none() {
                return Some(unreadable());
            }
            referenced(&refs, name)
        });
        iterations_listed = listed;
        iterations_folder = Some(l.folder);
    }

    // Edit-call and command folders, by age.
    let now = SystemTime::now();
    let by_age = |kind: &str, days: u64| -> (Option<PathBuf>, Vec<String>) {
        let Some(l) = listing(&runtime, kind) else {
            return (None, vec![]);
        };
        let limit = Duration::from_secs(days * 24 * 60 * 60);
        let listed = l
            .folders
            .iter()
            .filter(|name| {
                newest_time(&l.folder.join(name))
                    .and_then(|time| now.duration_since(time).ok())
                    .is_some_and(|age| age > limit)
            })
            .cloned()
            .collect();
        (Some(l.folder), listed)
    };
    let (edit_folder, edit_listed) = by_age("edit-calls", o.edit_calls_days);
    let (command_folder, command_listed) = by_age("commands", o.commands_days);

    // Activity rotation.
    let activity = runtime.join("activity.jsonl");
    let bytes = fs::metadata(&activity).map(|m| m.len()).unwrap_or(0);
    let task_open =
        runtime.join("active-task.json").exists() || !open.is_empty() || draft_unreadable;
    let over = o.activity_max_bytes.is_some_and(|max| bytes > max);
    let mut activity_json = json!({"rotate": false, "bytes": bytes});
    let mut activity_line = format!("activity: {bytes} bytes, not rotated");
    if over && task_open {
        activity_json["skipped"] = json!("open task");
        activity_line = format!("activity: {bytes} bytes, not rotated (open task)");
    } else if over {
        let date = utc_date(now);
        let mut name = format!("activity.jsonl.{date}");
        let mut n = 1;
        while runtime.join(&name).exists() {
            name = format!("activity.jsonl.{date}-{n}");
            n += 1;
        }
        activity_json["rotate"] = json!(true);
        if o.apply {
            match rotate(&activity, &runtime.join(&name)) {
                Ok(()) => activity_line = format!("activity: {bytes} bytes, rotated to {name}"),
                Err(e) => {
                    activity_json["rotate"] = json!(false);
                    eprintln!("prune: activity not rotated: {e}");
                }
            }
        } else {
            activity_line = format!("activity: {bytes} bytes, would rotate to {name}");
        }
    }

    // Removal: a failure keeps the entry and is reported; it never fails the command.
    let mut groups = vec![
        ("run", "runs", runs_folder, runs_listed),
        ("job", "jobs", jobs_listing.map(|l| l.folder), jobs_listed),
        (
            "iteration",
            "iterations",
            iterations_folder,
            iterations_listed,
        ),
        ("edit-call", "edit_calls", edit_folder, edit_listed),
        ("command", "commands", command_folder, command_listed),
    ];
    if o.apply {
        for (kind, _, folder, listed) in &mut groups {
            let Some(folder) = folder else { continue };
            listed.retain(|name| match remove(folder, name) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("prune: kept {kind} {name}: {e}");
                    false
                }
            });
        }
    }

    if o.json {
        let mut out = json!({"applied": o.apply, "activity": activity_json});
        for (_, key, _, listed) in &groups {
            out[*key] = json!(listed);
        }
        out["kept_because_referenced"] = kept
            .iter()
            .map(|(item, k)| {
                let mut row = json!({"item": item, "by": k.by});
                if let Some(task) = &k.task {
                    row["task"] = json!(task);
                }
                row
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let verb = if o.apply { "removed" } else { "would remove" };
        for (kind, _, _, listed) in &groups {
            for name in listed {
                println!("prune: {verb} {kind} {name}");
            }
        }
        println!("{activity_line}");
    }
    Ok(0)
}

/// Rename the activity log under its own lock, the one `append_row` takes.
fn rotate(activity: &Path, target: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.append(true);
    // As in `append_row`: Windows locks only through a handle with read or write access.
    #[cfg(windows)]
    options.read(true);
    let file = options.open(activity)?;
    file.lock_exclusive()?;
    let renamed = fs::rename(activity, target);
    FileExt::unlock(&file)?;
    Ok(renamed?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rotation takes the lock that appends take, then renames the log.
    #[test]
    fn rotate_moves_the_activity_log_under_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (activity, target) = (
            dir.path().join("activity.jsonl"),
            dir.path().join("old.jsonl"),
        );
        fs::write(&activity, "{}\n").unwrap();
        rotate(&activity, &target).unwrap();
        assert!(!activity.exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "{}\n");
    }

    #[test]
    fn utc_date_matches_known_days() {
        assert_eq!(utc_date(UNIX_EPOCH), "19700101");
        assert_eq!(
            utc_date(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "20000229"
        );
        assert_eq!(
            utc_date(UNIX_EPOCH + Duration::from_secs(1_798_761_599)),
            "20261231"
        );
    }

    #[test]
    fn a_newer_run_with_the_fingerprint_of_a_kept_run_is_kept() {
        let info: BTreeMap<String, (u128, String)> = [
            ("run-1", 1, "a"),
            ("run-2", 2, "a"),
            ("run-3", 3, "b"),
            ("run-4", 4, "b"),
            ("run-5", 5, "c"),
        ]
        .into_iter()
        .map(|(name, time, hash)| (name.to_owned(), (time, hash.to_owned())))
        .collect();
        // run-2 is kept; run-1 is older, so it goes. run-4 follows run-3 only if run-3 is kept.
        let mut survivors = vec!["run-2".to_owned()];
        let mut listed: Vec<String> = ["run-1", "run-3", "run-4", "run-5"]
            .map(str::to_owned)
            .to_vec();
        let mut kept = vec![];
        keep_newer_evidence(&info, &mut survivors, &mut listed, &mut kept);
        assert_eq!(listed, ["run-1", "run-3", "run-4", "run-5"]);
        assert!(kept.is_empty());
        let mut survivors = vec!["run-1".to_owned(), "run-3".to_owned()];
        let mut listed: Vec<String> = ["run-2", "run-4", "run-5"].map(str::to_owned).to_vec();
        keep_newer_evidence(&info, &mut survivors, &mut listed, &mut kept);
        assert_eq!(listed, ["run-5"]);
        assert_eq!(survivors, ["run-1", "run-3", "run-2", "run-4"]);
        assert!(kept.iter().all(|(_, k)| k.by == "newer-evidence"));
    }

    #[test]
    fn identifiers_find_ids_inside_paths() {
        let found: Vec<_> =
            identifiers("runs/run-12-3/verify.json iteration-9 job-1-2 run-x rerun-5").collect();
        assert_eq!(found, vec!["run-12-3", "iteration-9", "job-1-2"]);
    }
}
