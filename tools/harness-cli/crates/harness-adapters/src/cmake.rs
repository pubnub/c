//! Bounded edit-loop configure/build/test, deliberately ineligible for completion evidence.
use fs2::FileExt;
use harness_core::*;
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Run one configured CMake lane with explicit build target and CTest selection.
/// Ignores final-profile consumers, drift and lint stages; records no coverage labels.
pub fn iterate(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let profile = value(args, "--profile").ok_or("iterate requires --profile")?;
    let target = value(args, "--target").ok_or("iterate requires --target")?;
    let tests = value(args, "--tests").ok_or("iterate requires --tests")?;
    if target.is_empty()
        || !target
            .chars()
            .all(|x| x.is_ascii_alphanumeric() || "_-".contains(x))
    {
        return Err("target must be a literal CMake target name".into());
    }
    regex::Regex::new(&tests)?;
    let jobs = match value(args, "--jobs") {
        Some(v) => v.parse::<usize>()?,
        None => default_jobs(),
    };
    if jobs == 0 || jobs > 64 {
        return Err("jobs must be 1..64".into());
    }
    let (builds, test_stages) = iterate_stages(c, &profile)?;
    if builds.len() != 1 || test_stages.len() != 1 {
        let lanes = iterable_profiles(c);
        return Err(format!(
            "iterate needs one CMake build and one primary test stage, and profile {profile} has {} build and {} test stages; choose a single-lane profile: {}. `plan --all --summary --json` marks them with iterable=true",
            builds.len(),
            test_stages.len(),
            if lanes.is_empty() { "none configured".to_owned() } else { lanes.join(", ") }
        )
        .into());
    }
    fs::create_dir_all(harness_core::state::directory(root))?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(harness_core::state::directory(root).join("verify.lock"))?;
    lock.try_lock_exclusive()
        .map_err(|_| "another verification owns this checkout")?;
    let id = format!(
        "iteration-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    let dir = harness_core::state::directory(root)
        .join("iterations")
        .join(&id);
    fs::create_dir_all(&dir)?;
    let mut build = c.stages[&builds[0]].clone();
    if build.needs.len() != 1 {
        return Err("iteration build needs exactly one configure stage".into());
    }
    let mut configure = c.stages[&build.needs[0]].clone();
    configure.coverage.clear();
    build.argv.extend(["--target".into(), target.clone()]);
    build.coverage.clear();
    let mut test = c.stages[&test_stages[0]].clone();
    test.coverage.clear();
    if let Some(at) = test.argv.iter().position(|s| s == "--exclude-tests") {
        test.argv.drain(at..(at + 2).min(test.argv.len()));
    }
    if let Some(at) = test.argv.iter().position(|s| s == "--tests") {
        test.argv.drain(at..(at + 2).min(test.argv.len()));
    }
    test.argv.extend(["--tests".into(), tests.clone()]);
    // The tree before and after the stages; Red evidence binds the run to it (`task-red`).
    let tree_before = harness_core::tree_state(root)?;
    let mut results = vec![];
    for (name, stage) in [("configure", configure), ("build", build), ("test", test)] {
        let result = process::run(name, &stage, root, &dir, jobs);
        let passed = result.status == "passed";
        println!(
            "{} {name} {:.2}s",
            result.status.to_uppercase(),
            result.seconds
        );
        results.push(result);
        if !passed {
            break;
        }
    }
    let passed = results.len() == 3 && results.iter().all(|s| s.status == "passed");
    let tree_after = harness_core::tree_state(root)?;
    let report = json!({"iteration":id,"profile":profile,"target":target,"tests":tests,"passed":passed,"completion_evidence":false,"coverage":[],"stages":results,"tree_before":tree_before,"tree_after":tree_after});
    write_json(&dir.join("iteration.json"), &report)?;
    println!(
        "{} iteration={id}; completion_evidence=false; report={}",
        if passed { "PASSED" } else { "FAILED" },
        dir.join("iteration.json").display()
    );
    Ok(if passed { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multi_lane_profile_is_refused_with_the_single_lane_profiles_named() {
        let dir = tempfile::tempdir().unwrap();
        let mut stages = serde_json::Map::new();
        let mut profiles = serde_json::Map::new();
        for lane in ["socket", "curl"] {
            stages.insert(
                format!("{lane}-configure"),
                json!({"argv":["cmake","-S","."]}),
            );
            stages.insert(
                format!("{lane}-build"),
                json!({"argv":["cmake","--build","b"],"needs":[format!("{lane}-configure")]}),
            );
            stages.insert(
                format!("{lane}-test"),
                json!({"argv":["cmake","--x","test"],"needs":[format!("{lane}-build")]}),
            );
            profiles.insert(
                lane.to_owned(),
                json!([format!("{lane}-build"), format!("{lane}-test")]),
            );
        }
        profiles.insert("phase".to_owned(), json!(["socket-test", "curl-test"]));
        let config =
            json!({"version":1,"completion_profile":"phase","profiles":profiles,"stages":stages});
        // Deserialized directly: `config::load` would follow HARNESS_CONFIG to the real policy.
        let c: Config = serde_json::from_value(config).unwrap();
        assert_eq!(iterable_profiles(&c), ["curl", "socket"]);
        let args: Vec<String> = ["--profile", "phase", "--target", "app", "--tests", "x"]
            .map(String::from)
            .to_vec();
        let error = iterate(dir.path(), &c, &args).unwrap_err().to_string();
        assert!(
            error.contains("choose a single-lane profile: curl, socket"),
            "{error}"
        );
        assert!(error.contains("iterable=true"), "{error}");
    }
}
