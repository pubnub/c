//! Command drift: compare each mapped adapter plan with the CI command it must mirror.
//! Report only. Results never change self-check readiness.
use crate::{plan, Request};
use harness_core::model::CommandMapping;
use serde_json::{json, Value};
use std::{fs, path::Path};
use yaml_rust2::YamlLoader;

/// Check every mapping. An empty mapping list reports zero checks.
pub fn check(root: &Path, mappings: &[CommandMapping]) -> Value {
    let results: Vec<Value> = mappings.iter().map(|m| check_one(root, m)).collect();
    let drift = results.iter().filter(|r| r["status"] != "match").count();
    json!({
        "checked": results.len(),
        "drift": drift,
        "results": results,
        "note": "Report only; readiness is unchanged. Operations without a mapping are not checked.",
    })
}

fn check_one(root: &Path, m: &CommandMapping) -> Value {
    match evaluate(root, m) {
        Ok(findings) if findings.is_empty() => {
            json!({"id": m.id, "status": "match", "findings": []})
        }
        Ok(findings) => json!({"id": m.id, "status": "drift", "findings": findings}),
        Err(error) => json!({"id": m.id, "status": "blocked", "findings": [error]}),
    }
}

fn evaluate(root: &Path, m: &CommandMapping) -> Result<Vec<String>, String> {
    let source = harness_core::identity::local(root, &m.source)?;
    let text = fs::read_to_string(&source)
        .map_err(|e| format!("CI source {} unreadable: {e}", m.source))?;
    let runs = ci_runs(&text).map_err(|e| format!("CI source {} is not YAML: {e}", m.source))?;
    let expected = normalize(&m.expect);
    let mut findings = vec![];
    if !runs.iter().any(|run| contains_command(run, &expected)) {
        findings.push(format!(
            "CI source {} has no run step containing: {expected}",
            m.source
        ));
    }
    let request: Request = serde_json::from_value(
        json!({"adapter": m.adapter, "operation": m.operation, "options": m.options}),
    )
    .map_err(|e| format!("mapping {}: {e}", m.id))?;
    let planned: Vec<String> = plan(root, &request)?
        .into_iter()
        .flat_map(|step| step.argv)
        .collect();
    let want = flags(&tokens(&expected));
    let have = flags(&planned);
    for (name, value) in &want {
        let present = have
            .iter()
            .any(|(n, v)| n == name && (value.is_none() || v == value));
        if !present && !m.allowed_missing.contains(name) {
            findings.push(format!("planned command lacks {}", render(name, value)));
        }
    }
    for (name, value) in &have {
        let expected_has = want.iter().any(|(n, _)| n == name);
        if !expected_has && !m.allowed_extra.contains(name) {
            findings.push(format!(
                "planned command adds {} not in CI",
                render(name, value)
            ));
        }
    }
    Ok(findings)
}

/// Every `run` string of every job step, normalized. Other YAML keys are ignored.
fn ci_runs(text: &str) -> Result<Vec<String>, String> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    let mut runs = vec![];
    let Some(doc) = docs.first() else {
        return Ok(runs);
    };
    if let Some(jobs) = doc["jobs"].as_hash() {
        for (_, job) in jobs {
            for step in job["steps"].as_vec().into_iter().flatten() {
                if let Some(run) = step["run"].as_str() {
                    runs.push(normalize(run));
                }
            }
        }
    }
    Ok(runs)
}

/// Remove quotes and collapse whitespace so layout and quoting do not decide a match.
fn normalize(text: &str) -> String {
    text.replace(['"', '\''], "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whole-command containment: the expected words must appear as a contiguous word run.
fn contains_command(run: &str, expected: &str) -> bool {
    format!(" {run} ").contains(&format!(" {expected} "))
}

fn tokens(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_string).collect()
}

/// Flag name with optional value. `--name=value` and `--name value` are the same pair.
fn flags(tokens: &[String]) -> Vec<(String, Option<String>)> {
    let mut out = vec![];
    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        i += 1;
        if !token.starts_with('-') || token == "--" {
            continue;
        }
        if let Some((name, value)) = token.split_once('=') {
            out.push((name.to_string(), Some(value.to_string())));
        } else if i < tokens.len() && !tokens[i].starts_with('-') {
            out.push((token.clone(), Some(tokens[i].clone())));
            i += 1;
        } else {
            out.push((token.clone(), None));
        }
    }
    out
}

fn render(name: &str, value: &Option<String>) -> String {
    match value {
        Some(v) => format!("{name}={v}"),
        None => name.to_string(),
    }
}
