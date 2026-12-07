//! Explicit JSON Schema and semantic policy validation without executing configured commands.
use crate::{config, Result};
use serde_json::{json, Value};
use std::{fs, path::Path};

/// Validate a result document against one embedded JSON Schema; an empty list means valid.
/// Used by contract tests so schema names stay tied to real command output.
pub fn validate_instance(schema: &Value, instance: &Value) -> Result<Vec<String>> {
    let validator = jsonschema::validator_for(schema)?;
    Ok(validator
        .iter_errors(instance)
        .map(|error| format!("{}: {error}", error.instance_path))
        .collect())
}

/// Validate the root policy, permitted include fragments and expanded stages, then graph semantics.
/// The embedded schema uses local references only; remote retrieval support is disabled.
pub fn check(root: &Path) -> Result<Value> {
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/repository.schema.json"))?;
    let validator = jsonschema::validator_for(&schema)?;
    let mut fragment_schema = schema.clone();
    fragment_schema["$id"] = json!("urn:harness:policy-fragment:1");
    fragment_schema["required"] = json!([]);
    fragment_schema["properties"]
        .as_object_mut()
        .unwrap()
        .retain(|key, _| {
            [
                "stages",
                "stage_templates",
                "stage_instances",
                "command_mapping",
            ]
            .contains(&key.as_str())
        });
    let fragment_validator = jsonschema::validator_for(&fragment_schema)?;
    let mut errors = Vec::new();
    let mut checked = Vec::new();
    let policy = config::policy_path(root);
    let raw: Value = serde_json::from_slice(&fs::read(&policy)?)?;
    for error in validator.iter_errors(&raw) {
        errors.push(json!({"file":policy,"instance_path":error.instance_path.to_string(),"schema_path":error.schema_path.to_string(),"message":error.to_string()}));
    }
    checked.push(policy.clone());
    // Do not resolve malformed includes before reporting root-schema errors.
    if errors.is_empty() {
        match config::policy_sources(root) {
            Ok(paths) => {
                for path in paths.iter().skip(1) {
                    let fragment: Value = serde_json::from_slice(&fs::read(path)?)?;
                    for error in fragment_validator.iter_errors(&fragment) {
                        errors.push(json!({"file":path,"instance_path":error.instance_path.to_string(),"schema_path":error.schema_path.to_string(),"message":error.to_string()}));
                    }
                    checked.push(path.clone());
                }
            }
            Err(error) => errors.push(json!({"file":policy,"message":error.to_string()})),
        }
    }
    if errors.is_empty() {
        match config::document(root) {
            Ok(expanded) => {
                for error in validator.iter_errors(&expanded) {
                    errors.push(json!({"file":"expanded-policy","instance_path":error.instance_path.to_string(),"schema_path":error.schema_path.to_string(),"message":error.to_string()}));
                }
                if errors.is_empty() {
                    match config::load(root) {
                        Ok(loaded) => {
                            // A required label that no profile supplies makes every task of that
                            // kind permanently unready; report it as a policy error.
                            match crate::discovery::coverage_suppliers(&loaded) {
                                Ok(suppliers) => {
                                    for (kind, label) in
                                        crate::discovery::unsupplied_required_labels(
                                            &loaded, &suppliers,
                                        )
                                    {
                                        errors.push(json!({"file":"expanded-policy","message":format!("task type {kind} requires coverage label {label} that no profile supplies")}));
                                    }
                                }
                                Err(error) => errors.push(
                                    json!({"file":"expanded-policy","message":error.to_string()}),
                                ),
                            }
                        }
                        Err(error) => errors
                            .push(json!({"file":"expanded-policy","message":error.to_string()})),
                    }
                }
            }
            Err(error) => {
                errors.push(json!({"file":"expanded-policy","message":error.to_string()}))
            }
        }
    }
    Ok(
        json!({"schema_version":1,"kind":"configuration_validation","valid":errors.is_empty(),"checked_files":checked,"errors":errors,"checks":["json-schema","include-fragments","expanded-stages","runtime-policy-and-dependency-graph"],"note":"Configuration validity only; no configured checks, builds or tests were executed."}),
    )
}

/// Print a compact result. Invalid policy returns 1; malformed JSON or unreadable inputs return 2.
pub fn command(root: &Path, args: &[String]) -> Result<i32> {
    if !args.is_empty() && args != ["--json"] {
        return Err("check config accepts only --json".into());
    }
    let value = check(root)?;
    let valid = value["valid"] == true;
    if args.is_empty() {
        println!(
            "{} configuration schema and dependency graph",
            if valid { "PASSED" } else { "FAILED" }
        );
        if !valid {
            println!("{}", value["errors"]);
        }
    } else {
        println!("{value}");
    }
    Ok(i32::from(!valid))
}
