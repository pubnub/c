//! Repository policy loading and stage dependency validation.
//!
//! Private runner implementation; invoked by CLI dispatch rather than a public library API.

use super::*;

/// Platform instruction for putting a tool on PATH instead of pinning its path in policy.
fn path_on_path_hint() -> &'static str {
    match env::consts::OS {
        "windows" => {
            "add the tool's folder to the user PATH environment variable, then open a new terminal"
        }
        "macos" => {
            "add the tool's folder to PATH in your shell profile (export PATH=\"DIR:$PATH\"), then open a new shell"
        }
        _ => {
            "add the tool's folder to PATH in your shell profile (export PATH=\"DIR:$PATH\"), then open a new shell"
        }
    }
}

/// Deserialize repository policy and validate stage definitions, dependencies and discovery rules.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
pub fn load(root: &Path) -> Result<Config> {
    let c: Config = serde_json::from_value(document(root)?)?;
    if c.version != 1 {
        return Err("unsupported harness config version".into());
    }
    for (id, s) in &c.stages {
        if !id
            .chars()
            .all(|x| x.is_ascii_alphanumeric() || x == '-' || x == '_')
            || s.argv.is_empty()
            || s.timeout_seconds == 0
        {
            return Err(format!("invalid stage {id}").into());
        }
        for dep in &s.needs {
            if !c.stages.contains_key(dep) {
                return Err(format!("unknown dependency {dep}").into());
            }
        }
    }
    for path in &c.fingerprint_files {
        let selected = crate::identity::local(root, path)?;
        if selected.exists() && !selected.is_file() {
            return Err("fingerprint_files entries must be files".into());
        }
    }
    for (name, value) in &c.adapter_tools {
        if value.is_empty()
            || value == "."
            || value == ".."
            || value.contains('/')
            || value.contains('\\')
        {
            return Err(format!(
                "adapter_tools.{name} must be a tool name, not a path ({value}); {}",
                path_on_path_hint()
            )
            .into());
        }
    }
    select(&c, &c.completion_profile)?;
    for policy in c.task_types.values() {
        if let Some(profile) = &policy.completion_profile {
            select(&c, profile)?;
        }
    }
    discovery::validate(&c)?;
    for profile in c.profiles.keys() {
        select(&c, profile)?;
    }
    Ok(c)
}
/// CMake build stages and primary test stages of `profile`, as `iterate` picks its one lane.
///
/// # Parameters
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
pub fn iterate_stages(c: &Config, profile: &str) -> Result<(Vec<String>, Vec<String>)> {
    let selected = select(c, profile)?;
    let builds = selected
        .iter()
        .filter(|id| c.stages[*id].argv.get(1).is_some_and(|s| s == "--build"))
        .cloned()
        .collect();
    let tests = selected
        .iter()
        .filter(|id| {
            id.ends_with("-test") && c.stages[*id].argv.get(2).is_some_and(|s| s == "test")
        })
        .cloned()
        .collect();
    Ok((builds, tests))
}

/// Profiles with exactly one CMake build stage and one primary test stage, which `iterate` accepts.
///
/// # Parameters
/// - `c`: Loaded repository policy.
pub fn iterable_profiles(c: &Config) -> Vec<String> {
    c.profiles
        .keys()
        .filter(|name| {
            iterate_stages(c, name)
                .is_ok_and(|(builds, tests)| builds.len() == 1 && tests.len() == 1)
        })
        .cloned()
        .collect()
}

/// Expand a profile to its transitive stage dependencies, rejecting missing stages and cycles.
///
/// # Parameters
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
pub fn select(c: &Config, profile: &str) -> Result<BTreeSet<String>> {
    /// Visit stage dependencies depth-first, tracking the recursion stack to reject cycles.
    ///
    /// # Parameters
    /// - `c`: Loaded repository policy.
    /// - `id`: Stage or rule identifier.
    /// - `active`: DFS recursion stack used to detect dependency cycles.
    /// - `done`: Stage IDs already fully visited.
    fn visit(
        c: &Config,
        id: &str,
        active: &mut BTreeSet<String>,
        done: &mut BTreeSet<String>,
    ) -> Result<()> {
        if done.contains(id) {
            return Ok(());
        }
        if !active.insert(id.into()) {
            return Err(format!("dependency cycle at {id}").into());
        }
        let stage = c
            .stages
            .get(id)
            .ok_or_else(|| format!("unknown stage {id}"))?;
        for dep in &stage.needs {
            visit(c, dep, active, done)?;
        }
        active.remove(id);
        done.insert(id.into());
        Ok(())
    }
    let mut done = BTreeSet::new();
    for id in c
        .profiles
        .get(profile)
        .ok_or_else(|| format!("unknown profile {profile}"))?
    {
        visit(c, id, &mut BTreeSet::new(), &mut done)?;
    }
    if done.is_empty() {
        return Err("empty profile is not verification".into());
    }
    Ok(done)
}

/// Resolve explicit policy selection without recursive search. Relative paths use the checkout root.
pub fn policy_path(root: &Path) -> PathBuf {
    root.join(env::var_os("HARNESS_CONFIG").unwrap_or_else(|| "tools/harness/harness.json".into()))
}

/// Resolve explicit policy fragments relative to the selected policy, without recursion.
pub fn policy_sources(root: &Path) -> Result<Vec<PathBuf>> {
    let main = policy_path(root);
    let value: Value = serde_json::from_slice(&fs::read(&main)?)?;
    let mut paths = vec![main.clone()];
    if let Some(includes) = value.get("includes") {
        for name in includes.as_array().ok_or("includes must be an array")? {
            let rel = Path::new(name.as_str().ok_or("include must be a string")?);
            if rel
                .components()
                .any(|p| !matches!(p, std::path::Component::Normal(_)))
            {
                return Err("includes must be relative paths without parent traversal".into());
            }
            let path = main.parent().ok_or("policy has no parent")?.join(rel);
            if paths.contains(&path) {
                return Err("duplicate policy include".into());
            }
            paths.push(path);
        }
    }
    Ok(paths)
}
/// Hash canonical serialized JSON, independent of input indentation and key ordering. On the
/// expanded policy (`document`) this is the `policy_hash` that `task-plan` binds and that the
/// `hook:session-start` receipt records.
pub fn policy_digest(value: &Value) -> Result<String> {
    Ok(lower_hex(Sha256::digest(serde_json::to_vec(value)?)))
}

/// Expand stage templates before strict policy validation. Whole `{{key}}` values preserve JSON types;
/// a list bound to an array item that is exactly `{{key}}` is spliced into that array; embedded
/// bindings require strings. Duplicate definitions and unresolved bindings fail closed.
pub fn document(root: &Path) -> Result<Value> {
    fn merge(target: &mut Value, fragment: Value) -> Result<()> {
        for (key, entries) in fragment.as_object().ok_or("fragment must be an object")? {
            if key == "command_mapping" {
                let rows = entries
                    .as_array()
                    .ok_or("command_mapping must be an array")?;
                let list = target
                    .as_object_mut()
                    .ok_or("policy must be an object")?
                    .entry("command_mapping")
                    .or_insert_with(|| json!([]));
                list.as_array_mut()
                    .ok_or("command_mapping must be an array")?
                    .extend(rows.iter().cloned());
                continue;
            }
            if !["stages", "stage_templates", "stage_instances"].contains(&key.as_str()) {
                return Err(format!("unsupported fragment field {key}").into());
            }
            if target.get(key).is_none() {
                target[key] = json!({});
            }
            let map = target[key]
                .as_object_mut()
                .ok_or("stage maps must be objects")?;
            for (name, value) in entries.as_object().ok_or("stage maps must be objects")? {
                if map.insert(name.clone(), value.clone()).is_some() {
                    return Err(format!("duplicate policy definition {name}").into());
                }
            }
        }
        Ok(())
    }
    fn bind(v: &Value, b: &serde_json::Map<String, Value>) -> Result<Value> {
        match v {
            Value::String(s) => {
                if let Some(key) = s.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")) {
                    if let Some(value) = b.get(key) {
                        return Ok(value.clone());
                    }
                }
                let mut text = s.clone();
                for (key, value) in b {
                    if let Some(value) = value.as_str() {
                        text = text.replace(&format!("{{{{{key}}}}}"), value);
                    }
                }
                if text.contains("{{") {
                    return Err(format!("unresolved template binding: {text}").into());
                }
                Ok(json!(text))
            }
            // A list bound to an item that is exactly `{{key}}` is spliced into this list.
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let whole = item
                        .as_str()
                        .and_then(|s| s.strip_prefix("{{"))
                        .and_then(|s| s.strip_suffix("}}"))
                        .is_some_and(|key| b.contains_key(key));
                    match bind(item, b)? {
                        Value::Array(list) if whole => out.extend(list),
                        value => out.push(value),
                    }
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => Ok(Value::Object(
                map.iter()
                    .map(|(key, value)| Ok((key.clone(), bind(value, b)?)))
                    .collect::<Result<_>>()?,
            )),
            _ => Ok(v.clone()),
        }
    }
    let paths = policy_sources(root)?;
    let mut doc: Value = serde_json::from_slice(&fs::read(&paths[0])?)?;
    doc.as_object_mut()
        .ok_or("policy must be an object")?
        .remove("includes");
    for path in paths.iter().skip(1) {
        merge(&mut doc, serde_json::from_slice(&fs::read(path)?)?)?;
    }
    let templates = doc
        .as_object_mut()
        .unwrap()
        .remove("stage_templates")
        .unwrap_or(json!({}));
    let instances = doc
        .as_object_mut()
        .unwrap()
        .remove("stage_instances")
        .unwrap_or(json!({}));
    for (name, instance) in instances
        .as_object()
        .ok_or("stage_instances must be an object")?
    {
        if instance.as_object().is_none_or(|v| {
            v.keys()
                .any(|k| k != "template" && k != "bindings" && k != "description")
        }) {
            return Err("invalid stage instance fields".into());
        }
        let template = instance["template"]
            .as_str()
            .ok_or("instance needs template name")?;
        let body = templates.get(template).ok_or("unknown stage template")?;
        let bindings = instance["bindings"]
            .as_object()
            .ok_or("instance needs bindings object")?;
        let mut value = bind(body, bindings)?;
        if let Some(description) = instance.get("description") {
            if !description.is_string() {
                return Err("stage instance description must be a string".into());
            }
            value["description"] = description.clone();
        }
        let stages = doc["stages"]
            .as_object_mut()
            .ok_or("stages must be an object")?;
        if stages.insert(name.clone(), value).is_some() {
            return Err(format!("duplicate expanded stage {name}").into());
        }
    }
    normalize_profiles(&mut doc)?;
    Ok(doc)
}

/// Accept legacy stage arrays and inline profile guidance, then use one internal representation.
/// Inline metadata wins over legacy profile_info for the same field; omitted fields inherit it.
fn normalize_profiles(doc: &mut Value) -> Result<()> {
    let profiles = doc["profiles"]
        .as_object()
        .ok_or("profiles must be an object")?
        .clone();
    for (name, value) in profiles {
        if value.is_array() {
            continue;
        }
        let object = value
            .as_object()
            .ok_or("profile must be a stage array or object")?;
        if object.keys().any(|k| {
            !["stages", "description", "when", "limitations", "run_mode"].contains(&k.as_str())
        }) {
            return Err(format!("unknown field in profile {name}").into());
        }
        let stages = object
            .get("stages")
            .filter(|v| v.is_array())
            .ok_or("profile object requires stages array")?;
        if doc.get("profile_info").is_none() {
            doc["profile_info"] = json!({});
        }
        let info = doc["profile_info"]
            .as_object_mut()
            .ok_or("profile_info must be an object")?
            .entry(name.clone())
            .or_insert_with(|| json!({"description":"", "when":"", "limitations":[]}));
        if !info.is_object() {
            return Err("profile_info entry must be an object".into());
        }
        for key in ["description", "when", "limitations", "run_mode"] {
            if let Some(value) = object.get(key) {
                info[key] = value.clone();
            }
        }
        doc["profiles"][&name] = stages.clone();
    }
    Ok(())
}
