//! Dependency-inverted language, repository and client interfaces.
use crate::*;
use std::sync::OnceLock;
/// Language tool plans/reports; never implements a separate task or evidence engine.
pub trait LanguageAdapter: Sync + Send {
    fn command(&self, root: &Path, args: &[String]) -> Result<i32>;
    fn describe(&self, _: &str) -> Option<Value> {
        None
    }
    fn check(&self, _: &Path, _: &[String], _: &[String]) -> Option<Result<i32>> {
        None
    }
    fn prerequisites(
        &self,
        _: &Path,
        _: &Stage,
        _: &mut BTreeMap<String, bool>,
        _: &mut BTreeMap<String, Value>,
    ) -> Result<()> {
        Ok(())
    }
    fn focused(&self, _: &Stage, _: &str) -> Option<Result<Stage>> {
        None
    }
    fn owned_directory(&self, _: &Stage, _: &str) -> bool {
        false
    }
    fn iterate(&self, root: &Path, c: &Config, args: &[String]) -> Result<i32>;
    /// Compare mapped adapter plans with CI commands; report only. Null when no language installed.
    fn command_drift(&self, _: &Path, _: &Config) -> Value {
        Value::Null
    }
}
/// Project semantics and tool-installation policy stay outside the generic core.
pub trait RepositoryAdapter: Sync + Send {
    fn handles(&self, _: &str, _: &[String]) -> bool {
        true
    }
    fn name(&self) -> &'static str {
        "repository"
    }
    fn capabilities(&self) -> Value {
        json!({"name":self.name(),"commands":[]})
    }
    fn check(&self, root: &Path, args: &[String], roots: &[String]) -> Result<i32>;
    fn prerequisites(
        &self,
        _: &Path,
        _: &Stage,
        _: &mut BTreeMap<String, bool>,
        _: &mut BTreeMap<String, Value>,
    ) -> Result<()> {
        Ok(())
    }
    fn doctor_tools(&self, root: &Path, args: &[String]) -> Result<i32>;
    /// Like `doctor_tools` for `--json`: the exit code and the parsed prerequisites report, so
    /// the shared CLI can add its own tools. `None` leaves the adapter's output as printed.
    fn doctor_report(&self, root: &Path, args: &[String]) -> Result<(i32, Option<Value>)> {
        Ok((self.doctor_tools(root, args)?, None))
    }
    fn iterate(&self, root: &Path, c: &Config, args: &[String]) -> Result<i32>;
    /// Run a repository-declared passthrough operation with inherited stdio; returns its exit code.
    fn operation(&self, _: &Path, name: &str, _: &[String]) -> Result<i32> {
        Err(format!("operation {name} is not supported").into())
    }
    /// Run a passthrough operation capturing stdout; returns the exit code and stdout bytes.
    fn operation_output(&self, _: &Path, name: &str, _: &[String]) -> Result<(i32, Vec<u8>)> {
        Err(format!("operation {name} is not supported").into())
    }
    fn focused(&self, _: &Stage, _: &str) -> Option<Result<Stage>> {
        None
    }
    fn stage_environment(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
    /// Variables added to configure stages only; a variable the caller already set is kept.
    fn configure_environment(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
    /// Directories created before a configure stage that receives `configure_environment`.
    fn configure_directories(&self) -> Vec<String> {
        vec![]
    }
    fn extra_inputs(&self, _: &Path) -> Vec<String> {
        vec![]
    }
    fn help(&self) -> &str {
        ""
    }
}
/// Host-specific event translation and installation observations.
pub trait ClientAdapter: Sync + Send {
    fn name(&self) -> &'static str {
        "client"
    }
    fn hook(&self, root: &Path, c: &Config, event: &str) -> Result<i32>;
    fn degraded(&self, root: &Path, event: &str, error: &str) -> Result<i32>;
    fn self_check(&self, root: &Path, c: &Config) -> Result<Value>;
    fn ignored(&self, _: &str) -> bool {
        false
    }
}
/// What `doctor` observed in the project hooks file of one client.
pub struct HooksReport {
    /// `absent`, `unreadable` or `readable`.
    pub state: &'static str,
    /// Events with no registered harness command, in the order of the client's event table.
    pub missing: Vec<String>,
}
/// The project hooks file of one client, which `doctor` reports and repairs.
pub trait HooksSetup: Sync + Send {
    /// `cursor` or `codex`.
    fn client(&self) -> &'static str;
    /// The hooks file, relative to the checkout root.
    fn file(&self) -> &'static str;
    fn report(&self, root: &Path) -> Result<HooksReport>;
    /// Add a harness command for every missing event and return those events. Never changes
    /// another entry; an absent file is created; a file that is not readable is left as it is
    /// and an error is returned.
    fn repair(&self, root: &Path) -> Result<Vec<String>>;
}
/// List prices of one model in USD per million tokens; `None` is a price the page does not give.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rates {
    pub input: Option<f64>,
    pub output: Option<f64>,
    pub cache_read: Option<f64>,
    pub cache_write_short: Option<f64>,
    pub cache_write_long: Option<f64>,
}
/// One model row of a price page. A row with a cell that is not a price is not `valid`.
#[derive(Clone, Debug, PartialEq)]
pub struct PageRow {
    /// The model cell as the page prints it.
    pub name: String,
    pub rates: Rates,
    pub valid: bool,
}
/// What a page parser read: the rows, and whether the table had every column it needs.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    /// False when a header column is missing, so no row can be trusted.
    pub readable: bool,
    pub rows: Vec<PageRow>,
}
/// The public price page of one provider and the parser of its text.
#[derive(Clone, Copy)]
pub struct PriceSource {
    /// Label printed in the outcome, such as `Anthropic platform list prices`.
    pub provider: &'static str,
    /// Address of the page; begins with `https://`.
    pub url: &'static str,
    pub parse: fn(&str) -> Page,
}
/// The price source of one client, which the cost section of an outcome reads.
pub trait PriceSetup: Sync + Send {
    /// The client name of the usage ledger: `claude-code`, `codex` or `cursor`.
    fn client(&self) -> &'static str;
    /// The page that prices this client's models, or none when it has no price page.
    fn source(&self) -> Option<PriceSource>;
}
pub struct Services {
    pub languages: &'static dyn LanguageAdapter,
    pub client: &'static dyn ClientAdapter,
    pub hooks: &'static [&'static dyn HooksSetup],
    pub prices: &'static [&'static dyn PriceSetup],
}
static SERVICES: OnceLock<Services> = OnceLock::new();
/// Install the shared application once. Repository checks are selected from runtime policy.
pub fn install(s: Services) -> Result<()> {
    SERVICES.set(s).map_err(|_| "adapters already installed")?;
    Ok(())
}
pub fn activate(root: &Path) -> Result<()> {
    crate::repository_tool::activate(root)
}
pub fn services() -> Result<&'static Services> {
    SERVICES
        .get()
        .ok_or_else(|| "application did not install adapters".into())
}
pub fn client() -> &'static dyn ClientAdapter {
    SERVICES.get().map(|s| s.client).unwrap_or(&NONE)
}
/// The project hooks files that `doctor` reports and repairs, whatever the active client is.
pub fn hooks_setups() -> &'static [&'static dyn HooksSetup] {
    SERVICES.get().map(|s| s.hooks).unwrap_or(&[])
}
/// The price sources of every client, whatever the active client is.
pub fn price_setups() -> &'static [&'static dyn PriceSetup] {
    SERVICES.get().map(|s| s.prices).unwrap_or(&[])
}
pub fn repository() -> Option<&'static dyn RepositoryAdapter> {
    crate::repository_tool::active()
}
/// Drift report for self-check. Readiness is never derived from it.
pub fn command_drift(root: &Path, c: &Config) -> Value {
    services()
        .map(|s| s.languages.command_drift(root, c))
        .unwrap_or(Value::Null)
}
pub fn language_command(root: &Path, args: &[String]) -> Result<i32> {
    services()?.languages.command(root, args)
}
pub fn check(root: &Path, args: &[String], roots: &[String]) -> Result<i32> {
    if let Some(v) = crate::checks::dispatch(root, args, roots) {
        return v;
    }
    if let Some(repo) = repository().filter(|repo| repo.handles("check", args)) {
        return repo.check(root, args, roots);
    }
    services()?
        .languages
        .check(root, args, roots)
        .unwrap_or_else(|| Err("check is not registered; use adapter capabilities".into()))
}
pub fn focused(stage: &Stage, tests: &str) -> Option<Result<Stage>> {
    if let Some(r) = repository() {
        if let Some(s) = r.focused(stage, tests) {
            return Some(s);
        }
    }
    SERVICES
        .get()
        .and_then(|s| s.languages.focused(stage, tests))
}
pub fn iterate(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    if let Some(r) = repository().filter(|repo| repo.handles("iterate", args)) {
        return r.iterate(root, c, args);
    }
    services()?.languages.iterate(root, c, args)
}
/// True when the active repository executable declares `name` as a passthrough operation, that is
/// an operation family other than the built-in check, doctor and iterate and no shared command.
pub fn passthrough(name: &str) -> bool {
    !crate::machine::COMMANDS.contains(&name) && repository().is_some_and(|r| r.handles(name, &[]))
}
/// Forward a passthrough operation to the repository executable; its exit code is the result.
pub fn run_passthrough(root: &Path, name: &str, args: &[String]) -> Result<i32> {
    repository()
        .ok_or("repository executable is not active")?
        .operation(root, name, args)
}
/// Evaluate a tool-rule condition. True only when the operation ran, exited 0 and, when the
/// condition names a JSON key, printed an object whose key equals the required string. Any
/// failure, including an unavailable repository executable, is false so the rule denies.
pub fn condition_holds(root: &Path, cond: &crate::model::ToolCondition) -> bool {
    let Some(repo) = repository() else {
        return false;
    };
    let Ok((code, stdout)) = repo.operation_output(root, &cond.operation, &cond.argv) else {
        return false;
    };
    if code != 0 {
        return false;
    }
    let Some(key) = &cond.json_key else {
        return true;
    };
    serde_json::from_slice::<Value>(&stdout)
        .ok()
        .is_some_and(|v| v[key.as_str()].as_str() == cond.json_equals.as_deref())
}
pub fn prerequisites(
    root: &Path,
    stage: &Stage,
    checks: &mut BTreeMap<String, bool>,
    details: &mut BTreeMap<String, Value>,
) -> Result<()> {
    if let Some(r) = repository() {
        r.prerequisites(root, stage, checks, details)?;
    }
    if let Some(s) = SERVICES.get() {
        s.languages.prerequisites(root, stage, checks, details)?;
    }
    Ok(())
}
struct NoClient;
static NONE: NoClient = NoClient;
impl ClientAdapter for NoClient {
    fn name(&self) -> &'static str {
        "none"
    }
    fn hook(&self, _: &Path, _: &Config, _: &str) -> Result<i32> {
        Ok(0)
    }
    fn degraded(&self, _: &Path, _: &str, _: &str) -> Result<i32> {
        Ok(0)
    }
    fn self_check(&self, r: &Path, c: &Config) -> Result<Value> {
        Ok(
            json!({"ready":git(r,&["rev-parse","--verify","HEAD^{commit}"]).is_ok(),"client":"none","repair_extensions":c.repair_extensions,"profiles":c.profiles.keys().collect::<Vec<_>>()}),
        )
    }
}
/// For hosts that use explicit verification without a lifecycle hook protocol.
pub fn no_client() -> &'static dyn ClientAdapter {
    &NONE
}

/// Match only adapter-declared build directories already authorized by repository policy.
pub fn owns_directory(stage: &Stage, dir: &str) -> bool {
    SERVICES
        .get()
        .is_some_and(|s| s.languages.owned_directory(stage, dir))
}
