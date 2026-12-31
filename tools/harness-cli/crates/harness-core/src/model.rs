//! Language-neutral process inputs and observed results.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One direct-argv command and its prerequisites, runtime policy and optional JSON report.
pub struct Stage {
    /// Optional operator guidance; does not select or execute this stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub argv: Vec<String>,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default = "timeout_default")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub require_env: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub coverage: Vec<String>,
    pub report: Option<String>,
    /// Files the stage's own tool writes outside the run directory (placeholders expand). After
    /// the stage the runner copies each to `{run}/{stage}-{file name}`, whatever the exit status;
    /// a missing file fails the stage.
    #[serde(default)]
    pub collect: Vec<String>,
}
/// Return the default stage timeout in seconds (600).
fn timeout_default() -> u64 {
    600
}
#[derive(Clone, Debug, Serialize, Deserialize)]
/// Observed execution status, log paths, compact diagnostics and report details for one stage.
pub struct StageResult {
    pub id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub seconds: f64,
    pub stdout: String,
    pub stderr: String,
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub diagnostic_summary: crate::diagnostics::Summary,
    pub coverage: Vec<String>,
    pub details: serde_json::Value,
}
/// Stage status for a stage that ran and found nothing to analyse (for example `cpp-tidy` with no
/// changed wrapper unit). It never fails a profile and never supplies a coverage label.
pub const NOT_APPLICABLE: &str = "not_applicable";

impl StageResult {
    /// True when the stage did not fail: it passed or was not applicable.
    pub fn non_failing(&self) -> bool {
        self.status == "passed" || self.status == NOT_APPLICABLE
    }
    /// True when the stage may satisfy a coverage label. A record written before the
    /// `not_applicable` status existed marks a skipped stage as `passed` with
    /// `details.applicable == false`; that never counts either.
    pub fn counts_as_evidence(&self) -> bool {
        self.status == "passed"
            && self.details["applicable"] != serde_json::json!(false)
            && self.details["focused"] != serde_json::json!(true)
    }
}

// Serde configuration and evidence types shared by the runner and adapters.
//
// Configuration rejects unknown fields. Profiles reference stage IDs; needs define a DAG.
// Coverage labels describe checks and do not themselves implement verification.
//
// # Usage
// The CLI loads `tools/harness/harness.json`; inspect its resolved policy with `plan --all`.

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
/// One adapter plan and the CI command it mirrors. Self-check reports differences and never gates.
pub struct CommandMapping {
    pub id: String,
    pub adapter: String,
    pub operation: String,
    #[serde(default)]
    pub options: BTreeMap<String, serde_json::Value>,
    /// Repository-relative YAML CI file whose run steps must contain `expect`.
    pub source: String,
    /// CI command. Compared after removing quotes and collapsing whitespace.
    pub expect: String,
    /// Flag names the adapter plans that CI does not run; `note` gives the reason.
    #[serde(default)]
    pub allowed_extra: Vec<String>,
    /// Flag names CI runs that the adapter does not plan; `note` gives the reason.
    #[serde(default)]
    pub allowed_missing: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Repository policy loaded from tools/harness/harness.json; profile dependencies are validated before execution.
pub struct Config {
    pub version: u32,
    #[serde(default = "default_true")]
    pub client_hooks_required: bool,
    #[serde(default = "default_true")]
    pub launcher_required: bool,
    #[serde(default = "default_launcher")]
    pub launcher: String,

    #[serde(default = "default_source_roots")]
    pub source_roots: Vec<String>,
    /// Most stages one scheduling batch starts at once (1 to 8, default 2).
    #[serde(default = "default_max_parallel_stages")]
    pub max_parallel_stages: usize,
    pub completion_profile: String,
    #[serde(default)]
    pub adapter_tools: BTreeMap<String, String>,
    #[serde(default)]
    pub repository_adapter: Option<String>,
    #[serde(default)]
    pub repository_tool: Option<crate::repository_tool::ToolSpec>,
    #[serde(default)]
    pub fingerprint_files: Vec<String>,
    #[serde(default)]
    pub review_scope: Option<String>,
    #[serde(default)]
    pub owned_build_dirs: Vec<String>,
    #[serde(default)]
    pub fingerprint_env: Vec<String>,
    #[serde(default)]
    pub fingerprint_tools: Vec<String>,
    pub profiles: BTreeMap<String, Vec<String>>,
    pub stages: BTreeMap<String, Stage>,
    #[serde(default)]
    pub profile_info: BTreeMap<String, ProfileInfo>,
    #[serde(default)]
    pub recommendation_rules: Vec<RecommendationRule>,
    #[serde(default)]
    pub hooks: HookPolicy,
    #[serde(default)]
    pub task_types: BTreeMap<String, TaskPolicy>,
    /// Review scope to the agent role expected to perform it; used for receipt corroboration.
    #[serde(default)]
    pub review_roles: BTreeMap<String, String>,
    /// When true, `complete` requires a local hook receipt of the scope's role after verification.
    /// The reviewer text is read from the host transcript and digest-bound; receipt existence alone
    /// does not bind a verdict to its text.
    #[serde(default)]
    pub require_review_provenance: bool,
    /// Who grants `task-attempt --extend` for a blocked repair problem. `task-attempt` reads it at
    /// every call, so a changed value applies to open tasks at once.
    #[serde(default)]
    pub repair_extensions: RepairExtensions,
    /// Coverage-report toolchain ids that a task requirement with `coverage_mode: "gate"` accepts.
    /// Empty means no toolchain is verified, so a gate is refused. Ids come from the report's
    /// per-entry `toolchain` key.
    #[serde(default)]
    pub coverage_gate_toolchains: Vec<String>,
    /// CI commands that self-check compares with adapter plans. Empty means no drift check.
    #[serde(default)]
    pub command_mapping: Vec<CommandMapping>,
}

#[derive(Debug, Serialize, Deserialize)]
/// Verification evidence bound to a resolved baseline, input fingerprint and selected profile.
pub struct Record {
    pub version: u32,
    pub run_id: String,
    pub profile: String,
    pub base_commit: String,
    pub staged: bool,
    pub fingerprint: String,
    pub after_fingerprint: String,
    /// `tree_state` immediately before the "before" fingerprint; empty in older records.
    #[serde(default)]
    pub tree_before: String,
    /// `tree_state` immediately after the "after" fingerprint; empty in older records.
    #[serde(default)]
    pub tree_after: String,
    pub status: String,
    pub changed: Vec<String>,
    pub stages: Vec<StageResult>,
    /// True when the launcher ran this record with a binary older than the harness sources
    /// (`HARNESS_STALE_OK` in the commit hook). Such evidence is never current for completion.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale_binary: bool,
    /// Name of the client adapter that produced the record; informational, never compared.
    #[serde(default)]
    pub client: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// One host hook registration that the repository expects in its host settings.
pub struct RequiredMatcher {
    /// Host hook event name, for example PreToolUse.
    pub event: String,
    /// Substring that identifies the hook command inside the host settings.
    pub marker: String,
    /// Host tool names that the registration's matcher must include.
    pub tools: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
/// Host permission rules the repository expects in its host settings, each list compared as a set
/// of exact rule strings with the list of the same kind. Empty lists mean no check.
pub struct RequiredPermissions {
    /// Rules that must appear in the host settings' `allow` list.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Rules that must appear in the host settings' `ask` list.
    #[serde(default)]
    pub ask: Vec<String>,
    /// Rules that must appear in the host settings' `deny` list.
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
/// Repository-specific role routing, snapshots, context and edit-action configuration.
pub struct HookPolicy {
    /// Exact files and directory prefixes containing harness policy and definitions.
    #[serde(default)]
    pub control_paths: Vec<String>,
    /// Harness CLI commands denied to agents in Bash, each one or two command words, for example
    /// `adapter run`. Empty means none.
    #[serde(default)]
    pub denied_cli_commands: Vec<String>,
    /// Roles allowed to maintain control files; an empty role denotes the main conversation.
    #[serde(default)]
    pub control_editing_roles: Vec<String>,
    /// Executables required by repository-specific lifecycle hooks, checked by self-check.
    #[serde(default)]
    pub require_tools: Vec<String>,
    /// Host hook registrations the repository expects in its host settings, checked by self-check.
    #[serde(default)]
    pub required_matchers: Vec<RequiredMatcher>,
    /// Host permission rules the repository expects in its host settings, checked by self-check.
    #[serde(default)]
    pub required_permissions: RequiredPermissions,
    #[serde(default)]
    pub require_task: bool,
    #[serde(default)]
    pub session_context: String,
    /// Short rules every session and every subagent receives before its first turn: the same text
    /// for SessionStart (after `session_context`) and SubagentStart. Empty means none.
    #[serde(default)]
    pub shell_rules: String,
    #[serde(default)]
    pub verification_command: String,
    #[serde(default)]
    pub protected_prefixes: Vec<String>,
    #[serde(default)]
    pub protected_suffixes: Vec<String>,
    #[serde(default)]
    pub protected_names: Vec<String>,
    /// Folders that hold no SDK sources. When the list is not empty, a path with a protected
    /// suffix is protected in every folder except these; when it is empty, a protected suffix
    /// counts only under `protected_prefixes`.
    #[serde(default)]
    pub unprotected_prefixes: Vec<String>,
    /// Roles that change no file: every edit tool is denied for them, and a shell write outside
    /// the output folder.
    #[serde(default)]
    pub read_only_roles: Vec<String>,
    #[serde(default)]
    pub editing_roles: Vec<String>,
    /// Subagent types the repository names for activity attribution. Naming a role here grants no
    /// editing permission; editing still needs `editing_roles` or `control_editing_roles`.
    #[serde(default)]
    pub known_roles: Vec<String>,
    #[serde(default)]
    pub test_editing_roles: Vec<String>,
    /// Files that Bash commands may not read, copy or source; a trailing `*` matches a prefix. The
    /// Edit and Write guard is `protected_names`; this list closes the Bash route, for example `.env`.
    #[serde(default)]
    pub protected_bash_paths: Vec<String>,
    /// Roles that may run the policy-repair path when harness policy fails to load. The empty
    /// role (main conversation) is always allowed. Read from the raw policy file when it is broken.
    #[serde(default)]
    pub repair_roles: Vec<String>,
    pub snapshot_role: Option<String>,
    #[serde(default)]
    pub edit_actions: Vec<EditAction>,
    /// Thresholds for the large-deletion tripwire and the per-edit backup retention.
    #[serde(default)]
    pub deletion_guard: DeletionGuard,
    /// Build, test, format and lint tools the CLI wraps; agents must use the CLI instead.
    #[serde(default)]
    pub tool_guard: ToolGuard,
    /// Agent-dispatch guard; absent means no restriction.
    #[serde(default)]
    pub agent_model_guard: Option<AgentModelGuard>,
    /// Contract gate; absent means the gate does nothing.
    #[serde(default)]
    pub contract_gate: Option<ContractGate>,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
/// Denies edits of protected paths and dispatch of implementation agents until a draft or the
/// active task is at `ready`.
pub struct ContractGate {
    /// `subagent_type` values whose dispatch is gated.
    #[serde(default)]
    pub implementation_agents: Vec<String>,
    /// Roles exempt from the edit gate because their edits are checked as comment-only.
    #[serde(default)]
    pub comment_only_agents: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Denies a `model` override on an Agent call when the agent definition pins a different model.
/// Agent types without a definition file or without a `model:` key are never restricted.
pub struct AgentModelGuard {
    /// Repository-relative directory holding `<subagent_type>.md` definitions with frontmatter.
    pub agents_dir: String,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
/// Bash PreToolUse guard that denies direct use of tools the harness CLI already provides.
/// It inspects literal argv only (like the Git guard); it is a mistake guard, not a sandbox.
pub struct ToolGuard {
    /// Launcher words skipped before the real program, for example `time` or `xcrun`.
    #[serde(default)]
    pub wrappers: Vec<String>,
    /// Program file names that stay allowed even when a rule prefix matches (documented wrappers).
    #[serde(default)]
    pub allow_names: Vec<String>,
    #[serde(default)]
    pub rules: Vec<ToolRule>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Programs covered by one denial message that names the CLI command to use instead.
pub struct ToolRule {
    /// Exact program file names.
    #[serde(default)]
    pub names: Vec<String>,
    /// Program file name prefixes, for versioned binaries such as `clang-tidy-22`.
    #[serde(default)]
    pub prefixes: Vec<String>,
    /// Arguments that make an invocation a harmless query or utility mode, such as `--version`.
    #[serde(default)]
    pub allow_args: Vec<String>,
    /// Leading words of the invocation, program first, for tools run through an interpreter or
    /// module flag, for example `["python3", "-m", "pytest"]`. The program word matches by file name.
    #[serde(default)]
    pub argv_prefix: Vec<String>,
    /// Lifts the denial when a repository-declared operation succeeds. The engine runs it and
    /// never interprets what it checks.
    #[serde(default)]
    pub unless: Option<ToolCondition>,
    /// Denial text; it must name the matching CLI command.
    pub message: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
/// A repository operation whose success allows a matched command.
pub struct ToolCondition {
    /// Operation declared by the repository executable.
    pub operation: String,
    /// Arguments passed to the operation.
    #[serde(default)]
    pub argv: Vec<String>,
    /// Top-level stdout JSON key that must equal `json_equals`; absent means exit code only.
    #[serde(default)]
    pub json_key: Option<String>,
    /// Required string value of `json_key`.
    #[serde(default)]
    pub json_equals: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// When an edit that removes lines from protected source is treated as suspicious, and how many
/// per-file pre-edit backups are kept.
pub struct DeletionGuard {
    /// Smallest number of removed lines that can trigger the guard.
    #[serde(default = "default_guard_lines")]
    pub min_lines: usize,
    /// Smallest share (percent) of the file that must be removed to trigger the guard.
    #[serde(default = "default_guard_percent")]
    pub percent: usize,
    /// Pre-edit backups kept per file under `backups` in the runtime directory.
    #[serde(default = "default_guard_keep")]
    pub keep_backups: usize,
}
impl Default for DeletionGuard {
    fn default() -> Self {
        Self {
            min_lines: default_guard_lines(),
            percent: default_guard_percent(),
            keep_backups: default_guard_keep(),
        }
    }
}
/// Default `min_lines`: a deletion below this size is ordinary editing.
fn default_guard_lines() -> usize {
    200
}
/// Default `percent`: share of the file that must disappear.
fn default_guard_percent() -> usize {
    30
}
/// Default `keep_backups`.
fn default_guard_keep() -> usize {
    20
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// A post-edit command selected by filename or suffix; it runs outside the model.
pub struct EditAction {
    #[serde(default)]
    pub suffixes: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    pub argv: Vec<String>,
    #[serde(default = "timeout_default")]
    pub timeout_seconds: u64,
}

/// Return the default number of stages started at once: 2.
fn default_max_parallel_stages() -> usize {
    2
}

/// Return the default production roots: src and include.
fn default_source_roots() -> Vec<String> {
    vec!["src".into(), "include".into()]
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Advisory profile description and limitations, not executable verification policy.
pub struct ProfileInfo {
    pub description: String,
    pub when: String,
    #[serde(default)]
    pub limitations: Vec<String>,
    /// Advisory launch mode, `foreground` or `detach`; absent means unspecified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Advisory profile selection rule; any configured path matcher or declared intent activates it.
pub struct RecommendationRule {
    pub profiles: Vec<String>,
    pub reason: String,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub suffixes: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub intents: Vec<String>,
    /// When true, `complete` refuses a task whose changed paths match this rule unless every
    /// profile of the rule is selected. Declared intents do not make a rule required.
    #[serde(default)]
    pub required: bool,
}

impl RecommendationRule {
    /// Whether a repository path matches one of the rule's prefixes, suffixes or file names.
    pub fn matches_path(&self, path: &str) -> bool {
        self.prefixes.iter().any(|p| path.starts_with(p))
            || self.suffixes.iter().any(|s| path.ends_with(s))
            || self
                .names
                .iter()
                .any(|n| path.rsplit('/').next() == Some(n.as_str()))
    }
}

/// Policy value `repair_extensions`: `"ask"`, `"never"` or a number of extensions per problem.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RepairExtensions {
    /// The CLI grants every extension it is given; the host's permission rule asks the engineer.
    #[default]
    Ask,
    /// The CLI refuses every extension.
    Never,
    /// The CLI grants at most this many extensions per problem (loop and item); 0 is `Never`.
    AtMost(u64),
}

impl RepairExtensions {
    /// Whether a problem that already had `granted` extensions may get one more.
    pub fn allows(self, granted: usize) -> bool {
        match self {
            Self::Ask => true,
            Self::Never => false,
            Self::AtMost(limit) => u64::try_from(granted).is_ok_and(|n| n < limit),
        }
    }
}

/// The value as written in the policy file.
impl std::fmt::Display for RepairExtensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ask => f.write_str("ask"),
            Self::Never => f.write_str("never"),
            Self::AtMost(limit) => write!(f, "{limit}"),
        }
    }
}

impl Serialize for RepairExtensions {
    fn serialize<S: serde::Serializer>(&self, to: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::AtMost(limit) => to.serialize_u64(*limit),
            word => to.collect_str(word),
        }
    }
}

impl<'de> Deserialize<'de> for RepairExtensions {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(from)?;
        match (value.as_str(), value.as_u64()) {
            (Some("ask"), _) => Ok(Self::Ask),
            (Some("never"), _) => Ok(Self::Never),
            (_, Some(limit)) => Ok(Self::AtMost(limit)),
            _ => Err(serde::de::Error::custom(format!(
                "repair_extensions must be \"ask\", \"never\" or a whole number from 0, not {value}"
            ))),
        }
    }
}

/// Repository-specific completeness checklist; matching fields are requirements, not inferred facts.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskPolicy {
    pub required_decisions: Vec<String>,
    pub fixed_decisions: BTreeMap<String, String>,
    pub required_coverage: Vec<String>,
    pub required_reviews: Vec<String>,
    /// Approval stages (`intent`, `spec`, `plan`) whose human approval record must exist in
    /// task.json. Absent key means none required; a present approvals block is still checked.
    #[serde(default)]
    pub required_approvals: Vec<String>,
    /// Profile this kind completes against; absent means the global `completion_profile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_profile: Option<String>,
}

impl Config {
    /// Profile that completion requires for a task of `kind`.
    ///
    /// # Parameters
    /// - `kind`: Task kind; unknown or unregistered kinds use the global completion profile.
    pub fn completion_profile_for(&self, kind: &str) -> &str {
        self.task_types
            .get(kind)
            .and_then(|policy| policy.completion_profile.as_deref())
            .unwrap_or(&self.completion_profile)
    }
}

fn default_true() -> bool {
    true
}
fn default_launcher() -> String {
    "tools/harness.sh".into()
}
