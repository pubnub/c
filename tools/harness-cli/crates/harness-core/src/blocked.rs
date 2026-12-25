//! Typed blocked error: a specific reason, a message that names the relevant ID, and the next argv.
//!
//! The generic `--json` error envelope is built here, so every blocked operation can name the
//! identifier an agent needs (`error.job_id`) and the command that continues the work
//! (`error.next_argv`) instead of sending the agent to state files. `error.code` stays `blocked`
//! for every failure; the specific cause is the additive `error.reason`.
use crate::*;
use std::error::Error;
use std::fmt;

/// Keys of the `error` object that [`Blocked::detail`] must never overwrite.
const RESERVED: [&str; 4] = ["code", "message", "reason", "next_argv"];

/// An operation that cannot proceed, with machine-readable continuation details.
#[derive(Debug)]
pub struct Blocked {
    reason: &'static str,
    message: String,
    details: serde_json::Map<String, Value>,
    next_argv: Vec<String>,
}

impl Blocked {
    /// Create a blocked error. `message` must name any ID the reader needs, because text-only
    /// callers never see the JSON details.
    pub fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            details: serde_json::Map::new(),
            next_argv: Vec::new(),
        }
    }
    /// Add one key to the `error` object of the JSON envelope (for example `job_id`). A reserved
    /// key (`code`, `message`, `reason`, `next_argv`) is ignored.
    pub fn detail(mut self, key: &str, value: impl Into<Value>) -> Self {
        if !RESERVED.contains(&key) {
            self.details.insert(key.into(), value.into());
        }
        self
    }
    /// Set the argv, without launcher prefix, that continues the work. An argv with any empty
    /// element is dropped entirely: an automatic caller would run it with a missing value.
    pub fn next<I, S>(mut self, argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let argv: Vec<String> = argv.into_iter().map(Into::into).collect();
        self.next_argv = if argv.iter().any(String::is_empty) {
            Vec::new()
        } else {
            argv
        };
        self
    }
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for Blocked {}

/// The `--json` error envelope for any failure. Only a [`Blocked`] carries `next_argv` and details.
pub fn envelope(error: &(dyn Error + 'static)) -> Value {
    let mut body = json!({"code":"blocked","message":error.to_string()});
    if let Some(blocked) = error.downcast_ref::<Blocked>() {
        body["reason"] = json!(blocked.reason);
        for (key, value) in &blocked.details {
            body[key] = value.clone();
        }
        if !blocked.next_argv.is_empty() {
            body["next_argv"] = json!(blocked.next_argv);
        }
    }
    json!({"schema_version":1,"kind":"error","success":false,"error":body,"exit_code":2})
}

/// The stderr line for any failure; a [`Blocked`] appends the runnable next command.
pub fn text(error: &(dyn Error + 'static)) -> String {
    match error.downcast_ref::<Blocked>() {
        Some(blocked) if !blocked.next_argv.is_empty() => format!(
            "BLOCKED: {error}; next: {} {}",
            crate::cli::launcher_label(),
            blocked
                .next_argv
                .iter()
                .map(|word| shell_words::quote(word).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        ),
        _ => format!("BLOCKED: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_error_names_id_and_next_command_in_both_forms() {
        let error = Blocked::new("job_running", "another task job is running: job-1")
            .detail("job_id", "job-1")
            .next(["job", "wait", "job-1"]);
        let body = envelope(&error);
        assert_eq!(body["kind"], "error");
        assert_eq!(body["exit_code"], 2);
        assert_eq!(body["error"]["code"], "blocked");
        assert_eq!(body["error"]["reason"], "job_running");
        assert_eq!(body["error"]["job_id"], "job-1");
        assert_eq!(body["error"]["next_argv"], json!(["job", "wait", "job-1"]));
        let line = text(&error);
        assert!(
            line.contains("job-1") && line.contains("job wait job-1"),
            "{line}"
        );
    }

    #[test]
    fn details_cannot_overwrite_reserved_keys_and_next_quotes_spaced_paths() {
        let error = Blocked::new("plan_stale", "stale")
            .detail("code", "x")
            .detail("message", "y")
            .detail("reason", "z")
            .detail("next_argv", "w")
            .next(["task-plan", "--input", "/a b/task.json"]);
        let body = envelope(&error);
        assert_eq!(body["error"]["code"], "blocked");
        assert_eq!(body["error"]["message"], "stale");
        assert_eq!(body["error"]["reason"], "plan_stale");
        assert_eq!(body["error"]["next_argv"][2], "/a b/task.json");
        assert!(
            text(&error).contains("'/a b/task.json'"),
            "{}",
            text(&error)
        );
    }

    #[test]
    fn next_with_an_empty_element_emits_no_next_argv() {
        let error = Blocked::new("plan_stale", "stale").next(["task-plan", "--input", ""]);
        let body = envelope(&error);
        assert_eq!(body["error"]["code"], "blocked");
        assert_eq!(body["error"]["message"], "stale");
        assert!(body["error"].get("next_argv").is_none(), "{body}");
        assert_eq!(text(&error), "BLOCKED: stale");
    }

    #[test]
    fn plain_errors_keep_the_generic_envelope() {
        let error: Box<dyn Error> = "boom".into();
        let body = envelope(&*error);
        assert_eq!(body["error"], json!({"code":"blocked","message":"boom"}));
        assert_eq!(text(&*error), "BLOCKED: boom");
    }
}
