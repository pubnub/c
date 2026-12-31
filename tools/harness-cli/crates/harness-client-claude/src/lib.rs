//! Claude Code event translation, not a workflow engine.
use harness_core::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
mod hooks;
pub use hooks::{captured, degraded_event, deny_unread, hook_event, input};
#[doc(hidden)]
pub use hooks::{pre_tool_decision, PreToolVerdict};
mod installation;
mod price;
pub use price::PRICES;
mod usage;
pub struct Claude;
pub static CLAUDE: Claude = Claude;
impl extensions::ClientAdapter for Claude {
    fn name(&self) -> &'static str {
        "claude"
    }
    fn hook(&self, r: &Path, c: &Config, e: &str) -> Result<i32> {
        hooks::hook(r, c, e)
    }
    fn degraded(&self, r: &Path, e: &str, s: &str) -> Result<i32> {
        hooks::degraded(r, e, s)
    }
    fn self_check(&self, r: &Path, c: &Config) -> Result<Value> {
        installation::self_check(r, c)
    }
    fn ignored(&self, p: &str) -> bool {
        p.starts_with(".claude/worktrees/") || p == ".claude/settings.local.json"
    }
}
