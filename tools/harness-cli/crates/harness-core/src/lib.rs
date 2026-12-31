//! One shared workflow engine; no language toolchain or client dependency.
//! Applications register adapters once. All tasks, jobs, evidence and completion use this engine.
pub mod blocked;
pub mod checks;
pub mod cli;
pub mod command_policy;
pub mod config;
pub mod coverage_lines;
pub mod diagnostics;
pub mod discovery;
pub mod evidence;
pub mod extensions;
pub mod hooks;
pub mod identity;
pub mod jobs;
pub mod json_modes;
pub mod junit;
pub mod machine;
pub mod measure;
pub mod model;
pub mod operations;
pub mod paths;
pub mod policy_validation;
pub mod price;
pub mod process;
pub mod repository_tool;
pub mod retention;
pub mod safeguard;
pub mod splits;
pub mod state;
pub mod task;
pub mod telemetry;
pub mod tool_checks;
pub mod verification;
pub use cli::*;
pub use config::*;
pub use evidence::*;
use fs2::FileExt;
pub use hooks::*;
pub use model::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{SystemTime, UNIX_EPOCH},
};
pub use verification::*;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(test)]
mod encoding_test {
    use super::*;
    #[test]
    fn canonical_digest_encoding() {
        assert_eq!(lower_hex([0, 1, 15, 16, 128, 255]), "00010f1080ff");
        assert_eq!(
            lower_hex(Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
