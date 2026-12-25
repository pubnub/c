//! Worktree-private runtime storage under the Git directory of the checkout.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, OnceLock},
};

/// Resolve the runtime directory: `harness` inside the checkout's own Git directory, so a linked
/// worktree has its own and nothing lands in the working tree.
pub fn directory(root: &Path) -> PathBuf {
    static DIRECTORIES: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();
    let mut directories = DIRECTORIES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    directories
        .entry(root.to_path_buf())
        .or_insert_with(|| resolve(root))
        .clone()
}

/// Name of the output folder inside the runtime directory: the one place there that a shell
/// command may write, for example a redirect of harness output. Everything else in the runtime
/// directory is written by the harness itself.
pub const OUTPUT_DIR: &str = "out";

/// The output folder of the checkout's runtime directory (`paths --json` field `output`).
pub fn output_directory(root: &Path) -> PathBuf {
    directory(root).join(OUTPUT_DIR)
}

fn resolve(root: &Path) -> PathBuf {
    let git_dir = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--absolute-git-dir"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok());
    match git_dir {
        Some(path) => Path::new(path.trim_end_matches(['\r', '\n'])).join("harness"),
        // Outside Git there is no Git directory to ask; use the conventional one.
        None => root.join(".git").join("harness"),
    }
}
