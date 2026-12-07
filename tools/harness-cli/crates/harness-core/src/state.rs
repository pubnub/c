//! Worktree-private runtime storage, with a checkout-local layout for portable installations.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, OnceLock},
};

/// Resolve the runtime directory. Repositories opt in with tools/harness/git-state.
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

fn resolve(root: &Path) -> PathBuf {
    if root.join("tools/harness/git-state").is_file() {
        let git_dir = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["rev-parse", "--absolute-git-dir"])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok());
        if let Some(path) = git_dir {
            return Path::new(path.trim_end_matches(['\r', '\n'])).join("harness");
        }
    }
    root.join(".harness")
}
