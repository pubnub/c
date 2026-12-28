//! Which subagent type each Cursor subagent has: `<runtime>/cursor/agents.json`.
//!
//! A tool call inside a Cursor subagent does not name the type of the subagent; it names the
//! `Task` call that started it. This store keeps the type under that id. It is state that hook
//! decisions read, so it stands beside the other runtime state and not in the measurement ledger.
//! The file is a JSON array of `[id, type]` pairs, the oldest first, written under a lock file by
//! write-then-rename.

use fs2::FileExt;
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
};

/// Most entries kept; the oldest are dropped.
const LIMIT: usize = 500;

fn folder(root: &Path) -> PathBuf {
    harness_core::state::directory(root).join("cursor")
}

fn read(file: &Path) -> Vec<(String, String)> {
    let stored: Option<Value> = fs::read(file)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    stored
        .as_ref()
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| {
                    Some((entry[0].as_str()?.to_owned(), entry[1].as_str()?.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Put `kind` under `id` at the end of `entries`, in place of an older entry of the same id, and
/// drop the oldest entries above `limit`.
fn put(entries: &mut Vec<(String, String)>, id: &str, kind: &str, limit: usize) {
    entries.retain(|(known, _)| known != id);
    entries.push((id.to_owned(), kind.to_owned()));
    if entries.len() > limit {
        let extra = entries.len() - limit;
        entries.drain(..extra);
    }
}

/// Store that the subagent started by the call `id` has the type `kind`. A failure stores nothing
/// and is not reported: a call of that subagent is then judged as an unknown subagent.
pub(crate) fn remember(root: &Path, id: &str, kind: &str) {
    let _ = remember_in(&folder(root), id, kind);
}

fn remember_in(folder: &Path, id: &str, kind: &str) -> Option<()> {
    fs::create_dir_all(folder).ok()?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(folder.join("lock"))
        .ok()?;
    // A hook must not wait on another hook without bound: give up after about two seconds.
    let mut tries = 0;
    while lock.try_lock_exclusive().is_err() {
        tries += 1;
        if tries > 200 {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let file = folder.join("agents.json");
    let mut entries = read(&file);
    put(&mut entries, id, kind, LIMIT);
    let pairs: Vec<Value> = entries.iter().map(|(id, kind)| json!([id, kind])).collect();
    let tmp = folder.join("agents.json.tmp");
    let written = fs::write(&tmp, Value::Array(pairs).to_string())
        .and_then(|()| fs::rename(&tmp, &file))
        .ok();
    let _ = FileExt::unlock(&lock);
    written
}

/// The type stored for the call `id`; none when the store does not know it or cannot be read.
pub(crate) fn kind_of(root: &Path, id: &str) -> Option<String> {
    read(&folder(root).join("agents.json"))
        .into_iter()
        .rev()
        .find(|(known, _)| known == id)
        .map(|(_, kind)| kind)
}

#[cfg(test)]
mod tests {
    use super::put;

    #[test]
    fn the_newest_entry_of_an_id_is_kept_and_the_oldest_entries_are_dropped() {
        let mut entries = Vec::new();
        put(&mut entries, "a", "one", 2);
        put(&mut entries, "b", "two", 2);
        put(&mut entries, "a", "three", 2);
        assert_eq!(
            entries,
            [("b".into(), "two".into()), ("a".into(), "three".into())]
        );
        put(&mut entries, "c", "four", 2);
        assert_eq!(
            entries,
            [("a".into(), "three".into()), ("c".into(), "four".into())]
        );
    }
}
