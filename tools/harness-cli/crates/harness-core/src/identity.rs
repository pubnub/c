//! Conservative content identity for explicit repository input roots.
use sha2::{Digest, Sha256};
use std::path::{Component, Path};
/// Resolve a repository-relative path, rejecting traversal, symlinks and external inputs.
pub fn local(root: &Path, value: &str) -> Result<std::path::PathBuf, String> {
    let p = Path::new(value);
    if p.as_os_str().is_empty() || p.components().any(|x| !matches!(x, Component::Normal(_))) {
        return Err(format!("expected repository-relative path: {value}"));
    }
    let mut out = root.to_path_buf();
    for part in p.components() {
        out.push(part);
        if out
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(format!("symlink input is unsupported: {value}"));
        }
    }
    Ok(out)
}
/// Canonical lowercase SHA-256 used for identities, never for authentication.
pub fn digest(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_ref())
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}
