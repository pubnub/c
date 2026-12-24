//! Canonical paths: the form the harness opens, the form it compares and the form it prints.

use std::io;
use std::path::{Path, PathBuf};

/// `fs::canonicalize`, in the form that every comparison of canonical paths in the harness uses.
///
/// A path is judged by comparing canonical forms: a path against the checkout root, a hook path
/// against a protected area. Both sides must come from here, so all harness code canonicalizes
/// through this function. Elsewhere than on Windows it is `fs::canonicalize` itself. On Windows the
/// verbatim prefix (`\\?\C:\x` becomes `C:\x`) is removed when the plain form names the same file:
/// Git and the MSYS programs cannot open a verbatim path. A path that needs the prefix (260
/// characters or more, a reserved device name, a component that ends in a dot or a space, a share)
/// keeps it, so two results can differ in form: a rule that compares them passes both through
/// [`comparable`] first.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let resolved = std::fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        Ok(plain(resolved))
    }
    #[cfg(not(windows))]
    {
        Ok(resolved)
    }
}

/// `path` as the harness prints and records it, for a person, a test or another tool to compare.
///
/// Elsewhere than on Windows it is the path itself. On Windows it is the text a child process is
/// given ([`crate::process::argument_path`]): a repository-relative path with `/`, the form Git and
/// the policy files use, and an absolute path as the plain drive path with `/` (`C:/dir/file`).
/// A path whose plain form would name another file keeps its own text.
pub fn shown(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(
            crate::process::argument_path(path)
                .unwrap_or_else(|_| path.to_string_lossy().into_owned()),
        )
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// The form in which two canonical paths are compared, `None` for a path that has none.
///
/// [`canonicalize`] keeps the verbatim prefix where the plain form would open another file, so
/// two canonical paths of one folder tree can differ in form: a checkout root `C:\w\repo` and a
/// path below it `\\?\C:\w\repo\...` of 260 bytes or more. Comparing forms is purely lexical, so
/// here every drive path is written as the plain drive path, whatever it holds; the result names
/// the path for a comparison, not for opening it. A path that has no drive form (a share, a
/// device, a volume name) has no comparison form: a caller judging it against the checkout must
/// refuse it rather than call it outside. Elsewhere than on Windows it is the path itself.
pub fn comparable(path: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        match path.components().next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(_) => Some(path.to_path_buf()),
                Prefix::VerbatimDisk(_) => path
                    .to_str()
                    .and_then(|text| text.strip_prefix(r"\\?\"))
                    .map(PathBuf::from),
                _ => None,
            },
            _ => Some(path.to_path_buf()),
        }
    }
    #[cfg(not(windows))]
    {
        Some(path.to_path_buf())
    }
}

/// The part of the canonical `path` below the canonical `folder`, `None` when it lies elsewhere.
///
/// Both are compared in the form of [`comparable`]: on Windows a path of 260 characters or more
/// keeps a prefix that its shorter folder does not have. Elsewhere it is `Path::strip_prefix`.
pub fn below(path: &Path, folder: &Path) -> Option<PathBuf> {
    comparable(path)?
        .strip_prefix(comparable(folder)?)
        .ok()
        .map(Path::to_path_buf)
}

/// Whether the canonical `path` lies directly in the canonical `folder` (see [`below`]).
pub fn directly_in(path: &Path, folder: &Path) -> bool {
    below(path, folder).is_some_and(|rest| rest.components().count() == 1)
}

/// Whether a plain (not verbatim) Windows path holding the component `name` opens another file
/// than the verbatim one: Windows drops a trailing dot or space from a name, and a reserved device
/// name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`..`COM9`, `LPT0`..`LPT9`, also with the superscript
/// digits `¹`, `²`, `³`, and `CONIN$`, `CONOUT$`), with or without an extension, names the device.
#[cfg(windows)]
pub(crate) fn plain_names_another_file(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let numbered = |stem: &str| {
        let mut chars = stem.chars();
        let device: String = chars.by_ref().take(3).collect();
        let digit = chars.next();
        matches!(device.as_str(), "COM" | "LPT")
            && digit
                .is_some_and(|d| d.is_ascii_digit() || matches!(d, '\u{b9}' | '\u{b2}' | '\u{b3}'))
            && chars.next().is_none()
    };
    name.ends_with('.')
        || name.ends_with(' ')
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        || numbered(&stem)
}

/// `path` without its verbatim prefix when the plain form parses back to the same path.
#[cfg(windows)]
fn plain(path: PathBuf) -> PathBuf {
    let Some(rest) = path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) else {
        return path;
    };
    let bytes = rest.as_bytes();
    let drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let needs_prefix = !drive
        || rest.len() >= 260
        || rest[3..]
            .split('\\')
            .filter(|c| !c.is_empty())
            .any(plain_names_another_file);
    if needs_prefix {
        return path;
    }
    PathBuf::from(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows: the canonical form of an ordinary folder is a plain drive path, which Git opens.
    #[test]
    #[cfg(windows)]
    fn a_canonical_folder_has_no_verbatim_prefix_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let path = canonicalize(dir.path()).unwrap();
        let text = path.to_str().unwrap();
        assert!(!text.starts_with(r"\\?\"), "{text}");
        assert_eq!(
            std::fs::canonicalize(&path).unwrap(),
            std::fs::canonicalize(dir.path()).unwrap()
        );
        assert_eq!(
            plain(PathBuf::from(r"\\?\C:\a\b")),
            PathBuf::from(r"C:\a\b")
        );
        for kept in [
            r"\\?\C:\a\con.txt",
            r"\\?\C:\a.\b",
            r"\\?\C:\a \b",
            r"\\?\UNC\s\share\x",
        ] {
            assert_eq!(plain(PathBuf::from(kept)), PathBuf::from(kept));
        }
    }

    /// Windows: the comparison form of a drive path is the plain drive form, whatever the path
    /// holds; a path with no drive form has none.
    #[test]
    #[cfg(windows)]
    fn the_comparison_form_is_the_plain_drive_form_on_windows() {
        let long = format!(r"\\?\C:\{}\x", "a".repeat(300));
        for (path, form) in [
            (r"\\?\C:\a\b", r"C:\a\b"),
            (r"\\?\C:\a.\b", r"C:\a.\b"),
            (r"\\?\C:\a \b", r"C:\a \b"),
            (r"\\?\C:\a\con.txt", r"C:\a\con.txt"),
            (long.as_str(), &long[4..]),
            (r"C:\a\b", r"C:\a\b"),
        ] {
            assert_eq!(
                comparable(Path::new(path)),
                Some(PathBuf::from(form)),
                "{path}"
            );
        }
        for path in [
            r"\\?\UNC\s\share\x",
            r"\\s\share\x",
            r"\\.\COM1",
            r"\\?\Volume{0}\x",
        ] {
            assert_eq!(comparable(Path::new(path)), None, "{path}");
        }
        for kept in [
            "\\\\?\\C:\\a\\COM\u{b9}",
            "\\\\?\\C:\\a\\lpt\u{b3}.txt",
            r"\\?\C:\a\CONIN$",
            r"\\?\C:\a\conout$.log",
        ] {
            assert_eq!(plain(PathBuf::from(kept)), PathBuf::from(kept), "{kept}");
        }
    }

    /// A path lies in a folder whatever form each of the two has.
    #[test]
    fn a_path_below_a_folder_is_found_in_either_form() {
        let (root, deep, other) = if cfg!(windows) {
            (r"C:\w", r"\\?\C:\w\a\b", r"\\?\C:\wide\a")
        } else {
            ("/w", "/w/a/b", "/wide/a")
        };
        let (root, deep, other) = (Path::new(root), Path::new(deep), Path::new(other));
        assert_eq!(below(deep, root), Some(Path::new("a").join("b")));
        assert_eq!(below(root, root), Some(PathBuf::new()));
        assert_eq!(below(other, root), None);
        assert!(directly_in(deep.parent().unwrap(), root));
        assert!(!directly_in(deep, root));
        assert!(!directly_in(root, root));
        assert!(!directly_in(other, root));
    }

    /// Elsewhere the comparison form is the path itself.
    #[test]
    #[cfg(not(windows))]
    fn the_comparison_form_is_the_path_elsewhere() {
        for path in ["/a/b", "/a./b ", "rel/x", "//s/x", "/a/\\?\\b"] {
            assert_eq!(comparable(Path::new(path)), Some(PathBuf::from(path)));
        }
    }

    /// Elsewhere it is `fs::canonicalize`, error included.
    #[test]
    fn canonical_form_is_fs_canonicalize_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        if cfg!(not(windows)) {
            assert_eq!(
                canonicalize(dir.path()).unwrap(),
                std::fs::canonicalize(dir.path()).unwrap()
            );
        }
        assert!(canonicalize(dir.path().join("missing")).is_err());
    }
}
