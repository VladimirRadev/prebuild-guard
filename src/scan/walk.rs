//! Directory walk: which entries are read and which are skipped.
//!
//! - Symbolic links are never followed; they are returned as [`EntryKind::Symlink`].
//! - Inside a `.git` directory only `hooks/*` (except `*.sample`), `config` and
//!   `info/attributes` are read. A file named `.git` (a `gitdir:` pointer) is read.
//! - `node_modules/` is skipped unless requested.
//! - In a repository scan, `target/` is skipped only when it is real cargo output (it holds
//!   `CACHEDIR.TAG` or `.rustc_info.json`); a planted `target/` folder is scanned. Dependency
//!   scans never skip `target/`: a published package has no reason to ship build output.
//! - Paths matching the exclude globs are skipped.
//!
//! Skipped `target/` and `node_modules/` folders are returned in [`Walked::skipped`], so the
//! scanner can still read the files inside them that a build or install script runs.

use globset::GlobSet;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Symlink,
}

#[derive(Debug, Clone)]
pub struct Entry {
    /// Path relative to the scan root, forward slashes.
    pub rel: String,
    pub abs: PathBuf,
    pub kind: EntryKind,
}

/// Why a folder was not walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// A cargo build directory (`target/` with `CACHEDIR.TAG` or `.rustc_info.json`).
    BuildDir,
    NodeModules,
}

#[derive(Debug, Clone)]
pub struct SkippedDir {
    /// Path relative to the scan root, forward slashes.
    pub rel: String,
    pub abs: PathBuf,
    pub reason: SkipReason,
}

/// The result of a walk: the entries to read and the folders that were skipped.
#[derive(Debug, Default)]
pub struct Walked {
    pub entries: Vec<Entry>,
    pub skipped: Vec<SkippedDir>,
}

pub struct WalkOptions<'a> {
    pub include_node_modules: bool,
    /// Skip cargo build directories (repository scans only).
    pub skip_build_dirs: bool,
    pub exclude: &'a GlobSet,
}

/// Every file and symlink under `root` that the scanner reads, sorted by path, and the
/// folders that were skipped.
pub fn walk(root: &Path, opts: &WalkOptions<'_>) -> Walked {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| keep(root, e, opts, &mut skipped));
    for entry in walker.flatten() {
        if entry.depth() == 0 {
            continue;
        }
        let ft = entry.file_type();
        let kind = if ft.is_symlink() {
            EntryKind::Symlink
        } else if ft.is_file() {
            EntryKind::File
        } else {
            continue;
        };
        let Some(rel) = rel_path(root, entry.path()) else {
            continue;
        };
        if kind == EntryKind::File && !git_file_allowed(&rel) {
            continue;
        }
        out.push(Entry {
            rel,
            abs: entry.into_path(),
            kind,
        });
    }
    Walked {
        entries: out,
        skipped,
    }
}

/// The absolute path of `<root>/<rel>` when it is a regular file reached without passing
/// through a symbolic link. `rel` is a normalised relative path with forward slashes.
pub fn safe_file(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut path = root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || *part == "." || *part == ".." {
            return None;
        }
        path.push(part);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        let last = i + 1 == parts.len();
        if (last && !meta.is_file()) || (!last && !meta.is_dir()) {
            return None;
        }
    }
    Some(path)
}

/// Like [`safe_file`], for a directory.
pub fn safe_dir(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut path = root.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return None;
        }
        path.push(part);
        if !std::fs::symlink_metadata(&path).ok()?.is_dir() {
            return None;
        }
    }
    Some(path)
}

/// Number of regular files under `dir` (symbolic links are not followed).
pub fn count_files(dir: &Path) -> u64 {
    WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .count() as u64
}

/// Forward-slash path of `path` relative to `root`.
pub fn rel_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

fn keep(root: &Path, e: &DirEntry, opts: &WalkOptions<'_>, skipped: &mut Vec<SkippedDir>) -> bool {
    if e.depth() == 0 {
        return true;
    }
    let Some(rel) = rel_path(root, e.path()) else {
        return false;
    };
    if opts.exclude.is_match(&rel) {
        return false;
    }
    if !e.file_type().is_dir() {
        return true;
    }
    let name = e.file_name().to_string_lossy();
    if !git_dir_allowed(&rel) {
        return false;
    }
    let reason = if name == "node_modules" && !opts.include_node_modules {
        SkipReason::NodeModules
    } else if name == "target" && opts.skip_build_dirs && is_cargo_build_dir(e.path()) {
        SkipReason::BuildDir
    } else {
        return true;
    };
    skipped.push(SkippedDir {
        rel,
        abs: e.path().to_path_buf(),
        reason,
    });
    false
}

/// Parts of `rel` below its last `.git` component, if any.
fn below_git(rel: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = rel.split('/').collect();
    let pos = parts.iter().rposition(|p| *p == ".git")?;
    Some(parts[pos + 1..].to_vec())
}

fn git_dir_allowed(rel: &str) -> bool {
    match below_git(rel) {
        None => true,
        Some(sub) => matches!(sub.as_slice(), [] | ["hooks"] | ["info"]),
    }
}

fn git_file_allowed(rel: &str) -> bool {
    match below_git(rel) {
        None => true,
        Some(sub) => match sub.as_slice() {
            // A file named `.git` is a worktree or submodule pointer (`gitdir: <path>`).
            [] => true,
            ["config"] | ["info", "attributes"] => true,
            ["hooks", name] => !name.ends_with(".sample"),
            _ => false,
        },
    }
}

fn is_cargo_build_dir(dir: &Path) -> bool {
    dir.join("CACHEDIR.TAG").is_file() || dir.join(".rustc_info.json").is_file()
}

/// Convert gitignore-like patterns into globs: a pattern without a `/` (other than a trailing
/// one) matches at any depth; a leading `/` anchors it to the root; every pattern also matches
/// everything below a matching directory. Blank lines, `#` comments and `!` negations (not
/// supported) are dropped.
pub fn patterns_to_globs<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in patterns {
        let p = raw.trim();
        if p.is_empty() || p.starts_with('#') || p.starts_with('!') {
            continue;
        }
        let p = p.trim_end_matches('/');
        let anchored = p.starts_with('/') || p.contains('/');
        let p = p.trim_start_matches('/');
        if p.is_empty() {
            continue;
        }
        let base = if anchored || p.starts_with("**") {
            p.to_string()
        } else {
            format!("**/{p}")
        };
        out.push(format!("{base}/**"));
        out.push(base);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_rules() {
        assert!(git_dir_allowed("src"));
        assert!(git_dir_allowed(".git"));
        assert!(git_dir_allowed(".git/hooks"));
        assert!(git_dir_allowed("a/.git/info"));
        assert!(!git_dir_allowed(".git/objects"));
        assert!(!git_dir_allowed(".git/refs"));
        assert!(git_file_allowed(".git/config"));
        assert!(git_file_allowed(".git/info/attributes"));
        assert!(git_file_allowed(".git/hooks/post-merge"));
        assert!(!git_file_allowed(".git/hooks/post-merge.sample"));
        assert!(!git_file_allowed(".git/HEAD"));
        assert!(!git_file_allowed(".git/info/exclude"));
        assert!(git_file_allowed("sub/.git"));
        assert!(git_file_allowed("src/main.rs"));
    }

    #[test]
    fn safe_paths_never_pass_through_symlinks() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/f.js"), "").unwrap();
        assert!(safe_file(dir.path(), "a/b/f.js").is_some());
        assert!(safe_file(dir.path(), "a/b").is_none());
        assert!(safe_dir(dir.path(), "a/b").is_some());
        assert!(safe_file(dir.path(), "a/../a/b/f.js").is_none());
        assert!(safe_file(dir.path(), "a/missing.js").is_none());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("link")).unwrap();
            assert!(safe_file(dir.path(), "link/b/f.js").is_none());
            assert!(safe_dir(dir.path(), "link/b").is_none());
        }
        assert_eq!(count_files(&dir.path().join("a")), 1);
    }

    #[test]
    fn gitignore_like_patterns() {
        assert_eq!(
            patterns_to_globs(["vendor"]),
            vec!["**/vendor/**", "**/vendor"]
        );
        assert_eq!(
            patterns_to_globs(["/top.json"]),
            vec!["top.json/**", "top.json"]
        );
        assert_eq!(
            patterns_to_globs(["samples/"]),
            vec!["**/samples/**", "**/samples"]
        );
        assert_eq!(patterns_to_globs(["a/*.js"]), vec!["a/*.js/**", "a/*.js"]);
        assert_eq!(
            patterns_to_globs(["**/*.min.js"]),
            vec!["**/*.min.js/**", "**/*.min.js"]
        );
        assert!(patterns_to_globs(["# c", "", "!keep", "/"]).is_empty());
    }
}
