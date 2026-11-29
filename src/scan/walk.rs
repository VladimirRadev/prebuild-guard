//! Directory walk: which entries are read and which are skipped.
//!
//! - Symbolic links are never followed; they are returned as [`EntryKind::Symlink`].
//! - Inside a `.git` directory only `hooks/*` (except `*.sample`), `config` and
//!   `info/attributes` are read.
//! - `node_modules/` is skipped unless requested.
//! - `target/` is skipped only when it is real cargo output (it holds `CACHEDIR.TAG` or
//!   `.rustc_info.json`); a planted `target/` folder is scanned.
//! - Paths matching the exclude globs are skipped.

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

pub struct WalkOptions<'a> {
    pub include_node_modules: bool,
    pub exclude: &'a GlobSet,
}

/// Every file and symlink under `root` that the scanner reads, sorted by path.
pub fn walk(root: &Path, opts: &WalkOptions<'_>) -> Vec<Entry> {
    let mut out = Vec::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| keep(root, e, opts));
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
    out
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

fn keep(root: &Path, e: &DirEntry, opts: &WalkOptions<'_>) -> bool {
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
    if name == "node_modules" && !opts.include_node_modules {
        return false;
    }
    if name == "target" && is_cargo_build_dir(e.path()) {
        return false;
    }
    true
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
        // A file named `.git` (a worktree or submodule pointer) holds nothing to scan.
        None => true,
        Some(sub) => match sub.as_slice() {
            [] => false,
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
        assert!(git_file_allowed("src/main.rs"));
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
