//! The directory walker: collects files, classifies them and runs every analyzer.
//!
//! Nothing found here is ever executed: files are read as bytes, decoded as text and handed
//! to the analyzers.

pub mod classify;
pub mod context;
pub mod walk;

use crate::analyze::{repo, scan_analyzers};
use crate::model::{Ecosystem, Finding, Origin, ScanContext, ScannedFile};
use crate::rules::RulePack;
use anyhow::Context as _;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Name of the ignore file a repository may ship at its root.
pub const IGNORE_FILE: &str = ".prebuildguardignore";

/// Default of [`ScanOptions::max_manifest_bytes`]; also the cap for the git config files that
/// analyzers read on their own (the config that defines a filter, included config files).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 16_000_000;

pub struct ScanOptions {
    pub extra_rule_files: Vec<PathBuf>,
    /// Globs; plus patterns read from `<root>/.prebuildguardignore` when
    /// `respect_ignore_file` is set.
    pub exclude: Vec<String>,
    pub include_node_modules: bool,
    /// Text rules read at most this many bytes of a file (the rest is reported as PG-REPO-004).
    pub max_file_bytes: u64,
    /// Files parsed structurally (package.json, Cargo.toml, lock files, git config files,
    /// .gitmodules, .gitattributes, .vscode/tasks.json, devcontainer.json) are read in full up
    /// to this cap, or `max_file_bytes` if that is larger. Above it, PG-REPO-004 is High.
    pub max_manifest_bytes: u64,
    /// Apply `<root>/.prebuildguardignore` (CLI `--respect-ignore-file`). Default false: the file
    /// lives in the scanned, untrusted repository, so it is only reported (PG-REPO-002).
    pub respect_ignore_file: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            extra_rule_files: Vec::new(),
            exclude: Vec::new(),
            include_node_modules: false,
            max_file_bytes: 2_000_000,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            respect_ignore_file: false,
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ScanResult {
    pub root: String,
    pub files_scanned: u64,
    pub findings: Vec<Finding>,
    /// Where each scanned dependency is pinned. The SARIF report uses it to point dependency
    /// findings at the repository's lock file. Not part of the JSON report.
    #[serde(skip)]
    pub lock_entries: Vec<LockEntry>,
}

/// A dependency's entry in a lock file of the scanned repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntry {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    /// Path of the lock file relative to the scan root.
    pub lock_file: String,
    /// 1-based line of the package entry, when known.
    pub line: Option<u32>,
}

/// Scan the directory `root`. Every finding carries `origin`.
pub fn scan_path(root: &Path, origin: Origin, opts: &ScanOptions) -> anyhow::Result<ScanResult> {
    let meta = std::fs::metadata(root)
        .with_context(|| format!("cannot read scan root {}", root.display()))?;
    anyhow::ensure!(
        meta.is_dir(),
        "scan root {} is not a directory",
        root.display()
    );

    let mut pack = RulePack::builtin();
    for file in &opts.extra_rule_files {
        pack.extend(RulePack::from_file(file)?);
    }

    let ignore_patterns = read_ignore_file(root);
    let exclude = exclude_globset(root, opts)?;

    let walked = walk::walk(
        root,
        &walk::WalkOptions {
            include_node_modules: opts.include_node_modules,
            skip_build_dirs: origin == Origin::Repository,
            exclude: &exclude,
        },
    );
    let manifest_bytes = opts.max_manifest_bytes.max(opts.max_file_bytes);
    let manifests = context::collect(root, &walked.entries, opts.max_file_bytes, manifest_bytes);
    let mut entries = walked.entries;
    // Files that a build or install step runs are read even inside skipped folders.
    let known: HashSet<String> = entries.iter().map(|e| e.rel.clone()).collect();
    let mut forced = Vec::new();
    for rel in &manifests.forced_files {
        if known.contains(rel) || exclude.is_match(rel) {
            continue;
        }
        if let Some(abs) = walk::safe_file(root, rel) {
            forced.push(rel.clone());
            entries.push(walk::Entry {
                rel: rel.clone(),
                abs,
                kind: walk::EntryKind::File,
            });
        }
    }

    let analyzers = scan_analyzers(pack, &manifests);
    let ctx = ScanContext {
        root: root.to_path_buf(),
        origin,
        proc_macro_dirs: manifests.proc_macro_dirs.clone(),
        lifecycle_script_targets: manifests.lifecycle_script_targets.clone(),
        build_time_files: manifests.build_time_files.clone(),
    };

    let mut findings = Vec::new();
    if let Some(p) = &ignore_patterns {
        findings.push(repo::ignore_file_finding(p, opts.respect_ignore_file, &ctx));
    }
    for dir in &walked.skipped {
        if dir.reason == walk::SkipReason::BuildDir {
            let prefix = format!("{}/", dir.rel);
            let inside = forced.iter().filter(|f| f.starts_with(&prefix)).count();
            let total = walk::count_files(&dir.abs);
            findings.push(repo::skipped_build_dir_finding(
                &dir.rel, total, inside, &ctx,
            ));
        }
    }
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut files_scanned = 0u64;
    for entry in &entries {
        match entry.kind {
            walk::EntryKind::Symlink => {
                findings.extend(repo::symlink_finding(
                    &entry.rel,
                    &entry.abs,
                    &canonical_root,
                    &ctx,
                ));
            }
            walk::EntryKind::File => {
                let manifest = classify::is_manifest(&entry.rel, &manifests);
                let limit = if manifest {
                    manifest_bytes
                } else {
                    opts.max_file_bytes
                };
                let Some((bytes, complete)) = read_file(&entry.abs, limit) else {
                    continue;
                };
                files_scanned += 1;
                let decoded = classify::decode_text(&bytes);
                let binary = decoded.is_none();
                let text = decoded.as_deref();
                let kind = classify::classify(&entry.rel, text, binary, &manifests);
                if !complete && !binary {
                    let why = if manifest {
                        repo::Truncation::Manifest
                    } else if ctx.lifecycle_script_targets.contains(&entry.rel)
                        || ctx.build_time_files.contains(&entry.rel)
                    {
                        repo::Truncation::Runs
                    } else {
                        repo::Truncation::Plain
                    };
                    findings.push(repo::truncated_finding(&entry.rel, limit, why, &ctx));
                }
                let file = ScannedFile {
                    rel_path: &entry.rel,
                    kind,
                    text,
                    bytes: &bytes,
                };
                for a in &analyzers {
                    if a.applies_to(&file, &ctx) {
                        findings.extend(a.analyze(&file, &ctx));
                    }
                }
            }
        }
    }
    sort_findings(&mut findings);
    Ok(ScanResult {
        root: root.display().to_string(),
        files_scanned,
        findings,
        lock_entries: Vec::new(),
    })
}

/// The paths a scan of `root` skips: `opts.exclude`, plus the patterns of the root's
/// `.prebuildguardignore` when `opts.respect_ignore_file` is set.
pub fn exclude_globset(root: &Path, opts: &ScanOptions) -> anyhow::Result<globset::GlobSet> {
    let ignore_patterns = if opts.respect_ignore_file {
        read_ignore_file(root)
    } else {
        None
    };
    let mut patterns: Vec<&str> = opts.exclude.iter().map(String::as_str).collect();
    if let Some(p) = &ignore_patterns {
        patterns.extend(p.iter().map(String::as_str));
    }
    crate::rules::build_globset(&walk::patterns_to_globs(patterns))
        .context("invalid exclude pattern")
}

/// Severity (highest first), then path, line, column and rule id.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.path.cmp(&b.location.path))
            .then_with(|| a.location.line.cmp(&b.location.line))
            .then_with(|| a.location.column.cmp(&b.location.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

/// The patterns of `<root>/.prebuildguardignore`, if the file exists (comments and blank lines
/// removed).
fn read_ignore_file(root: &Path) -> Option<Vec<String>> {
    let path = root.join(IGNORE_FILE);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let (bytes, _) = read_file(&path, 64 * 1024)?;
    let text = String::from_utf8_lossy(&bytes);
    Some(
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect(),
    )
}

/// The first `max` bytes of a file, and whether that is the whole file.
fn read_file(path: &Path, max: u64) -> Option<(Vec<u8>, bool)> {
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    let complete = u64::try_from(bytes.len()).is_ok_and(|n| n <= max);
    if !complete {
        bytes.truncate(usize::try_from(max).unwrap_or(usize::MAX));
    }
    Some((bytes, complete))
}
