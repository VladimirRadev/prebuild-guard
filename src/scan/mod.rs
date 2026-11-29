//! The directory walker: collects files, classifies them and runs every analyzer.
//!
//! Nothing found here is ever executed: files are read as bytes, decoded as text and handed
//! to the analyzers.

pub mod classify;
pub mod context;
pub mod walk;

use crate::analyze::{all_analyzers, repo};
use crate::model::{Finding, Origin, ScanContext, ScannedFile};
use crate::rules::RulePack;
use anyhow::Context as _;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Name of the ignore file a repository may ship at its root.
pub const IGNORE_FILE: &str = ".prebuildguardignore";

pub struct ScanOptions {
    pub extra_rule_files: Vec<PathBuf>,
    /// Globs; plus patterns read from `<root>/.prebuildguardignore` when
    /// `respect_ignore_file` is set.
    pub exclude: Vec<String>,
    pub include_node_modules: bool,
    pub max_file_bytes: u64,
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
            respect_ignore_file: false,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanResult {
    pub root: String,
    pub files_scanned: u64,
    pub findings: Vec<Finding>,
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
    let analyzers = all_analyzers(pack);

    let ignore_patterns = read_ignore_file(root);
    let mut patterns: Vec<&str> = opts.exclude.iter().map(String::as_str).collect();
    if opts.respect_ignore_file {
        if let Some(p) = &ignore_patterns {
            patterns.extend(p.iter().map(String::as_str));
        }
    }
    let exclude = crate::rules::build_globset(&walk::patterns_to_globs(patterns))
        .context("invalid exclude pattern")?;

    let entries = walk::walk(
        root,
        &walk::WalkOptions {
            include_node_modules: opts.include_node_modules,
            exclude: &exclude,
        },
    );
    let manifests = context::collect(&entries, opts.max_file_bytes);
    let ctx = ScanContext {
        root: root.to_path_buf(),
        origin,
        proc_macro_dirs: manifests.proc_macro_dirs,
        lifecycle_script_targets: manifests.lifecycle_script_targets,
    };

    let mut findings = Vec::new();
    if let Some(p) = &ignore_patterns {
        findings.push(repo::ignore_file_finding(p, opts.respect_ignore_file, &ctx));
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
                let Some((bytes, complete)) = read_file(&entry.abs, opts.max_file_bytes) else {
                    continue;
                };
                files_scanned += 1;
                let decoded = classify::decode_text(&bytes);
                let binary = decoded.is_none();
                let text = if complete { decoded.as_deref() } else { None };
                let kind = classify::classify(
                    &entry.rel,
                    decoded.as_deref(),
                    binary,
                    &manifests.build_scripts,
                );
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
    })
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
