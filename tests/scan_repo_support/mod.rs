//! Helpers shared by the `scan_repo_*` integration tests.
#![allow(dead_code)]

use prebuild_guard::model::{Finding, Origin, Severity};
use prebuild_guard::scan::{scan_path, ScanOptions, ScanResult};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

/// Copy `tests/fixtures/<name>` into a fresh temporary directory. Git cannot store `.git`
/// directories or a nested `.gitattributes` safely, so fixtures name them `dot-git`,
/// `dot-gitattributes` and `dot-gitmodules`; the copy renames them back.
pub fn fixture(name: &str) -> TempDir {
    let tmp = TempDir::new().expect("tempdir");
    copy_renaming(&fixtures_dir().join(name), tmp.path());
    tmp
}

fn copy_renaming(src: &Path, dst: &Path) {
    for entry in fs::read_dir(src).unwrap_or_else(|e| panic!("read {}: {e}", src.display())) {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let target_name = match name.as_str() {
            "dot-git" => ".git".to_string(),
            "dot-gitattributes" => ".gitattributes".to_string(),
            "dot-gitmodules" => ".gitmodules".to_string(),
            _ => name,
        };
        let target = dst.join(target_name);
        if entry.file_type().unwrap().is_dir() {
            fs::create_dir_all(&target).unwrap();
            copy_renaming(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Write `contents` to `<root>/<rel>`, creating parent directories.
pub fn write(root: &Path, rel: &str, contents: impl AsRef<[u8]>) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

pub fn scan(root: &Path) -> ScanResult {
    scan_with(root, &ScanOptions::default())
}

pub fn scan_with(root: &Path, opts: &ScanOptions) -> ScanResult {
    scan_path(root, Origin::Repository, opts).expect("scan succeeds")
}

pub fn with_rule<'a>(result: &'a ScanResult, rule_id: &str) -> Vec<&'a Finding> {
    result
        .findings
        .iter()
        .filter(|f| f.rule_id == rule_id)
        .collect()
}

/// Assert that a finding with this rule id, severity and path exists, and return it.
pub fn expect_finding<'a>(
    result: &'a ScanResult,
    rule_id: &str,
    severity: Severity,
    path: &str,
) -> &'a Finding {
    result
        .findings
        .iter()
        .find(|f| f.rule_id == rule_id && f.severity == severity && f.location.path == path)
        .unwrap_or_else(|| {
            panic!(
                "expected {rule_id} {severity:?} at {path}; got:\n{}",
                describe(result)
            )
        })
}

pub fn describe(result: &ScanResult) -> String {
    result
        .findings
        .iter()
        .map(|f| {
            format!(
                "  {:?} {} {}:{:?} {}",
                f.severity, f.rule_id, f.location.path, f.location.line, f.message
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
