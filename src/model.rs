use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    RustSource,
    BuildRs,
    CargoToml,
    CargoLock,
    PackageJson,
    PackageLock,
    JavaScript,
    TypeScript,
    Shell,
    PowerShell,
    Python,
    GitHook,
    GitConfig,
    GitAttributes,
    GitModules,
    VscodeTasks,
    VscodeSettings,
    Devcontainer,
    Binary,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Cargo,
    Npm,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Origin {
    Repository,
    Dependency {
        ecosystem: Ecosystem,
        name: String,
        version: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Path relative to the scan root, forward slashes.
    pub path: String,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String, // e.g. "PG-NPM-001"
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub location: Location,
    pub snippet: Option<String>, // max 200 chars, single line, secrets masked
    pub origin: Origin,
}

/// One file handed to analyzers. `text` is None for binary files or files above max size.
pub struct ScannedFile<'a> {
    pub rel_path: &'a str,
    pub kind: FileKind,
    pub text: Option<&'a str>,
    pub bytes: &'a [u8],
}

pub struct ScanContext {
    pub root: PathBuf,
    pub origin: Origin,
    /// Relative dirs (forward slashes, "" = root) whose Cargo.toml has `[lib] proc-macro = true`.
    pub proc_macro_dirs: Vec<String>,
    /// Relative paths of files referenced by npm lifecycle scripts (preinstall/install/postinstall/prepare).
    pub lifecycle_script_targets: Vec<String>,
    /// Relative paths (forward slashes) of files that run at build time: package build scripts,
    /// the modules and `include!` files they load (transitively), and every `.rs` file of a
    /// proc-macro crate outside its `tests/`, `benches/` and `examples/` dirs.
    pub build_time_files: Vec<String>,
}

pub trait Analyzer: Send + Sync {
    fn id(&self) -> &'static str;
    fn applies_to(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> bool;
    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding>;
}
