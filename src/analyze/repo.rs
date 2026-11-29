//! Repository structure analyzers: npm lifecycle scripts, Rust build-time code, git hooks,
//! filters, submodules and config, IDE auto-run files, executables, symlinks, the shipped
//! ignore file and hidden Unicode. JSON, TOML and git-config files are parsed, not regexed.

use crate::model::{Analyzer, FileKind, Finding, Location, ScanContext, ScannedFile, Severity};
use crate::rules::text;
use crate::rules::RuleMeta;
use crate::scan::classify::exec_format;
use crate::scan::context::{resolve, split, Manifests, DEVCONTAINER_COMMANDS, LIFECYCLE_SCRIPTS};
use crate::scan::walk::safe_file;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

pub const NPM_LIFECYCLE: &str = "PG-NPM-001";
pub const NPM_LIFECYCLE_FETCH: &str = "PG-NPM-002";
pub const NPM_BINDING_GYP: &str = "PG-NPM-003";
pub const RUST_BUILD_RS: &str = "PG-RUST-001";
pub const RUST_PROC_MACRO: &str = "PG-RUST-002";
pub const GIT_HOOK: &str = "PG-GIT-001";
pub const GIT_FILTER: &str = "PG-GIT-002";
pub const GIT_SUBMODULE: &str = "PG-GIT-003";
pub const GIT_CONFIG: &str = "PG-GIT-004";
pub const GIT_INCLUDE: &str = "PG-GIT-005";
pub const IDE_TASK: &str = "PG-IDE-001";
pub const IDE_DEVCONTAINER: &str = "PG-IDE-002";
pub const BIN_EXEC: &str = "PG-BIN-001";
pub const REPO_SYMLINK: &str = "PG-REPO-001";
pub const REPO_IGNORE_FILE: &str = "PG-REPO-002";
pub const REPO_BUILD_DIR: &str = "PG-REPO-003";
pub const REPO_TRUNCATED: &str = "PG-REPO-004";
pub const AI_HIDDEN_UNICODE: &str = "PG-AI-002";

/// At most this many hidden-Unicode findings per file.
const MAX_HIDDEN_PER_FILE: usize = 20;

/// Submodule hosts that are not reported.
const KNOWN_GIT_HOSTS: [&str; 4] = ["github.com", "gitlab.com", "bitbucket.org", "codeberg.org"];

/// Files that AI coding agents read as instructions.
const AGENT_INSTRUCTION_FILES: [&str; 5] = [
    "CLAUDE.md",
    "AGENTS.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
];

const T_NPM_001: &str = "npm lifecycle script runs on install";
const T_NPM_002: &str = "npm lifecycle script downloads or decodes code";
const T_NPM_003: &str = "binding.gyp present: node-gyp builds native code on install";
const T_RUST_001: &str = "Cargo build script runs at build time";
const T_RUST_002: &str = "Procedural macro crate runs at compile time";
const T_GIT_001: &str = "Active git hook";
const T_GIT_002: &str = "Git filter driver in attributes";
const T_GIT_003: &str = "Risky git submodule URL";
const T_GIT_004: &str = "Git config runs a command";
const T_GIT_005: &str = "Git config includes another config file";
const T_IDE_001: &str = "VS Code task runs when the folder opens";
const T_IDE_002: &str = "Dev container lifecycle command";
const T_BIN_001: &str = "Executable binary in the tree";
const T_REPO_001: &str = "Symbolic link points outside the scanned folder";
const T_REPO_002: &str = "Repository ships its own ignore file";
const T_REPO_003: &str = "Build directory skipped";
const T_REPO_004: &str = "File truncated for analysis";
const T_AI_002: &str = "Hidden Unicode characters";

/// The structural analyzers of this module.
pub fn analyzers() -> Vec<Box<dyn Analyzer>> {
    analyzers_for(&Manifests::default())
}

/// The structural analyzers, given the facts read from the scanned folder's manifests.
pub fn analyzers_for(manifests: &Manifests) -> Vec<Box<dyn Analyzer>> {
    vec![
        Box::new(NpmAnalyzer),
        Box::new(RustCrateAnalyzer),
        Box::new(GitAnalyzer),
        Box::new(IdeAnalyzer),
        Box::new(BinaryAnalyzer {
            run_by_tools: manifests.ide_targets.iter().cloned().collect(),
        }),
        Box::new(HiddenUnicodeAnalyzer),
    ]
}

/// Metadata of the rules this module reports (for `prebuild-guard rules` and SARIF). The
/// severity is the highest one the rule can report.
pub fn rules() -> Vec<RuleMeta> {
    use Severity::*;
    [
        (NPM_LIFECYCLE, Medium, T_NPM_001, "package.json defines a script that npm runs automatically on `npm install`: preinstall, install, postinstall, prepublish, preprepare, prepare or postprepare."),
        (NPM_LIFECYCLE_FETCH, High, T_NPM_002, "An npm lifecycle script uses curl, wget, `node -e`, PowerShell, base64 or a pipe into sh."),
        (NPM_BINDING_GYP, Medium, T_NPM_003, "A binding.gyp file next to package.json: `npm install` runs node-gyp, which compiles and links native code from the package."),
        (RUST_BUILD_RS, Info, T_RUST_001, "A Cargo build script (build.rs next to a [package] Cargo.toml, or package.build) runs with your user's rights during `cargo build`."),
        (RUST_PROC_MACRO, Info, T_RUST_002, "A crate with `[lib] proc-macro = true` runs code inside the compiler during `cargo build`."),
        (GIT_HOOK, High, T_GIT_001, "A file in a git hooks folder (.git/hooks, an embedded bare repository or a gitdir: target) that git runs automatically (sample hooks are ignored)."),
        (GIT_FILTER, High, T_GIT_002, "A `filter=` attribute in .gitattributes (Medium); High when .git/config defines that filter's smudge, clean or process command. `filter=lfs` with the standard git-lfs commands is Info."),
        (GIT_SUBMODULE, High, T_GIT_003, "A .gitmodules URL using the ext:: or file:// transport or a local path (High), or a host other than github.com, gitlab.com, bitbucket.org and codeberg.org (Medium)."),
        (GIT_CONFIG, High, T_GIT_004, "A git config sets a key that makes git run a command: core.hooksPath, core.fsmonitor (a command, not a boolean), core.sshCommand, core.pager, core.editor, core.gitProxy, diff.external, diff.<driver>.textconv, merge.<driver>.driver, filter.<driver>.process, credential.helper, gpg.program, sequence.editor, or a shell (`!`) alias."),
        (GIT_INCLUDE, High, T_GIT_005, "A git config has include.path or includeIf.<condition>.path (Medium); High when the included file is inside the repository and sets a key that runs a command."),
        (IDE_TASK, High, T_IDE_001, "A .vscode/tasks.json task with runOptions.runOn = folderOpen runs as soon as the folder is opened."),
        (IDE_DEVCONTAINER, High, T_IDE_002, "devcontainer.json initializeCommand runs on the host (High); onCreateCommand, updateContentCommand, postCreateCommand, postStartCommand and postAttachCommand run in the container (Medium)."),
        (BIN_EXEC, Medium, T_BIN_001, "An ELF, PE or Mach-O executable is part of the tree (Low); Medium when it is a git hook or an npm lifecycle script, a VS Code task or a dev container command runs it."),
        (REPO_SYMLINK, High, T_REPO_001, "A symbolic link whose target resolves outside the scanned folder."),
        (REPO_IGNORE_FILE, Medium, T_REPO_002, "The repository ships .prebuildguardignore. It is not applied unless --respect-ignore-file is given (then Info)."),
        (REPO_BUILD_DIR, Low, T_REPO_003, "A cargo build directory (target/ with CACHEDIR.TAG or .rustc_info.json) was skipped in a repository scan. Files inside it that a build script, an install script or Cargo.toml names are still scanned."),
        (REPO_TRUNCATED, High, T_REPO_004, "A text file is larger than the size limit; only its first part was analysed (Low). Medium when a build or install step runs the file. High for a file that is parsed structurally (package.json, Cargo.toml, lock files, git config, .gitmodules, .gitattributes, tasks.json, devcontainer.json) and is larger than the manifest cap (16 MB by default): its scripts or build settings could not be checked."),
        (AI_HIDDEN_UNICODE, High, T_AI_002, "Zero-width, bidirectional-control or tag characters (U+200B-U+200F, U+202A-U+202E, U+2060-U+2064, U+2066-U+2069, U+061C, U+180E, U+E0000-U+E007F, U+FEFF not at file start). A joiner inside an emoji sequence and an emoji flag tag sequence are not reported. High in AI-agent instruction files, Medium elsewhere."),
    ]
    .into_iter()
    .map(|(id, sev, title, desc)| RuleMeta::new(id, sev, title, desc))
    .collect()
}

#[allow(clippy::too_many_arguments)]
fn finding(
    rule_id: &str,
    severity: Severity,
    title: &str,
    message: String,
    path: &str,
    line: Option<u32>,
    column: Option<u32>,
    snippet: Option<String>,
    ctx: &ScanContext,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        title: title.to_string(),
        message,
        location: Location {
            path: path.to_string(),
            line,
            column,
        },
        snippet,
        origin: ctx.origin.clone(),
    }
}

/// 1-based line of a byte offset.
fn line_of(text: &str, offset: usize) -> u32 {
    text::line_col(text, offset).0
}

fn line_snippet(text: &str, line: u32) -> Option<String> {
    text::nth_line(text, line).map(text::snippet)
}

/// Short, safe rendering of a command for a message.
fn show(cmd: &str) -> String {
    let s = text::snippet(cmd);
    if s.chars().count() > 120 {
        let cut: String = s.chars().take(119).collect();
        format!("{cut}…")
    } else {
        s
    }
}

// ---------------------------------------------------------------- npm (PG-NPM-001/002)

pub struct NpmAnalyzer;

fn npm_fetch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(curl|wget|powershell|pwsh)\b|\bnode(?:\.exe)?\s+(?:-e|--eval|-p|--print)\b|base64|\|\s*(?:ba|z|da|k)?sh\b",
        )
        .expect("valid regex")
    })
}

/// Byte offset of `"key":` inside the `"scripts"` object of a package.json text.
fn script_key_offset(text: &str, key: &str) -> Option<usize> {
    let scripts = Regex::new(r#""scripts"\s*:"#).ok()?.find(text)?.end();
    let re = Regex::new(&format!(r#""{}"\s*:"#, regex::escape(key))).ok()?;
    re.find(&text[scripts..]).map(|m| scripts + m.start())
}

impl Analyzer for NpmAnalyzer {
    fn id(&self) -> &'static str {
        "repo_npm"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        (file.kind == FileKind::PackageJson && file.text.is_some())
            || split(file.rel_path).1 == "binding.gyp"
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        if split(file.rel_path).1 == "binding.gyp" {
            return binding_gyp(file, ctx).into_iter().collect();
        }
        let Some(text) = file.text else {
            return Vec::new();
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
            return Vec::new();
        };
        let Some(scripts) = json.get("scripts").and_then(|s| s.as_object()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for key in LIFECYCLE_SCRIPTS {
            let Some(body) = scripts.get(key).and_then(|v| v.as_str()) else {
                continue;
            };
            let line = script_key_offset(text, key).map(|o| line_of(text, o));
            let snippet = line.and_then(|l| line_snippet(text, l));
            out.push(finding(
                NPM_LIFECYCLE,
                Severity::Medium,
                T_NPM_001,
                format!(
                    "The `{key}` script runs automatically on `npm install`: {}",
                    show(body)
                ),
                file.rel_path,
                line,
                None,
                snippet.clone(),
                ctx,
            ));
            let techniques: Vec<String> = npm_fetch_re()
                .find_iter(body)
                .map(|m| m.as_str().split_whitespace().collect::<Vec<_>>().join(" "))
                .collect();
            if !techniques.is_empty() {
                let mut uniq: Vec<String> = Vec::new();
                for t in techniques {
                    if !uniq.contains(&t) {
                        uniq.push(t);
                    }
                }
                out.push(finding(
                    NPM_LIFECYCLE_FETCH,
                    Severity::High,
                    T_NPM_002,
                    format!(
                        "The `{key}` lifecycle script uses {}; it can fetch or decode code and run it during `npm install`.",
                        uniq.join(", ")
                    ),
                    file.rel_path,
                    line,
                    None,
                    snippet,
                    ctx,
                ));
            }
        }
        out
    }
}

/// PG-NPM-003 for a `binding.gyp` next to a `package.json`.
fn binding_gyp(file: &ScannedFile<'_>, ctx: &ScanContext) -> Option<Finding> {
    let (dir, _) = split(file.rel_path);
    let manifest = if dir.is_empty() {
        "package.json".to_string()
    } else {
        format!("{dir}/package.json")
    };
    safe_file(&ctx.root, &manifest)?;
    Some(finding(
        NPM_BINDING_GYP,
        Severity::Medium,
        T_NPM_003,
        format!(
            "{} sits next to {manifest}: `npm install` runs node-gyp, which compiles and links the native code this file describes (unless the package defines its own install script).",
            file.rel_path
        ),
        file.rel_path,
        None,
        None,
        None,
        ctx,
    ))
}

// ---------------------------------------------------------------- Rust (PG-RUST-001/002)

pub struct RustCrateAnalyzer;

impl Analyzer for RustCrateAnalyzer {
    fn id(&self) -> &'static str {
        "repo_rust"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        matches!(file.kind, FileKind::BuildRs | FileKind::CargoToml)
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        match file.kind {
            FileKind::BuildRs => vec![finding(
                RUST_BUILD_RS,
                Severity::Info,
                T_RUST_001,
                format!(
                    "{} is a Cargo build script: it runs on your machine, with your user's rights, during `cargo build`. Read it before building.",
                    file.rel_path
                ),
                file.rel_path,
                None,
                None,
                None,
                ctx,
            )],
            FileKind::CargoToml => {
                let (dir, _) = split(file.rel_path);
                if !ctx.proc_macro_dirs.iter().any(|d| d == dir) {
                    return Vec::new();
                }
                let line = file.text.and_then(|t| {
                    Regex::new(r"proc[-_]macro\s*=\s*true")
                        .ok()?
                        .find(t)
                        .map(|m| line_of(t, m.start()))
                });
                let snippet = file
                    .text
                    .zip(line)
                    .and_then(|(t, l)| line_snippet(t, l));
                vec![finding(
                    RUST_PROC_MACRO,
                    Severity::Info,
                    T_RUST_002,
                    "This crate is a procedural macro: its code runs inside the compiler during `cargo build` and `cargo check`, and in IDEs that expand macros.".to_string(),
                    file.rel_path,
                    line,
                    None,
                    snippet,
                    ctx,
                )]
            }
            _ => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------- git (PG-GIT-001..004)

/// One `key = value` entry of a git-config style file (`.git/config`, `.gitmodules`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitConfigEntry {
    /// Lower-case section name.
    pub section: String,
    pub subsection: Option<String>,
    /// Lower-case key.
    pub key: String,
    pub value: String,
    /// 1-based line of the key.
    pub line: u32,
}

/// Parse git-config syntax: `[section]`, `[section "sub"]`, `[section.sub]`, `key = value`,
/// `#`/`;` comments, quoted values and `\` line continuations. A key without `=` is `true`.
pub fn parse_git_config(text: &str) -> Vec<GitConfigEntry> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut subsection: Option<String> = None;
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line_no = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let mut line = lines[i].trim().to_string();
        i += 1;
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let Some(end) = line.find(']') else {
                continue;
            };
            let header = line[1..end].trim();
            if let Some((name, rest)) = header.split_once(char::is_whitespace) {
                section = name.to_ascii_lowercase();
                subsection = Some(rest.trim().trim_matches('"').to_string());
            } else if let Some((name, sub)) = header.split_once('.') {
                section = name.to_ascii_lowercase();
                subsection = Some(sub.to_ascii_lowercase());
            } else {
                section = header.to_ascii_lowercase();
                subsection = None;
            }
            let rest = line[end + 1..].trim().to_string();
            if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
                continue;
            }
            line = rest;
        }
        while line.ends_with('\\') && i < lines.len() {
            line.pop();
            line.push_str(lines[i].trim());
            i += 1;
        }
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), unquote_git_value(v)),
            None => (line.trim().to_ascii_lowercase(), "true".to_string()),
        };
        if key.is_empty() {
            continue;
        }
        out.push(GitConfigEntry {
            section: section.clone(),
            subsection: subsection.clone(),
            key,
            value,
            line: line_no,
        });
    }
    out
}

fn unquote_git_value(raw: &str) -> String {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw.trim().chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => {}
            },
            '#' | ';' if !in_quotes => break,
            _ => out.push(c),
        }
    }
    out.trim().to_string()
}

pub struct GitAnalyzer;

impl Analyzer for GitAnalyzer {
    fn id(&self) -> &'static str {
        "repo_git"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        matches!(
            file.kind,
            FileKind::GitHook
                | FileKind::GitAttributes
                | FileKind::GitModules
                | FileKind::GitConfig
        )
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        match file.kind {
            FileKind::GitHook => vec![git_hook(file, ctx)],
            FileKind::GitAttributes => git_attributes(file, ctx),
            FileKind::GitModules => git_modules(file, ctx),
            FileKind::GitConfig => git_config(file, ctx),
            _ => Vec::new(),
        }
    }
}

fn git_hook(file: &ScannedFile<'_>, ctx: &ScanContext) -> Finding {
    let name = file.rel_path.rsplit('/').next().unwrap_or(file.rel_path);
    finding(
        GIT_HOOK,
        Severity::High,
        T_GIT_001,
        format!(
            "Git hook `{name}` is active: git runs it automatically (for example on commit, checkout or merge). A cloned repository never contains hooks, so this one came with an archive or was planted."
        ),
        file.rel_path,
        None,
        None,
        None,
        ctx,
    )
}

/// The `.git/config` that governs a `.gitattributes` or `.git/info/attributes` file.
fn governing_git_config(root: &Path, rel_path: &str) -> Option<String> {
    let mut dir = if let Some(i) = rel_path.find(".git/info/attributes") {
        rel_path[..i].trim_end_matches('/').to_string()
    } else {
        split(rel_path).0.to_string()
    };
    loop {
        let cfg = if dir.is_empty() {
            root.join(".git").join("config")
        } else {
            root.join(&dir).join(".git").join("config")
        };
        if let Ok(meta) = std::fs::symlink_metadata(&cfg) {
            if meta.is_file() && meta.len() <= crate::scan::DEFAULT_MAX_MANIFEST_BYTES {
                return std::fs::read_to_string(&cfg).ok();
            }
        }
        if dir.is_empty() {
            return None;
        }
        dir = split(&dir).0.to_string();
    }
}

fn git_attributes(file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
    let Some(text) = file.text else {
        return Vec::new();
    };
    let config = governing_git_config(&ctx.root, file.rel_path)
        .map(|c| parse_git_config(&c))
        .unwrap_or_default();
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let pattern = parts.next().unwrap_or_default();
        for attr in parts {
            let Some(name) = attr.strip_prefix("filter=") else {
                continue;
            };
            let commands: Vec<&GitConfigEntry> = config
                .iter()
                .filter(|e| {
                    e.section == "filter"
                        && e.subsection.as_deref() == Some(name)
                        && matches!(e.key.as_str(), "smudge" | "clean" | "process")
                })
                .collect();
            let standard_lfs =
                name == "lfs" && commands.iter().all(|e| is_git_lfs_command(&e.value));
            let (severity, message) = if standard_lfs {
                (
                    Severity::Info,
                    format!(
                        "Files matching `{pattern}` are stored with Git LFS (filter=lfs). Git runs git-lfs for them on checkout and add."
                    ),
                )
            } else if commands.is_empty() {
                (
                    Severity::Medium,
                    format!(
                        "Files matching `{pattern}` use the git filter `{name}`. A filter runs a configured command on checkout and add; this repository does not define one in .git/config."
                    ),
                )
            } else {
                let cmds: Vec<String> = commands
                    .iter()
                    .map(|e| format!("{} = {}", e.key, show(&e.value)))
                    .collect();
                (
                    Severity::High,
                    format!(
                        "Files matching `{pattern}` use the git filter `{name}`, and .git/config defines its command ({}). Git runs it on every checkout and add.",
                        cmds.join("; ")
                    ),
                )
            };
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            out.push(finding(
                GIT_FILTER,
                severity,
                T_GIT_002,
                message,
                file.rel_path,
                Some(line_no),
                None,
                Some(text::snippet(raw)),
                ctx,
            ));
        }
    }
    out
}

/// How a submodule URL is reported: `None` = fine.
fn classify_submodule_url(url: &str) -> Option<(Severity, String)> {
    let u = url.trim();
    let lower = u.to_ascii_lowercase();
    if lower.starts_with("ext::") {
        return Some((
            Severity::High,
            "uses the ext:: transport, which runs an arbitrary command".into(),
        ));
    }
    if lower.starts_with("file://") {
        return Some((
            Severity::High,
            "uses the file:// transport, which reads a repository from your local disk".into(),
        ));
    }
    if u.starts_with("./") || u.starts_with("../") {
        return None;
    }
    let windows_path = u.len() >= 3
        && u.as_bytes()[0].is_ascii_alphabetic()
        && u.as_bytes()[1] == b':'
        && matches!(u.as_bytes()[2], b'\\' | b'/');
    if u.starts_with('/') || u.starts_with('\\') || u.starts_with('~') || windows_path {
        return Some((
            Severity::High,
            "is a local path, which reads a repository from your local disk".into(),
        ));
    }
    match url_host(u) {
        Some(host) => {
            let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
            if KNOWN_GIT_HOSTS.contains(&host.as_str()) {
                None
            } else {
                Some((
                    Severity::Medium,
                    format!("points to the host `{host}`, which is not a well-known git host"),
                ))
            }
        }
        None => Some((Severity::Medium, "has no recognisable host".to_string())),
    }
}

/// Host of `scheme://[user@]host[:port]/path` or of scp-like `[user@]host:path`.
fn url_host(url: &str) -> Option<String> {
    let rest = if let Some((_, rest)) = url.split_once("://") {
        rest.split(['/', '?', '#']).next()?
    } else {
        let (before, _) = url.split_once(':')?;
        if before.contains('/') {
            return None;
        }
        before
    };
    let host = rest.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host.split(']').next()?.trim_start_matches('[')
    } else {
        host.split(':').next()?
    };
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn git_modules(file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
    let Some(text) = file.text else {
        return Vec::new();
    };
    parse_git_config(text)
        .into_iter()
        .filter(|e| e.section == "submodule" && e.key == "url")
        .filter_map(|e| {
            let (severity, why) = classify_submodule_url(&e.value)?;
            let name = e.subsection.clone().unwrap_or_default();
            Some(finding(
                GIT_SUBMODULE,
                severity,
                T_GIT_003,
                format!(
                    "Submodule `{name}` URL `{}` {why}. `git submodule update` fetches from it.",
                    show(&e.value)
                ),
                file.rel_path,
                Some(e.line),
                None,
                line_snippet(text, e.line),
                ctx,
            ))
        })
        .collect()
}

/// `git-lfs ...` or `git lfs ...`: the commands `git lfs install` writes.
fn is_git_lfs_command(value: &str) -> bool {
    let v = value.trim_start();
    v.starts_with("git-lfs ") || v.starts_with("git lfs ") || v == "git-lfs"
}

/// A git boolean (`core.fsmonitor = true` uses git's own monitor and runs no command).
fn is_git_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0" | ""
    )
}

/// Why a git-config entry makes git run a command, or `None`.
fn command_key_reason(e: &GitConfigEntry) -> Option<&'static str> {
    let value = e.value.trim();
    Some(
        match (e.section.as_str(), e.subsection.as_deref(), e.key.as_str()) {
            ("core", None, "hookspath") => {
                "points git at a different hooks folder, whose scripts git runs automatically"
            }
            ("core", None, "fsmonitor") if !is_git_bool(value) => {
                "sets a file-system monitor command, which git runs on `git status` and most other commands"
            }
            ("core", None, "sshcommand") => {
                "replaces the ssh command, which git runs on every fetch and push"
            }
            ("core", None, "pager") => {
                "sets the pager command, which git runs whenever it shows long output"
            }
            ("core", None, "editor") => {
                "sets the editor command, which git runs for commit messages and interactive commands"
            }
            ("core", None, "gitproxy") => {
                "sets a proxy command, which git runs to connect to git:// remotes"
            }
            ("diff", None, "external") => {
                "sets an external diff command, which git runs on `git diff`"
            }
            ("diff", Some(_), "textconv") => {
                "sets a text-conversion command, which git runs whenever it shows a diff of matching files"
            }
            ("merge", Some(_), "driver") => {
                "sets a merge driver command, which git runs when it merges matching files"
            }
            ("filter", Some(sub), "process") if !(sub == "lfs" && is_git_lfs_command(value)) => {
                "sets a long-running filter process, which git starts on checkout and add"
            }
            ("credential", _, "helper") => {
                "sets a credential helper command, which git runs whenever it needs a password or token"
            }
            ("gpg", _, "program") => {
                "sets the signing program, which git runs to sign or verify commits and tags"
            }
            ("sequence", None, "editor") => {
                "sets the rebase sequence editor, which git runs on `git rebase -i`"
            }
            ("alias", _, _) if value.starts_with('!') => {
                "defines a shell alias, which runs a shell command"
            }
            _ => return None,
        },
    )
}

fn full_key(e: &GitConfigEntry) -> String {
    match &e.subsection {
        Some(sub) => format!("{}.{}.{}", e.section, sub, e.key),
        None => format!("{}.{}", e.section, e.key),
    }
}

fn is_include(e: &GitConfigEntry) -> bool {
    e.key == "path"
        && ((e.section == "include" && e.subsection.is_none())
            || (e.section == "includeif" && e.subsection.is_some()))
}

fn git_config(file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
    let Some(text) = file.text else {
        return Vec::new();
    };
    let entries = parse_git_config(text);
    let mut out = Vec::new();
    for e in &entries {
        if is_include(e) {
            out.push(git_include(file, text, e, ctx));
            continue;
        }
        let Some(why) = command_key_reason(e) else {
            continue;
        };
        out.push(finding(
            GIT_CONFIG,
            Severity::High,
            T_GIT_004,
            format!(
                "`{} = {}` {why}. A cloned repository never ships its git config, so this one came with an archive or was planted.",
                full_key(e),
                show(&e.value)
            ),
            file.rel_path,
            Some(e.line),
            None,
            line_snippet(text, e.line),
            ctx,
        ));
    }
    out
}

/// The path (relative to the root) of the file an include entry of `config_rel` names, when
/// it is inside the scanned folder.
fn include_target(root: &Path, config_rel: &str, value: &str) -> Option<String> {
    let v = value.trim();
    if v.starts_with('~') {
        return None;
    }
    let v = v.replace('\\', "/");
    if v.starts_with('/') || v.contains(':') {
        let canonical = root.canonicalize().ok()?;
        let inside = Path::new(&v).strip_prefix(&canonical).ok()?;
        let parts: Vec<String> = inside
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        return resolve("", &parts.join("/"));
    }
    resolve(split(config_rel).0, &v)
}

/// The command-running keys (`key (line N)`) set by the git config `rel` and by the files it
/// includes, up to git's include depth of 10.
fn included_command_keys(
    root: &Path,
    rel: &str,
    depth: usize,
    seen: &mut HashSet<String>,
) -> Vec<String> {
    if depth > 10 || !seen.insert(rel.to_string()) {
        return Vec::new();
    }
    let Some(abs) = safe_file(root, rel) else {
        return Vec::new();
    };
    let Some(text) = std::fs::metadata(&abs)
        .ok()
        .filter(|m| m.len() <= crate::scan::DEFAULT_MAX_MANIFEST_BYTES)
        .and_then(|_| std::fs::read(&abs).ok())
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&text);
    let mut out = Vec::new();
    for e in parse_git_config(&text) {
        if is_include(&e) {
            if let Some(next) = include_target(root, rel, &e.value) {
                out.extend(included_command_keys(root, &next, depth + 1, seen));
            }
        } else if command_key_reason(&e).is_some() {
            out.push(format!("{} in {rel} (line {})", full_key(&e), e.line));
        }
    }
    out
}

/// PG-GIT-005 for one `include.path` / `includeIf.<condition>.path` entry.
fn git_include(
    file: &ScannedFile<'_>,
    text: &str,
    e: &GitConfigEntry,
    ctx: &ScanContext,
) -> Finding {
    let key = full_key(e);
    let target = include_target(&ctx.root, file.rel_path, &e.value);
    let keys = target
        .as_deref()
        .map(|t| included_command_keys(&ctx.root, t, 0, &mut HashSet::new()))
        .unwrap_or_default();
    let (severity, message) = if keys.is_empty() {
        let place = match &target {
            Some(t) => format!("the repository file {t}"),
            None => "a file outside the repository".to_string(),
        };
        (
            Severity::Medium,
            format!(
                "`{key} = {}` makes git also read {place}. Settings in an included file can make git run commands; check it before you run git here.",
                show(&e.value)
            ),
        )
    } else {
        (
            Severity::High,
            format!(
                "`{key} = {}` makes git read {}, which sets keys that run commands: {}.",
                show(&e.value),
                target.as_deref().unwrap_or_default(),
                keys.iter().map(|k| show(k)).collect::<Vec<_>>().join("; ")
            ),
        )
    };
    finding(
        GIT_INCLUDE,
        severity,
        T_GIT_005,
        message,
        file.rel_path,
        Some(e.line),
        None,
        line_snippet(text, e.line),
        ctx,
    )
}

// ---------------------------------------------------------------- IDE (PG-IDE-001/002)

/// Replace JSONC comments and trailing commas by spaces. Byte offsets and line numbers of the
/// result match the input, so positions found in it are valid in the original text.
pub fn strip_jsonc(src: &str) -> String {
    #[derive(PartialEq)]
    enum State {
        Code,
        Str,
        Line,
        Block,
    }
    let mut out = String::with_capacity(src.len());
    let mut state = State::Code;
    let mut chars = src.char_indices().peekable();
    let blank = |out: &mut String, c: char| {
        if c == '\n' {
            out.push('\n');
        } else {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        }
    };
    while let Some((_, c)) = chars.next() {
        match state {
            State::Code => match c {
                '"' => {
                    state = State::Str;
                    out.push(c);
                }
                '/' if chars.peek().map(|&(_, n)| n) == Some('/') => {
                    state = State::Line;
                    out.push(' ');
                }
                '/' if chars.peek().map(|&(_, n)| n) == Some('*') => {
                    chars.next();
                    state = State::Block;
                    out.push_str("  ");
                }
                _ => out.push(c),
            },
            State::Str => {
                out.push(c);
                if c == '\\' {
                    if let Some((_, n)) = chars.next() {
                        out.push(n);
                    }
                } else if c == '"' {
                    state = State::Code;
                }
            }
            State::Line => {
                if c == '\n' {
                    state = State::Code;
                }
                blank(&mut out, c);
            }
            State::Block => {
                if c == '*' && chars.peek().map(|&(_, n)| n) == Some('/') {
                    chars.next();
                    state = State::Code;
                    out.push_str("  ");
                } else {
                    blank(&mut out, c);
                }
            }
        }
    }
    remove_trailing_commas(&out)
}

fn remove_trailing_commas(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 1;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b',' {
            let next = bytes[i + 1..].iter().find(|c| !c.is_ascii_whitespace());
            if matches!(next, Some(b'}') | Some(b']')) {
                out[i] = b' ';
            }
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// A JSON command value (string, array or object of commands) as one line of text.
pub fn command_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(a) => a.iter().map(command_text).collect::<Vec<_>>().join(" "),
        serde_json::Value::Object(o) => o
            .iter()
            .map(|(k, v)| format!("{k}: {}", command_text(v)))
            .collect::<Vec<_>>()
            .join("; "),
        other => other.to_string(),
    }
}

pub struct IdeAnalyzer;

impl Analyzer for IdeAnalyzer {
    fn id(&self) -> &'static str {
        "repo_ide"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        matches!(file.kind, FileKind::VscodeTasks | FileKind::Devcontainer) && file.text.is_some()
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(text) = file.text else {
            return Vec::new();
        };
        let clean = strip_jsonc(text);
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&clean) else {
            return Vec::new();
        };
        match file.kind {
            FileKind::VscodeTasks => vscode_tasks(file, text, &clean, &json, ctx),
            FileKind::Devcontainer => devcontainer(file, text, &clean, &json, ctx),
            _ => Vec::new(),
        }
    }
}

fn vscode_tasks(
    file: &ScannedFile<'_>,
    text: &str,
    clean: &str,
    json: &serde_json::Value,
    ctx: &ScanContext,
) -> Vec<Finding> {
    let Some(tasks) = json.get("tasks").and_then(|t| t.as_array()) else {
        return Vec::new();
    };
    let positions: Vec<usize> = Regex::new(r#""runOn"\s*:\s*"folderOpen""#)
        .map(|re| re.find_iter(clean).map(|m| m.start()).collect())
        .unwrap_or_default();
    let mut nth = 0;
    let mut out = Vec::new();
    for task in tasks {
        let run_on = task
            .get("runOptions")
            .and_then(|r| r.get("runOn"))
            .and_then(|r| r.as_str());
        if run_on != Some("folderOpen") {
            continue;
        }
        let line = positions.get(nth).map(|&o| line_of(clean, o));
        nth += 1;
        let label = task
            .get("label")
            .or_else(|| task.get("taskName"))
            .map(command_text)
            .unwrap_or_else(|| "(no label)".into());
        let mut cmd = task.get("command").map(command_text).unwrap_or_default();
        if let Some(args) = task.get("args") {
            cmd = format!("{cmd} {}", command_text(args));
        }
        out.push(finding(
            IDE_TASK,
            Severity::High,
            T_IDE_001,
            format!(
                "Task `{}` runs automatically when the folder is opened in VS Code (runOn: folderOpen): {}",
                show(&label),
                show(cmd.trim())
            ),
            file.rel_path,
            line,
            None,
            line.and_then(|l| line_snippet(text, l)),
            ctx,
        ));
    }
    out
}

fn devcontainer(
    file: &ScannedFile<'_>,
    text: &str,
    clean: &str,
    json: &serde_json::Value,
    ctx: &ScanContext,
) -> Vec<Finding> {
    const KEYS: [(&str, Severity, &str); 6] = [
        (
            "initializeCommand",
            Severity::High,
            "runs on your host machine, outside the container, before the container is created",
        ),
        (
            "onCreateCommand",
            Severity::Medium,
            "runs inside the container when it is first created",
        ),
        (
            "updateContentCommand",
            Severity::Medium,
            "runs inside the container after it is created and whenever its content is updated",
        ),
        (
            "postCreateCommand",
            Severity::Medium,
            "runs inside the container after it is created",
        ),
        (
            "postStartCommand",
            Severity::Medium,
            "runs inside the container every time it starts",
        ),
        (
            "postAttachCommand",
            Severity::Medium,
            "runs inside the container every time a tool attaches to it",
        ),
    ];
    debug_assert!(KEYS.iter().map(|k| k.0).eq(DEVCONTAINER_COMMANDS));
    let mut out = Vec::new();
    for (key, severity, why) in KEYS {
        let Some(value) = json.get(key) else {
            continue;
        };
        let line = Regex::new(&format!(r#""{key}"\s*:"#))
            .ok()
            .and_then(|re| re.find(clean))
            .map(|m| line_of(clean, m.start()));
        out.push(finding(
            IDE_DEVCONTAINER,
            severity,
            T_IDE_002,
            format!("`{key}` {why}: {}", show(&command_text(value))),
            file.rel_path,
            line,
            None,
            line.and_then(|l| line_snippet(text, l)),
            ctx,
        ));
    }
    out
}

// ---------------------------------------------------------------- binaries (PG-BIN-001)

/// PG-BIN-001. `run_by_tools` holds the files that VS Code tasks and dev container commands run.
#[derive(Default)]
pub struct BinaryAnalyzer {
    pub run_by_tools: HashSet<String>,
}

impl Analyzer for BinaryAnalyzer {
    fn id(&self) -> &'static str {
        "repo_binary"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        matches!(file.kind, FileKind::Binary | FileKind::GitHook)
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(format) = exec_format(file.bytes) else {
            return Vec::new();
        };
        let rel = file.rel_path;
        let runner = if file.kind == FileKind::GitHook {
            Some("git runs it as a hook")
        } else if ctx.lifecycle_script_targets.iter().any(|t| t == rel) {
            Some("an npm lifecycle script runs it on `npm install`")
        } else if self.run_by_tools.contains(rel) {
            Some("a VS Code task or a dev container command runs it")
        } else {
            None
        };
        let (severity, why) = match runner {
            Some(r) => (Severity::Medium, format!("{r}.")),
            None => (
                Severity::Low,
                "No install script, IDE task or git hook of this repository runs it; check that no build step does."
                    .to_string(),
            ),
        };
        vec![finding(
            BIN_EXEC,
            severity,
            T_BIN_001,
            format!("{rel} is an {}. {why}", format.name()),
            rel,
            None,
            None,
            None,
            ctx,
        )]
    }
}

// ---------------------------------------------------------------- symlinks (PG-REPO-001)

/// Lexically remove `.` and `..` from an absolute path.
fn normalize(path: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// PG-REPO-001 for a symlink at `abs` (relative path `rel`) whose target resolves outside
/// `canonical_root`. The link is read, never followed for reading.
pub fn symlink_finding(
    rel: &str,
    abs: &Path,
    canonical_root: &Path,
    ctx: &ScanContext,
) -> Option<Finding> {
    let target = std::fs::read_link(abs).ok()?;
    let resolved = match abs.canonicalize() {
        Ok(p) => p,
        Err(_) => {
            // Dangling link: resolve lexically from the link's (canonical) folder.
            let parent = abs.parent()?;
            let parent = parent
                .canonicalize()
                .unwrap_or_else(|_| parent.to_path_buf());
            normalize(&parent.join(&target))
        }
    };
    if resolved.starts_with(canonical_root) {
        return None;
    }
    let shown = text::snippet(&target.to_string_lossy());
    Some(finding(
        REPO_SYMLINK,
        Severity::High,
        T_REPO_001,
        format!(
            "{rel} is a symbolic link to `{shown}`, outside the scanned folder. A build or script that reads it reads that file instead (for example a key file)."
        ),
        rel,
        None,
        None,
        Some(text::snippet(&format!("{rel} -> {}", target.to_string_lossy()))),
        ctx,
    ))
}

// ---------------------------------------------------------------- ignore file (PG-REPO-002)

/// PG-REPO-002: the repository ships `.prebuildguardignore`. Medium when it was not applied,
/// Info when `--respect-ignore-file` applied it.
pub fn ignore_file_finding(patterns: &[String], applied: bool, ctx: &ScanContext) -> Finding {
    const SHOWN: usize = 10;
    let mut list: Vec<String> = patterns
        .iter()
        .take(SHOWN)
        .map(|p| format!("`{}`", show(p)))
        .collect();
    if patterns.len() > SHOWN {
        list.push(format!("and {} more", patterns.len() - SHOWN));
    }
    let listed = if list.is_empty() {
        "no patterns".to_string()
    } else {
        list.join(", ")
    };
    let (severity, message) = if applied {
        (
            Severity::Info,
            format!(
                "The repository ships {} with {} pattern(s), applied because --respect-ignore-file was given: {listed}.",
                crate::scan::IGNORE_FILE,
                patterns.len()
            ),
        )
    } else {
        (
            Severity::Medium,
            format!(
                "The repository ships {} with {} pattern(s); it was NOT applied, because an untrusted repository could use it to hide files from this scan: {listed}. Pass --respect-ignore-file only for a repository you trust.",
                crate::scan::IGNORE_FILE,
                patterns.len()
            ),
        )
    };
    finding(
        REPO_IGNORE_FILE,
        severity,
        T_REPO_002,
        message,
        crate::scan::IGNORE_FILE,
        None,
        None,
        None,
        ctx,
    )
}

// ---------------------------------------------------------------- skipped / truncated (PG-REPO-003/004)

/// PG-REPO-003: a cargo build directory was skipped. `scanned` files inside it were read anyway
/// because a build script, an install script or Cargo.toml names them.
pub fn skipped_build_dir_finding(
    rel: &str,
    total: u64,
    scanned: usize,
    ctx: &ScanContext,
) -> Finding {
    finding(
        REPO_BUILD_DIR,
        Severity::Low,
        T_REPO_003,
        format!(
            "skipped build directory {rel} ({total} files): it holds cargo build output. {scanned} file(s) inside it were scanned because a build script, an install script or Cargo.toml names them. Delete the folder if you did not build this repository yourself."
        ),
        rel,
        None,
        None,
        None,
        ctx,
    )
}

/// Why a truncated file matters (the severity of PG-REPO-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truncation {
    /// Any other text file: Low.
    Plain,
    /// A build or install step runs the file: Medium.
    Runs,
    /// A structurally parsed manifest above the manifest cap: High.
    Manifest,
}

/// PG-REPO-004: only the first `max` bytes of a text file were analysed.
pub fn truncated_finding(rel: &str, max: u64, why: Truncation, ctx: &ScanContext) -> Finding {
    let (severity, why) = match why {
        Truncation::Manifest => (
            Severity::High,
            " The file is parsed for scripts, build settings or git commands, and those could not be checked; read it by hand before you install, build or run git here.",
        ),
        Truncation::Runs => (
            Severity::Medium,
            " A build or install step runs this file, so read the rest of it by hand.",
        ),
        Truncation::Plain => (Severity::Low, ""),
    };
    finding(
        REPO_TRUNCATED,
        severity,
        T_REPO_004,
        format!(
            "file truncated for analysis: {rel} is larger than {max} bytes; only its first {max} bytes were checked.{why}"
        ),
        rel,
        None,
        None,
        None,
        ctx,
    )
}

// ---------------------------------------------------------------- hidden Unicode (PG-AI-002)

/// True for the files AI coding agents read as instructions.
pub fn is_agent_instruction_file(rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let under = |dir: &str| {
        rel_path.starts_with(&format!("{dir}/")) || rel_path.contains(&format!("/{dir}/"))
    };
    AGENT_INSTRUCTION_FILES.contains(&name)
        || rel_path == ".github/copilot-instructions.md"
        || rel_path.ends_with("/.github/copilot-instructions.md")
        || under(".clinerules")
        || (name.ends_with(".mdc") && under(".cursor/rules"))
}

/// Characters that are, or follow, an emoji in a joiner (U+200D) sequence such as 👨‍🦰.
fn is_emoji(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00A9
            | 0x00AE
            | 0x203C
            | 0x2049
            | 0x2122
            | 0x2139
            | 0x2194..=0x21AA
            | 0x231A..=0x23FF
            | 0x24C2
            | 0x25AA..=0x27BF
            | 0x2934..=0x2935
            | 0x2B05..=0x2B55
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0x1F000..=0x1FAFF
    )
}

fn is_tag(c: char) -> bool {
    ('\u{E0000}'..='\u{E007F}').contains(&c)
}

/// True for a hidden character that is part of a normal emoji: a joiner between two emoji
/// (after an optional U+FE0F), or a tag in a flag sequence such as 🏴 + `gbeng` + U+E007F.
fn in_emoji_sequence(chars: &[char], i: usize) -> bool {
    let c = chars[i];
    if c == '\u{200D}' {
        let prev = i.checked_sub(1).map(|p| chars[p]);
        let prev_ok = prev.is_some_and(|p| is_emoji(p) || p == '\u{FE0F}');
        let next_ok = chars.get(i + 1).is_some_and(|&n| is_emoji(n));
        return prev_ok && next_ok;
    }
    if !is_tag(c) {
        return false;
    }
    let mut start = i;
    while start > 0 && is_tag(chars[start - 1]) {
        start -= 1;
    }
    let mut end = i;
    while end + 1 < chars.len() && is_tag(chars[end + 1]) {
        end += 1;
    }
    let run = &chars[start..=end];
    start > 0
        && chars[start - 1] == '\u{1F3F4}'
        && run.len() <= 8
        && run.last() == Some(&'\u{E007F}')
        && run[..run.len() - 1].iter().all(|&t| {
            ('\u{E0030}'..='\u{E0039}').contains(&t) || ('\u{E0061}'..='\u{E007A}').contains(&t)
        })
}

pub struct HiddenUnicodeAnalyzer;

impl Analyzer for HiddenUnicodeAnalyzer {
    fn id(&self) -> &'static str {
        "repo_hidden_unicode"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        file.text.is_some()
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(text) = file.text else {
            return Vec::new();
        };
        let agent_file = is_agent_instruction_file(file.rel_path);
        let severity = if agent_file {
            Severity::High
        } else {
            Severity::Medium
        };
        let mut out = Vec::new();
        let mut line_start = 0usize;
        for (idx, line) in text.split('\n').enumerate() {
            let mut first_col: Option<usize> = None;
            let mut points: Vec<char> = Vec::new();
            let mut count = 0usize;
            let chars: Vec<char> = line.chars().collect();
            for (col, (off, c)) in line.char_indices().enumerate() {
                if !text::is_hidden_char(c)
                    || (c == '\u{FEFF}' && line_start + off == 0)
                    || in_emoji_sequence(&chars, col)
                {
                    continue;
                }
                count += 1;
                first_col.get_or_insert(col + 1);
                if !points.contains(&c) {
                    points.push(c);
                }
            }
            line_start += line.len() + 1;
            let Some(col) = first_col else {
                continue;
            };
            let names: Vec<String> = points.iter().map(|&c| text::code_point(c)).collect();
            let place = if agent_file {
                "an AI-agent instruction file, where hidden text can carry instructions the reader never sees"
            } else {
                "this file; hidden characters can hide text or reorder what a reviewer sees"
            };
            out.push(finding(
                AI_HIDDEN_UNICODE,
                severity,
                T_AI_002,
                format!(
                    "{count} hidden Unicode character(s) on this line ({}) in {place}.",
                    names.join(", ")
                ),
                file.rel_path,
                Some(u32::try_from(idx + 1).unwrap_or(u32::MAX)),
                Some(u32::try_from(col).unwrap_or(u32::MAX)),
                Some(text::snippet(line)),
                ctx,
            ));
            if out.len() >= MAX_HIDDEN_PER_FILE {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_config_parser() {
        let cfg = "# c\n[core]\n\thooksPath = \"x y\" # trailing\n[remote \"origin\"]\n\turl = a\n[branch.Main]\n\tbare\n[alias]\n\tl = !echo \\\n  more\n";
        let e = parse_git_config(cfg);
        assert_eq!(e[0].section, "core");
        assert_eq!(e[0].key, "hookspath");
        assert_eq!(e[0].value, "x y");
        assert_eq!(e[0].line, 3);
        assert_eq!(e[1].subsection.as_deref(), Some("origin"));
        assert_eq!(e[2].subsection.as_deref(), Some("main"));
        assert_eq!(e[2].value, "true");
        assert_eq!(e[3].value, "!echo more");
        assert_eq!(e[3].line, 9);
    }

    #[test]
    fn submodule_url_classes() {
        let sev = |u: &str| classify_submodule_url(u).map(|(s, _)| s);
        assert_eq!(sev("ext::sh -c x"), Some(Severity::High));
        assert_eq!(sev("FILE:///tmp/x"), Some(Severity::High));
        assert_eq!(sev("/srv/repo.git"), Some(Severity::High));
        assert_eq!(sev("C:\\repos\\x"), Some(Severity::High));
        assert_eq!(sev("https://github.com/a/b.git"), None);
        assert_eq!(sev("git@github.com:a/b.git"), None);
        assert_eq!(sev("ssh://git@gitlab.com:22/a/b.git"), None);
        assert_eq!(sev("https://www.bitbucket.org/a/b"), None);
        assert_eq!(sev("https://codeberg.org/a/b"), None);
        assert_eq!(sev("../sibling.git"), None);
        assert_eq!(sev("https://evil.example/a.git"), Some(Severity::Medium));
        assert_eq!(
            sev("https://github.com.evil.example/a"),
            Some(Severity::Medium)
        );
        assert_eq!(sev("git@evil.example:a/b.git"), Some(Severity::Medium));
        assert_eq!(sev("weird"), Some(Severity::Medium));
    }

    #[test]
    fn jsonc_stripping_keeps_offsets() {
        let src = "// c é\n{\"a\": \"x // y\", /* b\n */ \"b\": [1, 2,],}\n";
        let out = strip_jsonc(src);
        assert_eq!(out.len(), src.len());
        assert_eq!(out.lines().count(), src.lines().count());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], "x // y");
        assert_eq!(v["b"][1], 2);
    }

    #[test]
    fn agent_instruction_files() {
        assert!(is_agent_instruction_file("CLAUDE.md"));
        assert!(is_agent_instruction_file("a/b/AGENTS.md"));
        assert!(is_agent_instruction_file(".github/copilot-instructions.md"));
        assert!(is_agent_instruction_file(
            "x/.github/copilot-instructions.md"
        ));
        assert!(!is_agent_instruction_file("docs/copilot-instructions.md"));
        assert!(is_agent_instruction_file(".clinerules/a.md"));
        assert!(is_agent_instruction_file("x/.cursor/rules/a/b.mdc"));
        assert!(!is_agent_instruction_file(".cursor/rules/a.md"));
        assert!(!is_agent_instruction_file("x.clinerules/a.md"));
        assert!(!is_agent_instruction_file("README.md"));
    }

    #[test]
    fn rule_list_is_complete() {
        let ids: Vec<String> = rules().into_iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 18);
        for id in [
            NPM_LIFECYCLE,
            GIT_CONFIG,
            AI_HIDDEN_UNICODE,
            REPO_IGNORE_FILE,
        ] {
            assert!(ids.iter().any(|i| i == id));
        }
    }
}
