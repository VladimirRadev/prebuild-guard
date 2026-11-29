//! Repository structure analyzers: npm lifecycle scripts, Rust build-time code, git hooks,
//! filters, submodules and config, IDE auto-run files, executables, symlinks, the shipped
//! ignore file and hidden Unicode. JSON, TOML and git-config files are parsed, not regexed.

use crate::model::{Analyzer, FileKind, Finding, Location, ScanContext, ScannedFile, Severity};
use crate::rules::text;
use crate::rules::RuleMeta;
use crate::scan::classify::{exec_format, git_dir_part};
use crate::scan::context::{split, LIFECYCLE_SCRIPTS};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

pub const NPM_LIFECYCLE: &str = "PG-NPM-001";
pub const NPM_LIFECYCLE_FETCH: &str = "PG-NPM-002";
pub const RUST_BUILD_RS: &str = "PG-RUST-001";
pub const RUST_PROC_MACRO: &str = "PG-RUST-002";
pub const GIT_HOOK: &str = "PG-GIT-001";
pub const GIT_FILTER: &str = "PG-GIT-002";
pub const GIT_SUBMODULE: &str = "PG-GIT-003";
pub const GIT_CONFIG: &str = "PG-GIT-004";
pub const IDE_TASK: &str = "PG-IDE-001";
pub const IDE_DEVCONTAINER: &str = "PG-IDE-002";
pub const BIN_EXEC: &str = "PG-BIN-001";
pub const REPO_SYMLINK: &str = "PG-REPO-001";
pub const REPO_IGNORE_FILE: &str = "PG-REPO-002";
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
const T_RUST_001: &str = "Cargo build script runs at build time";
const T_RUST_002: &str = "Procedural macro crate runs at compile time";
const T_GIT_001: &str = "Active git hook";
const T_GIT_002: &str = "Git filter driver in attributes";
const T_GIT_003: &str = "Risky git submodule URL";
const T_GIT_004: &str = "Git config runs a command";
const T_IDE_001: &str = "VS Code task runs when the folder opens";
const T_IDE_002: &str = "Dev container lifecycle command";
const T_BIN_001: &str = "Executable binary in the tree";
const T_REPO_001: &str = "Symbolic link points outside the scanned folder";
const T_REPO_002: &str = "Repository ships its own ignore file";
const T_AI_002: &str = "Hidden Unicode characters";

/// The structural analyzers of this module.
pub fn analyzers() -> Vec<Box<dyn Analyzer>> {
    vec![
        Box::new(NpmAnalyzer),
        Box::new(RustCrateAnalyzer),
        Box::new(GitAnalyzer),
        Box::new(IdeAnalyzer),
        Box::new(BinaryAnalyzer),
        Box::new(HiddenUnicodeAnalyzer),
    ]
}

/// Metadata of the rules this module reports (for `prebuild-guard rules` and SARIF). The
/// severity is the highest one the rule can report.
pub fn rules() -> Vec<RuleMeta> {
    use Severity::*;
    [
        (NPM_LIFECYCLE, High, T_NPM_001, "package.json defines preinstall, install or postinstall (High) or prepare (Medium); npm runs it automatically on `npm install`."),
        (NPM_LIFECYCLE_FETCH, High, T_NPM_002, "An npm lifecycle script uses curl, wget, `node -e`, PowerShell, base64 or a pipe into sh."),
        (RUST_BUILD_RS, Info, T_RUST_001, "A Cargo build script (build.rs) runs with your user's rights during `cargo build`."),
        (RUST_PROC_MACRO, Info, T_RUST_002, "A crate with `[lib] proc-macro = true` runs code inside the compiler during `cargo build`."),
        (GIT_HOOK, High, T_GIT_001, "A file in .git/hooks that git runs automatically (sample hooks are ignored)."),
        (GIT_FILTER, High, T_GIT_002, "A `filter=` attribute in .gitattributes (Medium); High when .git/config defines that filter's smudge, clean or process command."),
        (GIT_SUBMODULE, High, T_GIT_003, "A .gitmodules URL using the ext:: or file:// transport or a local path (High), or a host other than github.com, gitlab.com, bitbucket.org and codeberg.org (Medium)."),
        (GIT_CONFIG, High, T_GIT_004, ".git/config sets core.hooksPath, core.fsmonitor, core.sshCommand or core.pager, or defines a shell (`!`) alias."),
        (IDE_TASK, High, T_IDE_001, "A .vscode/tasks.json task with runOptions.runOn = folderOpen runs as soon as the folder is opened."),
        (IDE_DEVCONTAINER, High, T_IDE_002, "devcontainer.json initializeCommand runs on the host (High); postCreateCommand, postStartCommand and postAttachCommand run in the container (Medium)."),
        (BIN_EXEC, Medium, T_BIN_001, "An ELF, PE or Mach-O executable is part of the tree."),
        (REPO_SYMLINK, High, T_REPO_001, "A symbolic link whose target resolves outside the scanned folder."),
        (REPO_IGNORE_FILE, Medium, T_REPO_002, "The repository ships .prebuildguardignore. It is not applied unless --respect-ignore-file is given (then Info)."),
        (AI_HIDDEN_UNICODE, High, T_AI_002, "Zero-width or bidirectional-control characters (U+200B-U+200F, U+202A-U+202E, U+2060-U+2064, U+2066-U+2069, U+FEFF not at file start). High in AI-agent instruction files, Medium elsewhere."),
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
        file.kind == FileKind::PackageJson && file.text.is_some()
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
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
            let severity = if key == "prepare" {
                Severity::Medium
            } else {
                Severity::High
            };
            out.push(finding(
                NPM_LIFECYCLE,
                severity,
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
        ) || (file.kind == FileKind::Binary
            && git_dir_part(file.rel_path).is_some_and(|p| p.starts_with("hooks/")))
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        match file.kind {
            FileKind::GitHook | FileKind::Binary => vec![git_hook(file, ctx)],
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
            if meta.is_file() && meta.len() <= 1_000_000 {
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
            let (severity, message) = if commands.is_empty() {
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

fn git_config(file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
    let Some(text) = file.text else {
        return Vec::new();
    };
    parse_git_config(text)
        .into_iter()
        .filter_map(|e| {
            let why = match (e.section.as_str(), e.subsection.as_deref(), e.key.as_str()) {
                ("core", None, "hookspath") => {
                    "points git at a different hooks folder, whose scripts git runs automatically"
                }
                ("core", None, "fsmonitor") => {
                    "sets a file-system monitor command, which git runs on `git status` and most other commands"
                }
                ("core", None, "sshcommand") => {
                    "replaces the ssh command, which git runs on every fetch and push"
                }
                ("core", None, "pager") => {
                    "sets the pager command, which git runs whenever it shows long output"
                }
                ("alias", _, _) if e.value.trim_start().starts_with('!') => {
                    "defines a shell alias, which runs a shell command"
                }
                _ => return None,
            };
            let full_key = match &e.subsection {
                Some(sub) => format!("{}.{}.{}", e.section, sub, e.key),
                None => format!("{}.{}", e.section, e.key),
            };
            Some(finding(
                GIT_CONFIG,
                Severity::High,
                T_GIT_004,
                format!(
                    "`{full_key} = {}` {why}. A cloned repository never ships .git/config, so this one came with an archive or was planted.",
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
fn command_text(v: &serde_json::Value) -> String {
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
    const KEYS: [(&str, Severity, &str); 4] = [
        (
            "initializeCommand",
            Severity::High,
            "runs on your host machine, outside the container, before the container is created",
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

pub struct BinaryAnalyzer;

impl Analyzer for BinaryAnalyzer {
    fn id(&self) -> &'static str {
        "repo_binary"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        file.kind == FileKind::Binary
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(format) = exec_format(file.bytes) else {
            return Vec::new();
        };
        vec![finding(
            BIN_EXEC,
            Severity::Medium,
            T_BIN_001,
            format!(
                "{} is an {}. Source repositories rarely need prebuilt executables; a build step or script may run it.",
                file.rel_path,
                format.name()
            ),
            file.rel_path,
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

// ---------------------------------------------------------------- hidden Unicode (PG-AI-002)

/// True for the files AI coding agents read as instructions.
pub fn is_agent_instruction_file(rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    AGENT_INSTRUCTION_FILES.contains(&name)
        || rel_path == ".github/copilot-instructions.md"
        || rel_path.ends_with("/.github/copilot-instructions.md")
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
            for (col, (off, c)) in line.char_indices().enumerate() {
                if !text::is_hidden_char(c) || (c == '\u{FEFF}' && line_start + off == 0) {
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
        assert!(!is_agent_instruction_file("README.md"));
    }

    #[test]
    fn rule_list_is_complete() {
        let ids: Vec<String> = rules().into_iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 14);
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
