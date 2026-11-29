//! Facts taken from the manifests before the analyzers run: proc-macro crates, package build
//! scripts and the files they load, the files that npm lifecycle scripts, VS Code tasks and dev
//! container commands run, and git directories other than `.git` folders.
//!
//! Every path here is relative to the scan root, with forward slashes. Files are read as text
//! and Rust files are parsed with `syn`; nothing is executed.

use super::walk::{safe_dir, safe_file, Entry, EntryKind};
use proc_macro2::{TokenStream, TokenTree};
use regex::Regex;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use syn::visit::{self, Visit};

/// The npm scripts that run automatically on a plain `npm install` (npm 7 and newer).
pub const LIFECYCLE_SCRIPTS: [&str; 7] = [
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "preprepare",
    "prepare",
    "postprepare",
];

/// The devcontainer.json keys whose commands run automatically.
pub const DEVCONTAINER_COMMANDS: [&str; 6] = [
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
];

/// At most this many files are followed from build scripts and proc-macro crates.
const MAX_BUILD_TIME_FILES: usize = 10_000;

#[derive(Debug, Default)]
pub struct Manifests {
    pub proc_macro_dirs: Vec<String>,
    /// Real package build scripts: `build.rs` next to a Cargo.toml with `[package]` (unless
    /// `build = false`), and every `package.build` path.
    pub build_scripts: HashSet<String>,
    pub lifecycle_script_targets: Vec<String>,
    /// Build scripts, the files they load (`mod`, `#[path]`, `include!`, transitively) and the
    /// `.rs` files of proc-macro crates outside `tests/`, `benches/` and `examples/`.
    pub build_time_files: Vec<String>,
    /// Files run by `.vscode/tasks.json` tasks or devcontainer.json lifecycle commands.
    pub ide_targets: Vec<String>,
    /// Git directories that are not named `.git`: embedded bare repositories and the targets of
    /// `.git` files (`gitdir: <path>`) inside the root. `""` is the root itself.
    pub git_dirs: Vec<String>,
    /// Files that are read even when the walker skipped their folder: build-time files,
    /// lifecycle and IDE targets, and the config and hooks of [`Manifests::git_dirs`].
    pub forced_files: Vec<String>,
}

/// Read every manifest among `entries` (files under `root`). Manifests are read up to
/// `manifest_bytes`; Rust files followed from build scripts up to `max_file_bytes`.
pub fn collect(
    root: &Path,
    entries: &[Entry],
    max_file_bytes: u64,
    manifest_bytes: u64,
) -> Manifests {
    let files: HashSet<&str> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.rel.as_str())
        .collect();
    let exists = |rel: &str| files.contains(rel) || safe_file(root, rel).is_some();

    let mut proc_macro_dirs = BTreeSet::new();
    let mut package_dirs = HashSet::new();
    let mut build_scripts = HashSet::new();
    let mut lifecycle = BTreeSet::new();
    let mut ide = BTreeSet::new();
    let mut git_dirs = BTreeSet::new();

    for e in entries.iter().filter(|e| e.kind == EntryKind::File) {
        let (dir, name) = split(&e.rel);
        match name {
            "Cargo.toml" => {
                let doc = read_limited(&e.abs, manifest_bytes)
                    .and_then(|t| t.parse::<toml::Table>().ok());
                let Some(doc) = doc else {
                    // Unreadable manifest: assume the usual build script runs.
                    let default = join(dir, "build.rs");
                    if exists(&default) {
                        build_scripts.insert(default);
                    }
                    continue;
                };
                if is_proc_macro(&doc) {
                    proc_macro_dirs.insert(dir.to_string());
                }
                if !has_package(&doc) {
                    continue;
                }
                package_dirs.insert(dir.to_string());
                let scripts = match build_setting(&doc) {
                    BuildSetting::Off => Vec::new(),
                    BuildSetting::Default => vec![join(dir, "build.rs")],
                    BuildSetting::Paths(paths) => {
                        paths.iter().filter_map(|p| resolve(dir, p)).collect()
                    }
                };
                build_scripts.extend(scripts.into_iter().filter(|s| exists(s)));
            }
            "package.json" => {
                let Some(text) = read_limited(&e.abs, manifest_bytes) else {
                    continue;
                };
                for body in lifecycle_bodies(&text) {
                    lifecycle.extend(command_targets(dir, &body, &exists));
                }
            }
            "tasks.json" if split(dir).1 == ".vscode" => {
                let Some(json) = read_jsonc(&e.abs, manifest_bytes) else {
                    continue;
                };
                let workspace = split(dir).0;
                for task in json
                    .get("tasks")
                    .and_then(|t| t.as_array())
                    .into_iter()
                    .flatten()
                {
                    let mut cmd = String::new();
                    for key in ["command", "args"] {
                        if let Some(v) = task.get(key) {
                            cmd.push(' ');
                            cmd.push_str(&crate::analyze::repo::command_text(v));
                        }
                    }
                    ide.extend(command_targets(workspace, &cmd, &exists));
                }
            }
            "devcontainer.json" | ".devcontainer.json" => {
                let Some(project) = devcontainer_project_dir(&e.rel) else {
                    continue;
                };
                let Some(json) = read_jsonc(&e.abs, manifest_bytes) else {
                    continue;
                };
                for key in DEVCONTAINER_COMMANDS {
                    if let Some(v) = json.get(key) {
                        let cmd = crate::analyze::repo::command_text(v);
                        ide.extend(command_targets(project, &cmd, &exists));
                    }
                }
            }
            "HEAD" if is_bare_repo(root, dir) => {
                git_dirs.insert(dir.to_string());
            }
            ".git" => {
                if let Some(target) = gitdir_target(root, dir, &e.abs) {
                    git_dirs.insert(target);
                }
            }
            _ => {}
        }
    }

    let mut seeds: Vec<Load> = build_scripts
        .iter()
        .map(|s| Load {
            rel: s.clone(),
            mod_dir: split(s).0.to_string(),
        })
        .collect();
    seeds.sort_by(|a, b| a.rel.cmp(&b.rel));
    for e in entries.iter().filter(|e| e.kind == EntryKind::File) {
        if e.rel.ends_with(".rs") && in_proc_macro_crate(&e.rel, &proc_macro_dirs, &package_dirs) {
            seeds.push(Load {
                rel: e.rel.clone(),
                mod_dir: own_mod_dir(&e.rel),
            });
        }
    }
    let build_time = build_time_closure(root, seeds, &exists, max_file_bytes);

    let mut forced: BTreeSet<String> = build_time.iter().cloned().collect();
    forced.extend(lifecycle.iter().cloned());
    forced.extend(ide.iter().cloned());
    for g in &git_dirs {
        forced.extend(git_dir_files(root, g));
    }

    Manifests {
        proc_macro_dirs: proc_macro_dirs.into_iter().collect(),
        build_scripts,
        lifecycle_script_targets: lifecycle.into_iter().collect(),
        build_time_files: build_time.into_iter().collect(),
        ide_targets: ide.into_iter().collect(),
        git_dirs: git_dirs.into_iter().collect(),
        forced_files: forced.into_iter().collect(),
    }
}

/// `(directory, file name)` of a relative path; the root directory is `""`.
pub fn split(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((d, n)) => (d, n),
        None => ("", rel),
    }
}

/// `dir/name`, or `name` when `dir` is the root.
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn read_limited(path: &Path, max: u64) -> Option<String> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(max)
        .read_to_end(&mut buf)
        .ok()?;
    String::from_utf8(buf).ok()
}

fn read_jsonc(path: &Path, max: u64) -> Option<serde_json::Value> {
    let text = read_limited(path, max)?;
    serde_json::from_str(&crate::analyze::repo::strip_jsonc(&text)).ok()
}

/// `[lib] proc-macro = true` (also the old spelling `proc_macro`).
pub fn is_proc_macro(doc: &toml::Table) -> bool {
    doc.get("lib")
        .and_then(|l| l.as_table())
        .is_some_and(|lib| {
            ["proc-macro", "proc_macro"]
                .iter()
                .any(|k| lib.get(*k).and_then(|v| v.as_bool()) == Some(true))
        })
}

/// A `[package]` table (or its old name `[project]`): the manifest builds a package.
fn has_package(doc: &toml::Table) -> bool {
    ["package", "project"]
        .iter()
        .any(|k| doc.get(*k).is_some_and(|v| v.is_table()))
}

enum BuildSetting {
    /// No `build` key, or `build = true`: `build.rs` next to Cargo.toml.
    Default,
    /// `build = false`.
    Off,
    /// `build = "path"` or a list of paths.
    Paths(Vec<String>),
}

fn build_setting(doc: &toml::Table) -> BuildSetting {
    let package = doc.get("package").or_else(|| doc.get("project"));
    match package.and_then(|p| p.get("build")) {
        Some(toml::Value::Boolean(false)) => BuildSetting::Off,
        Some(toml::Value::String(s)) => BuildSetting::Paths(vec![s.clone()]),
        Some(toml::Value::Array(a)) => BuildSetting::Paths(
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
        ),
        _ => BuildSetting::Default,
    }
}

/// The bodies of the lifecycle scripts of a `package.json`, in [`LIFECYCLE_SCRIPTS`] order.
pub fn lifecycle_bodies(text: &str) -> Vec<String> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(scripts) = json.get("scripts").and_then(|s| s.as_object()) else {
        return Vec::new();
    };
    LIFECYCLE_SCRIPTS
        .iter()
        .filter_map(|k| scripts.get(*k).and_then(|v| v.as_str()).map(str::to_string))
        .collect()
}

/// Words of a shell command, split on whitespace and shell operators, quotes removed.
fn command_tokens(cmd: &str) -> Vec<String> {
    cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>'))
        .map(|t| t.trim_matches(|c| c == '"' || c == '\''))
        .filter(|t| !t.is_empty() && !t.starts_with('-'))
        .map(str::to_string)
        .collect()
}

fn is_node(token: &str) -> bool {
    let name = token.rsplit(['/', '\\']).next().unwrap_or(token);
    matches!(name, "node" | "node.exe")
}

/// The existing files a command names, relative to `dir`. A word after `node`, or one with a
/// `/`, that names no file is also tried as `<word>.js`, `.cjs`, `.mjs` and `<word>/index.js`.
fn command_targets(dir: &str, cmd: &str, exists: &dyn Fn(&str) -> bool) -> Vec<String> {
    const WORKSPACE_VARS: [&str; 4] = [
        "${workspaceFolder}",
        "${workspaceRoot}",
        "${localWorkspaceFolder}",
        "${containerWorkspaceFolder}",
    ];
    let tokens = command_tokens(cmd);
    let mut out = Vec::new();
    for (i, raw) in tokens.iter().enumerate() {
        let mut token = raw.as_str();
        for var in WORKSPACE_VARS {
            if let Some(rest) = token.strip_prefix(var) {
                token = rest.trim_start_matches(['/', '\\']);
            }
        }
        let Some(path) = resolve(dir, token) else {
            continue;
        };
        if exists(&path) {
            out.push(path);
            continue;
        }
        let after_node = i > 0 && is_node(&tokens[i - 1]);
        if !after_node && !token.contains('/') {
            continue;
        }
        let candidates = [
            format!("{path}.js"),
            format!("{path}.cjs"),
            format!("{path}.mjs"),
            format!("{path}/index.js"),
        ];
        if let Some(found) = candidates.into_iter().find(|c| exists(c)) {
            out.push(found);
        }
    }
    out
}

/// The folder a devcontainer.json belongs to: the folder of `.devcontainer.json`, or the parent
/// of the `.devcontainer/` folder that holds `devcontainer.json` (directly or one level down).
fn devcontainer_project_dir(rel: &str) -> Option<&str> {
    let (dir, name) = split(rel);
    if name == ".devcontainer.json" {
        return Some(dir);
    }
    let (parent, last) = split(dir);
    if last == ".devcontainer" {
        return Some(parent);
    }
    let (grand, second) = split(parent);
    (second == ".devcontainer").then_some(grand)
}

/// A folder holding `HEAD`, `objects/` and `refs/` is a bare git repository.
fn is_bare_repo(root: &Path, dir: &str) -> bool {
    if dir.split('/').any(|p| p == ".git") {
        return false;
    }
    safe_dir(root, &join(dir, "objects")).is_some() && safe_dir(root, &join(dir, "refs")).is_some()
}

/// The folder named by a `.git` file (`gitdir: <path>`) at `<dir>/.git`, when it resolves to a
/// real folder inside the root.
fn gitdir_target(root: &Path, dir: &str, abs: &Path) -> Option<String> {
    let text = read_limited(abs, 4096)?;
    let value = text.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    let value = value.replace('\\', "/");
    let rel = if value.starts_with('/') || value.contains(':') {
        let canonical = root.canonicalize().ok()?;
        let target = Path::new(&value);
        let inside = target
            .strip_prefix(&canonical)
            .or_else(|_| target.strip_prefix(root))
            .ok()?;
        let parts: Vec<String> = inside
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        resolve("", &parts.join("/"))?
    } else {
        resolve(dir, &value)?
    };
    safe_dir(root, &rel)?;
    Some(rel)
}

/// `config`, `info/attributes` and the active hooks of the git directory `dir`.
fn git_dir_files(root: &Path, dir: &str) -> Vec<String> {
    let mut out: Vec<String> = ["config", "info/attributes"]
        .iter()
        .map(|f| join(dir, f))
        .filter(|f| safe_file(root, f).is_some())
        .collect();
    let hooks = join(dir, "hooks");
    if let Some(abs) = safe_dir(root, &hooks) {
        if let Ok(rd) = std::fs::read_dir(abs) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if e.file_type().is_ok_and(|t| t.is_file()) && !name.ends_with(".sample") {
                    out.push(join(&hooks, &name));
                }
            }
        }
    }
    out
}

/// True when `rel` belongs to a proc-macro crate and not to its `tests/`, `benches/` or
/// `examples/` folders or to a package nested inside it.
fn in_proc_macro_crate(
    rel: &str,
    proc_macro_dirs: &BTreeSet<String>,
    package_dirs: &HashSet<String>,
) -> bool {
    let mut dir = split(rel).0;
    let mut below: Vec<&str> = Vec::new();
    loop {
        if proc_macro_dirs.contains(dir) {
            return !matches!(below.last(), Some(&"tests" | &"benches" | &"examples"));
        }
        if package_dirs.contains(dir) || dir.is_empty() {
            return false;
        }
        let (parent, name) = split(dir);
        below.push(name);
        dir = parent;
    }
}

/// The folder where `mod x;` of the file `rel` looks for `x.rs`: the file's own folder for
/// `lib.rs`, `main.rs`, `mod.rs` and `build.rs`, else `<folder>/<file stem>`.
fn own_mod_dir(rel: &str) -> String {
    let (dir, name) = split(rel);
    match name {
        "lib.rs" | "main.rs" | "mod.rs" | "build.rs" => dir.to_string(),
        _ => join(dir, name.strip_suffix(".rs").unwrap_or(name)),
    }
}

/// A Rust file to read, and the folder its `mod x;` declarations resolve against.
struct Load {
    rel: String,
    mod_dir: String,
}

/// The seeds and every file they load with `mod`, `#[path]` or `include!`, transitively.
fn build_time_closure(
    root: &Path,
    seeds: Vec<Load>,
    exists: &dyn Fn(&str) -> bool,
    max_file_bytes: u64,
) -> BTreeSet<String> {
    let mut done = BTreeSet::new();
    let mut queue: VecDeque<Load> = seeds.into();
    while let Some(load) = queue.pop_front() {
        if done.len() >= MAX_BUILD_TIME_FILES || !done.insert(load.rel.clone()) {
            continue;
        }
        let Some(abs) = safe_file(root, &load.rel) else {
            continue;
        };
        let Some(bytes) = read_bytes(&abs, max_file_bytes) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let file_dir = split(&load.rel).0;
        for r in module_refs(&text) {
            match r {
                ModRef::Mod { inline, name } => {
                    let base = inline.iter().fold(load.mod_dir.clone(), |d, p| join(&d, p));
                    for cand in [format!("{name}.rs"), format!("{name}/mod.rs")] {
                        let rel = join(&base, &cand);
                        if exists(&rel) {
                            queue.push_back(Load {
                                rel,
                                mod_dir: join(&base, &name),
                            });
                        }
                    }
                }
                ModRef::PathMod { inline, path } => {
                    let base = if inline.is_empty() {
                        file_dir.to_string()
                    } else {
                        inline.iter().fold(load.mod_dir.clone(), |d, p| join(&d, p))
                    };
                    if let Some(rel) = resolve(&base, &path).filter(|r| exists(r)) {
                        let mod_dir = split(&rel).0.to_string();
                        queue.push_back(Load { rel, mod_dir });
                    }
                }
                ModRef::Include(path) => {
                    if let Some(rel) = resolve(file_dir, &path).filter(|r| exists(r)) {
                        queue.push_back(Load {
                            rel,
                            mod_dir: load.mod_dir.clone(),
                        });
                    }
                }
            }
        }
    }
    done
}

fn read_bytes(path: &Path, max: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(max)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// A file reference in Rust source.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ModRef {
    /// `mod name;` inside the inline modules `inline`.
    Mod { inline: Vec<String>, name: String },
    /// `#[path = "path"] mod x;` (also through `cfg_attr`).
    PathMod { inline: Vec<String>, path: String },
    /// `include!("path")`.
    Include(String),
}

/// The file references of a Rust source file. A file `syn` cannot parse is searched with
/// regular expressions instead.
fn module_refs(text: &str) -> Vec<ModRef> {
    match syn::parse_file(text) {
        Ok(file) => {
            let mut v = RefVisitor::default();
            v.visit_file(&file);
            v.refs
        }
        Err(_) => regex_refs(text),
    }
}

#[derive(Default)]
struct RefVisitor {
    inline: Vec<String>,
    refs: Vec<ModRef>,
}

impl<'ast> Visit<'ast> for RefVisitor {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let name = m.ident.to_string();
        let name = name.trim_start_matches("r#").to_string();
        let path = path_attr(&m.attrs);
        if m.content.is_none() {
            let inline = self.inline.clone();
            self.refs.push(match path {
                Some(path) => ModRef::PathMod { inline, path },
                None => ModRef::Mod { inline, name },
            });
            return;
        }
        self.inline.push(path.unwrap_or(name));
        visit::visit_item_mod(self, m);
        self.inline.pop();
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "include")
        {
            if let Ok(lit) = mac.parse_body::<syn::LitStr>() {
                self.refs.push(ModRef::Include(lit.value()));
            }
        } else {
            nested_includes(mac.tokens.clone(), &mut self.refs);
        }
        visit::visit_macro(self, mac);
    }
}

/// `#[path = "..."]`, or `path = "..."` inside `#[cfg_attr(...)]`.
fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path") {
            if let syn::Meta::NameValue(nv) = &attr.meta {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    return Some(s.value());
                }
            }
        } else if attr.path().is_ident("cfg_attr") {
            if let syn::Meta::List(list) = &attr.meta {
                let tokens: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
                for w in tokens.windows(3) {
                    if let [TokenTree::Ident(i), TokenTree::Punct(p), TokenTree::Literal(l)] = w {
                        if i == "path" && p.as_char() == '=' {
                            if let Ok(s) = syn::parse_str::<syn::LitStr>(&l.to_string()) {
                                return Some(s.value());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// `include!("...")` calls inside the tokens of another macro.
fn nested_includes(tokens: TokenStream, out: &mut Vec<ModRef>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, t) in tokens.iter().enumerate() {
        if let TokenTree::Group(g) = t {
            nested_includes(g.stream(), out);
        }
        let TokenTree::Ident(id) = t else {
            continue;
        };
        if id != "include" {
            continue;
        }
        let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(g))) =
            (tokens.get(i + 1), tokens.get(i + 2))
        else {
            continue;
        };
        if bang.as_char() != '!' {
            continue;
        }
        if let Ok(lit) = syn::parse2::<syn::LitStr>(g.stream()) {
            out.push(ModRef::Include(lit.value()));
        }
    }
}

fn regex_refs(text: &str) -> Vec<ModRef> {
    static MOD: OnceLock<Regex> = OnceLock::new();
    static INCLUDE: OnceLock<Regex> = OnceLock::new();
    let module = MOD.get_or_init(|| {
        Regex::new(
            r#"(?m)^\s*(?:#\[\s*path\s*=\s*"([^"]*)"\s*\]\s*)?(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;"#,
        )
        .expect("valid regex")
    });
    let include = INCLUDE
        .get_or_init(|| Regex::new(r#"\binclude\s*!\s*[(\[{]\s*"([^"]*)""#).expect("valid regex"));
    let mut out = Vec::new();
    for c in module.captures_iter(text) {
        out.push(match c.get(1) {
            Some(p) => ModRef::PathMod {
                inline: Vec::new(),
                path: p.as_str().to_string(),
            },
            None => ModRef::Mod {
                inline: Vec::new(),
                name: c[2].to_string(),
            },
        });
    }
    for c in include.captures_iter(text) {
        out.push(ModRef::Include(c[1].to_string()));
    }
    out
}

/// Join `path` to the relative directory `dir` and normalise `.` and `..`. `None` for
/// absolute paths and for paths that leave the scan root.
pub fn resolve(dir: &str, path: &str) -> Option<String> {
    let path = path.replace('\\', "/");
    if path.starts_with('/') || path.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(root: &std::path::Path, files: &[(&str, &str)]) -> Vec<Entry> {
        files
            .iter()
            .map(|(rel, body)| {
                let abs = root.join(rel);
                std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
                std::fs::write(&abs, body).unwrap();
                Entry {
                    rel: rel.to_string(),
                    abs,
                    kind: EntryKind::File,
                }
            })
            .collect()
    }

    #[test]
    fn proc_macro_dirs_and_build_scripts() {
        let dir = tempfile::TempDir::new().unwrap();
        let list = entries(
            dir.path(),
            &[
                (
                    "Cargo.toml",
                    "[package]\nname='a'\nbuild='gen/b.rs'\n[lib]\nproc-macro = true\n",
                ),
                ("gen/b.rs", "fn main() {}\n"),
                (
                    "m/Cargo.toml",
                    "[package]\nname='m'\n[lib]\nproc_macro = true\n",
                ),
                ("n/Cargo.toml", "[package]\nname='n'\n"),
                ("bad/Cargo.toml", "not = = toml"),
                ("bad/build.rs", "fn main() {}\n"),
            ],
        );
        let m = collect(dir.path(), &list, 1_000_000, 1_000_000);
        assert_eq!(m.proc_macro_dirs, vec!["".to_string(), "m".to_string()]);
        assert!(m.build_scripts.contains("gen/b.rs"));
        assert!(m.build_scripts.contains("bad/build.rs"));
        assert_eq!(m.build_scripts.len(), 2);
    }

    #[test]
    fn build_time_files_follow_modules_paths_and_includes() {
        let dir = tempfile::TempDir::new().unwrap();
        let list = entries(
            dir.path(),
            &[
                ("Cargo.toml", "[package]\nname='a'\n"),
                (
                    "build.rs",
                    "mod gen;\n#[path = \"tools/p.rs\"] mod p;\n#[cfg_attr(all(), path = \"tools/c.rs\")] mod c;\nmod inl { mod deep; }\nfn main() { include!(\"inc/a.rs\"); println!(\"{}\", include!(\"inc/b.rs\")); }\n",
                ),
                ("gen.rs", "mod sub;\n"),
                ("gen/sub/mod.rs", "// fixture\n"),
                ("tools/p.rs", "mod q;\n"),
                ("tools/q.rs", ""),
                ("tools/c.rs", ""),
                ("inl/deep.rs", ""),
                ("inc/a.rs", "include!(\"../inc2.rs\");\n"),
                ("inc2.rs", ""),
                ("inc/b.rs", "1"),
                ("src/lib.rs", "pub mod build;\n"),
                ("src/build.rs", ""),
                ("other/Cargo.toml", "[package]\nname='o'\nbuild = \"b/custom.rs\"\n"),
                ("other/b/custom.rs", "mod m;\n"),
                ("other/b/m/mod.rs", ""),
                ("off/Cargo.toml", "[package]\nname='off'\nbuild = false\n"),
                ("off/build.rs", ""),
                ("ws/Cargo.toml", "[workspace]\nmembers = []\n"),
                ("ws/build.rs", ""),
                ("broken/Cargo.toml", "[package]\nname='b'\n"),
                ("broken/build.rs", "mod helper;\nfn main( {\n"),
                ("broken/helper.rs", ""),
                ("pm/Cargo.toml", "[package]\nname='pm'\n[lib]\nproc-macro = true\n"),
                ("pm/src/lib.rs", "mod x;\n#[path = \"../../shared/s.rs\"] mod s;\n"),
                ("pm/src/x.rs", ""),
                ("pm/tests/t.rs", ""),
                ("pm/benches/b.rs", ""),
                ("pm/examples/e.rs", ""),
                ("pm/sub/Cargo.toml", "[package]\nname='sub'\n"),
                ("pm/sub/src/lib.rs", ""),
                ("shared/s.rs", ""),
            ],
        );
        let m = collect(dir.path(), &list, 1_000_000, 1_000_000);
        assert_eq!(
            m.build_time_files,
            vec![
                "broken/build.rs",
                "broken/helper.rs",
                "build.rs",
                "gen.rs",
                "gen/sub/mod.rs",
                "inc/a.rs",
                "inc/b.rs",
                "inc2.rs",
                "inl/deep.rs",
                "other/b/custom.rs",
                "other/b/m/mod.rs",
                "pm/src/lib.rs",
                "pm/src/x.rs",
                "shared/s.rs",
                "tools/c.rs",
                "tools/p.rs",
                "tools/q.rs",
            ]
        );
        let mut scripts: Vec<_> = m.build_scripts.iter().cloned().collect();
        scripts.sort();
        assert_eq!(
            scripts,
            vec!["broken/build.rs", "build.rs", "other/b/custom.rs"]
        );
    }

    #[test]
    fn lifecycle_targets_resolve_relative_to_the_package() {
        let dir = tempfile::TempDir::new().unwrap();
        let list = entries(
            dir.path(),
            &[
                (
                    "pkg/package.json",
                    r#"{"scripts":{"postinstall":"node ./scripts/a.js && sh '../tools/b.sh'","prepare":"node c.js --x","test":"node d.js"}}"#,
                ),
                ("pkg/scripts/a.js", ""),
                ("tools/b.sh", ""),
                ("pkg/c.js", ""),
                ("pkg/d.js", ""),
                (
                    "package.json",
                    r#"{"scripts":{"install":"node ../outside.js missing.js"}}"#,
                ),
            ],
        );
        let m = collect(dir.path(), &list, 1_000_000, 1_000_000);
        assert_eq!(
            m.lifecycle_script_targets,
            vec!["pkg/c.js", "pkg/scripts/a.js", "tools/b.sh"]
        );
    }

    #[test]
    fn extensionless_targets_get_node_extensions() {
        let dir = tempfile::TempDir::new().unwrap();
        let list = entries(
            dir.path(),
            &[
                (
                    "package.json",
                    r#"{"scripts":{"preinstall":"node s/a","install":"node s/b; node s/c","postinstall":"node s/d","prepublish":"tool x","postprepare":"node e"}}"#,
                ),
                ("s/a.js", ""),
                ("s/b.cjs", ""),
                ("s/c.mjs", ""),
                ("s/d/index.js", ""),
                ("tool.js", ""),
                ("x.js", ""),
                ("e.js", ""),
            ],
        );
        let m = collect(dir.path(), &list, 1_000_000, 1_000_000);
        assert_eq!(
            m.lifecycle_script_targets,
            vec!["e.js", "s/a.js", "s/b.cjs", "s/c.mjs", "s/d/index.js"]
        );
    }

    #[test]
    fn ide_targets_and_git_dirs() {
        let dir = tempfile::TempDir::new().unwrap();
        let list = entries(
            dir.path(),
            &[
                (
                    ".vscode/tasks.json",
                    "// c\n{\"tasks\":[{\"command\":\"${workspaceFolder}/bin/t\",\"args\":[\"./bin/u\"]},],}",
                ),
                ("bin/t", ""),
                ("bin/u", ""),
                (
                    "app/.devcontainer/devcontainer.json",
                    r#"{"onCreateCommand":["sh","scripts/c.sh"]}"#,
                ),
                ("app/scripts/c.sh", ""),
                ("bare/HEAD", "ref: refs/heads/main\n"),
                ("bare/objects/.keep", ""),
                ("bare/refs/.keep", ""),
                ("bare/hooks/post-checkout", ""),
                ("nobare/HEAD", ""),
                ("sub/.git", "gitdir: ../.git/modules/sub\n"),
                (".git/modules/sub/config", ""),
                (".git/modules/sub/hooks/pre-push", ""),
                (".git/modules/sub/hooks/pre-push.sample", ""),
            ],
        );
        let m = collect(dir.path(), &list, 1_000_000, 1_000_000);
        assert_eq!(m.ide_targets, vec!["app/scripts/c.sh", "bin/t", "bin/u"]);
        assert_eq!(m.git_dirs, vec![".git/modules/sub", "bare"]);
        for f in [
            ".git/modules/sub/config",
            ".git/modules/sub/hooks/pre-push",
            "bare/hooks/post-checkout",
        ] {
            assert!(m.forced_files.iter().any(|x| x == f), "{f} not forced");
        }
        assert!(!m.forced_files.iter().any(|x| x.ends_with(".sample")));
    }

    #[test]
    fn manifests_are_read_up_to_their_own_cap() {
        let dir = tempfile::TempDir::new().unwrap();
        let json = format!(
            "{{\"d\":\"{}\",\"scripts\":{{\"postinstall\":\"node a.js\"}}}}",
            "x".repeat(500)
        );
        let list = entries(dir.path(), &[("package.json", json.as_str()), ("a.js", "")]);
        assert!(collect(dir.path(), &list, 100, 100)
            .lifecycle_script_targets
            .is_empty());
        assert_eq!(
            collect(dir.path(), &list, 100, 10_000).lifecycle_script_targets,
            vec!["a.js"]
        );
    }

    #[test]
    fn resolve_normalises() {
        assert_eq!(resolve("a/b", "../c.js").as_deref(), Some("a/c.js"));
        assert_eq!(resolve("", "./x/y.js").as_deref(), Some("x/y.js"));
        assert_eq!(resolve("", "../x.js"), None);
        assert_eq!(resolve("a", "/etc/passwd"), None);
        assert_eq!(resolve("a", "C:\\x.js"), None);
        assert_eq!(resolve("a", "."), Some("a".into()));
    }
}
