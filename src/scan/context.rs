//! Facts taken from the manifests before the analyzers run: proc-macro crates, custom build
//! script paths and the files that npm lifecycle scripts run.

use super::walk::{Entry, EntryKind};
use std::collections::{BTreeSet, HashSet};
use std::io::Read;

/// The npm scripts that run automatically on `npm install`.
pub const LIFECYCLE_SCRIPTS: [&str; 4] = ["preinstall", "install", "postinstall", "prepare"];

#[derive(Debug, Default)]
pub struct Manifests {
    pub proc_macro_dirs: Vec<String>,
    pub build_scripts: HashSet<String>,
    pub lifecycle_script_targets: Vec<String>,
}

/// Read every `Cargo.toml` and `package.json` among `entries`.
pub fn collect(entries: &[Entry], max_file_bytes: u64) -> Manifests {
    let files: HashSet<&str> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.rel.as_str())
        .collect();
    let mut proc_macro_dirs = BTreeSet::new();
    let mut build_scripts = HashSet::new();
    let mut targets = BTreeSet::new();
    for e in entries.iter().filter(|e| e.kind == EntryKind::File) {
        let (dir, name) = split(&e.rel);
        match name {
            "Cargo.toml" => {
                let Some(text) = read_limited(&e.abs, max_file_bytes) else {
                    continue;
                };
                let Ok(doc) = text.parse::<toml::Table>() else {
                    continue;
                };
                if is_proc_macro(&doc) {
                    proc_macro_dirs.insert(dir.to_string());
                }
                if let Some(path) = custom_build_script(&doc).and_then(|p| resolve(dir, p)) {
                    build_scripts.insert(path);
                }
            }
            "package.json" => {
                let Some(text) = read_limited(&e.abs, max_file_bytes) else {
                    continue;
                };
                for body in lifecycle_bodies(&text) {
                    for token in command_tokens(&body) {
                        if let Some(path) = resolve(dir, &token) {
                            if files.contains(path.as_str()) {
                                targets.insert(path);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Manifests {
        proc_macro_dirs: proc_macro_dirs.into_iter().collect(),
        build_scripts,
        lifecycle_script_targets: targets.into_iter().collect(),
    }
}

/// `(directory, file name)` of a relative path; the root directory is `""`.
pub fn split(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((d, n)) => (d, n),
        None => ("", rel),
    }
}

fn read_limited(path: &std::path::Path, max: u64) -> Option<String> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(max)
        .read_to_end(&mut buf)
        .ok()?;
    String::from_utf8(buf).ok()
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

/// `package.build = "path"` (a custom build script location).
fn custom_build_script(doc: &toml::Table) -> Option<&str> {
    doc.get("package")?.get("build")?.as_str()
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
                (
                    "m/Cargo.toml",
                    "[package]\nname='m'\n[lib]\nproc_macro = true\n",
                ),
                ("n/Cargo.toml", "[package]\nname='n'\n"),
                ("bad/Cargo.toml", "not = = toml"),
            ],
        );
        let m = collect(&list, 1_000_000);
        assert_eq!(m.proc_macro_dirs, vec!["".to_string(), "m".to_string()]);
        assert!(m.build_scripts.contains("gen/b.rs"));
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
        let m = collect(&list, 1_000_000);
        assert_eq!(
            m.lifecycle_script_targets,
            vec!["pkg/c.js", "pkg/scripts/a.js", "tools/b.sh"]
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
