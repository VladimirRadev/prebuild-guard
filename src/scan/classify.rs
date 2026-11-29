//! File classification: binary detection, text decoding and [`FileKind`].

use super::context::Manifests;
use crate::model::FileKind;
use std::borrow::Cow;

/// How many leading bytes are checked for a NUL byte.
const BINARY_PROBE_BYTES: usize = 8 * 1024;

/// A file with NUL bytes is still text when at most this share (in percent) of the remaining
/// bytes is invalid UTF-8.
const MAX_INVALID_UTF8_PERCENT: usize = 5;

/// The executable formats PG-BIN-001 reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecFormat {
    Elf,
    Pe,
    MachO,
}

impl ExecFormat {
    pub fn name(self) -> &'static str {
        match self {
            ExecFormat::Elf => "ELF (Linux/Unix) executable",
            ExecFormat::Pe => "Windows PE executable",
            ExecFormat::MachO => "Mach-O (macOS) executable",
        }
    }
}

/// The executable format of `bytes`, from its magic number.
pub fn exec_format(bytes: &[u8]) -> Option<ExecFormat> {
    if bytes.starts_with(b"\x7fELF") {
        return Some(ExecFormat::Elf);
    }
    const MACHO: [[u8; 4]; 6] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xca, 0xfe, 0xba, 0xbf],
    ];
    if bytes.len() >= 4 && MACHO.iter().any(|m| bytes[..4] == m[..]) {
        return Some(ExecFormat::MachO);
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 0x40 {
        let off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]);
        let off = usize::try_from(off).unwrap_or(usize::MAX);
        if off.checked_add(4).is_some_and(|end| end <= bytes.len())
            && &bytes[off..off + 4] == b"PE\0\0"
        {
            return Some(ExecFormat::Pe);
        }
    }
    None
}

/// Decode `bytes` as text. `None` means binary: an executable magic number, or NUL bytes in the
/// first 8 KB together with more than 5 % invalid UTF-8 in the rest. A file whose NUL bytes are
/// the only non-text content is decoded with the NULs removed, so a planted NUL cannot hide a
/// script from the text rules (shells run such scripts). UTF-16 files with a byte-order mark
/// are decoded (their BOM is dropped).
pub fn decode_text(bytes: &[u8]) -> Option<Cow<'_, str>> {
    if let Some(text) = decode_utf16_bom(bytes) {
        return Some(Cow::Owned(text));
    }
    if exec_format(bytes).is_some() {
        return None;
    }
    let probe = &bytes[..bytes.len().min(BINARY_PROBE_BYTES)];
    if !probe.contains(&0) {
        return Some(String::from_utf8_lossy(bytes));
    }
    let stripped: Vec<u8> = bytes.iter().copied().filter(|&b| b != 0).collect();
    let invalid: usize = stripped.utf8_chunks().map(|c| c.invalid().len()).sum();
    if invalid * 100 > stripped.len() * MAX_INVALID_UTF8_PERCENT {
        return None;
    }
    Some(Cow::Owned(String::from_utf8_lossy(&stripped).into_owned()))
}

fn decode_utf16_bom(bytes: &[u8]) -> Option<String> {
    let le = match bytes {
        [0xff, 0xfe, ..] => true,
        [0xfe, 0xff, ..] => false,
        _ => return None,
    };
    // UTF-32 LE also starts with FF FE; leave it to the binary check.
    if le && bytes.len() >= 4 && bytes[2] == 0 && bytes[3] == 0 {
        return None;
    }
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| {
            if le {
                u16::from_le_bytes(pair)
            } else {
                u16::from_be_bytes(pair)
            }
        })
        .collect();
    let text: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if text.contains('\0') {
        return None;
    }
    Some(text)
}

/// The part of `rel_path` below its last `.git` directory, if any.
pub fn git_dir_part(rel_path: &str) -> Option<&str> {
    if let Some(i) = rel_path.rfind("/.git/") {
        return Some(&rel_path[i + 6..]);
    }
    rel_path.strip_prefix(".git/")
}

/// The part of `rel_path` below the git directory that holds it: a `.git` folder or one of
/// `git_dirs` (embedded bare repositories, `gitdir:` targets; `""` = the root). The innermost
/// git directory wins.
pub fn git_inner<'a>(rel_path: &'a str, git_dirs: &[String]) -> Option<&'a str> {
    let mut best = git_dir_part(rel_path);
    let mut best_start = best.map(|inner| rel_path.len() - inner.len());
    for d in git_dirs {
        let start = if d.is_empty() {
            0
        } else if rel_path.len() > d.len() + 1
            && rel_path.starts_with(d.as_str())
            && rel_path.as_bytes()[d.len()] == b'/'
        {
            d.len() + 1
        } else {
            continue;
        };
        if best_start.is_none_or(|b| start > b) {
            best = Some(&rel_path[start..]);
            best_start = Some(start);
        }
    }
    best
}

/// True for the files that are parsed structurally and therefore read in full (up to
/// `ScanOptions::max_manifest_bytes`): package.json, Cargo.toml, Cargo.lock, package-lock.json,
/// npm-shrinkwrap.json, .gitmodules, .gitattributes (and info/attributes), git config files,
/// .vscode/tasks.json and devcontainer.json.
pub fn is_manifest(rel_path: &str, m: &Manifests) -> bool {
    match classify(rel_path, None, false, m) {
        FileKind::PackageJson
        | FileKind::CargoToml
        | FileKind::CargoLock
        | FileKind::GitModules
        | FileKind::GitAttributes
        | FileKind::GitConfig
        | FileKind::VscodeTasks
        | FileKind::Devcontainer => true,
        FileKind::PackageLock => {
            let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
            matches!(name, "package-lock.json" | "npm-shrinkwrap.json")
        }
        _ => false,
    }
}

/// Classify a file. `binary` is true when [`decode_text`] returned `None`; `m` holds the real
/// package build scripts and the extra git directories.
pub fn classify(rel_path: &str, text: Option<&str>, binary: bool, m: &Manifests) -> FileKind {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if let Some(inner) = git_inner(rel_path, &m.git_dirs) {
        // A hook stays a hook when it is a compiled program.
        if let Some(hook) = inner.strip_prefix("hooks/") {
            if !hook.contains('/') && !hook.ends_with(".sample") {
                return FileKind::GitHook;
            }
        }
        if !binary && inner == "config" {
            return FileKind::GitConfig;
        }
        if !binary && inner == "info/attributes" {
            return FileKind::GitAttributes;
        }
    }
    if binary {
        return FileKind::Binary;
    }
    if m.build_scripts.contains(rel_path) {
        return FileKind::BuildRs;
    }
    let parent = rel_path.rsplit('/').nth(1).unwrap_or("");
    let grandparent = rel_path.rsplit('/').nth(2).unwrap_or("");
    match name {
        ".gitattributes" => return FileKind::GitAttributes,
        ".gitmodules" => return FileKind::GitModules,
        "Cargo.toml" => return FileKind::CargoToml,
        "Cargo.lock" => return FileKind::CargoLock,
        "package.json" => return FileKind::PackageJson,
        "package-lock.json"
        | "npm-shrinkwrap.json"
        | "yarn.lock"
        | "pnpm-lock.yaml"
        | "bun.lock" => return FileKind::PackageLock,
        ".devcontainer.json" => return FileKind::Devcontainer,
        "tasks.json" if parent == ".vscode" => return FileKind::VscodeTasks,
        "settings.json" if parent == ".vscode" => return FileKind::VscodeSettings,
        "devcontainer.json" if parent == ".devcontainer" || grandparent == ".devcontainer" => {
            return FileKind::Devcontainer
        }
        _ => {}
    }
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "rs" => return FileKind::RustSource,
        "js" | "cjs" | "mjs" | "jsx" => return FileKind::JavaScript,
        "ts" | "tsx" | "mts" | "cts" => return FileKind::TypeScript,
        "sh" | "bash" | "zsh" | "ksh" | "dash" => return FileKind::Shell,
        "ps1" | "psm1" | "psd1" => return FileKind::PowerShell,
        "py" | "pyw" => return FileKind::Python,
        _ => {}
    }
    text.and_then(shebang_kind).unwrap_or(FileKind::Text)
}

fn shebang_kind(text: &str) -> Option<FileKind> {
    let first = text.trim_start_matches('\u{FEFF}').lines().next()?;
    let interp = first.strip_prefix("#!")?.to_ascii_lowercase();
    let words: Vec<&str> = interp
        .split(|c: char| c.is_whitespace() || c == '/')
        .filter(|w| !w.is_empty())
        .collect();
    let has = |names: &[&str]| words.iter().any(|w| names.iter().any(|n| w.starts_with(n)));
    if has(&["python"]) {
        Some(FileKind::Python)
    } else if has(&["node", "deno", "bun"]) {
        Some(FileKind::JavaScript)
    } else if has(&["pwsh", "powershell"]) {
        Some(FileKind::PowerShell)
    } else if words
        .iter()
        .any(|w| matches!(*w, "sh" | "bash" | "zsh" | "dash" | "ksh"))
    {
        Some(FileKind::Shell)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(path: &str, text: &str) -> FileKind {
        classify(path, Some(text), false, &Manifests::default())
    }

    #[test]
    fn kinds_by_name_and_extension() {
        assert_eq!(kind("src/main.rs", ""), FileKind::RustSource);
        assert_eq!(kind("a/build.rs", ""), FileKind::RustSource);
        assert_eq!(kind("idl/src/build.rs", ""), FileKind::RustSource);
        assert_eq!(kind("Cargo.toml", ""), FileKind::CargoToml);
        assert_eq!(kind("Cargo.lock", ""), FileKind::CargoLock);
        assert_eq!(kind("x/package.json", ""), FileKind::PackageJson);
        assert_eq!(kind("package-lock.json", ""), FileKind::PackageLock);
        assert_eq!(kind("yarn.lock", ""), FileKind::PackageLock);
        assert_eq!(kind("a.mjs", ""), FileKind::JavaScript);
        assert_eq!(kind("a.tsx", ""), FileKind::TypeScript);
        assert_eq!(kind("a.SH", ""), FileKind::Shell);
        assert_eq!(kind("a.ps1", ""), FileKind::PowerShell);
        assert_eq!(kind("a.py", ""), FileKind::Python);
        assert_eq!(kind(".git/hooks/pre-commit", ""), FileKind::GitHook);
        assert_eq!(kind("sub/.git/hooks/x", ""), FileKind::GitHook);
        assert_eq!(kind(".git/config", ""), FileKind::GitConfig);
        assert_eq!(kind(".git/info/attributes", ""), FileKind::GitAttributes);
        assert_eq!(kind("a/.gitattributes", ""), FileKind::GitAttributes);
        assert_eq!(kind(".gitmodules", ""), FileKind::GitModules);
        assert_eq!(kind(".vscode/tasks.json", ""), FileKind::VscodeTasks);
        assert_eq!(kind(".vscode/settings.json", ""), FileKind::VscodeSettings);
        assert_eq!(kind("tasks.json", ""), FileKind::Text);
        assert_eq!(
            kind(".devcontainer/devcontainer.json", ""),
            FileKind::Devcontainer
        );
        assert_eq!(
            kind(".devcontainer/py/devcontainer.json", ""),
            FileKind::Devcontainer
        );
        assert_eq!(kind(".devcontainer.json", ""), FileKind::Devcontainer);
        assert_eq!(kind("README.md", ""), FileKind::Text);
        assert_eq!(
            classify("x", None, true, &Manifests::default()),
            FileKind::Binary
        );
        assert_eq!(
            classify(".git/hooks/pre-commit", None, true, &Manifests::default()),
            FileKind::GitHook
        );
        assert_eq!(kind(".git/hooks/pre-commit.sample", ""), FileKind::Text);
    }

    #[test]
    fn manifests_are_the_structurally_parsed_files() {
        let m = Manifests {
            git_dirs: vec!["vendor/bare".into()],
            ..Manifests::default()
        };
        for p in [
            "package.json",
            "a/Cargo.toml",
            "Cargo.lock",
            "package-lock.json",
            "x/npm-shrinkwrap.json",
            ".gitmodules",
            "a/.gitattributes",
            ".git/info/attributes",
            ".git/config",
            "vendor/bare/config",
            ".vscode/tasks.json",
            ".devcontainer/devcontainer.json",
            ".devcontainer.json",
        ] {
            assert!(is_manifest(p, &m), "{p}");
        }
        for p in [
            "yarn.lock",
            "README.md",
            "src/lib.rs",
            "tasks.json",
            "config",
        ] {
            assert!(!is_manifest(p, &m), "{p}");
        }
    }

    #[test]
    fn build_scripts_and_extra_git_dirs() {
        let m = Manifests {
            build_scripts: ["tools/gen.rs".to_string(), "build.rs".to_string()].into(),
            git_dirs: vec!["vendor/bare".into(), ".git/modules/sub".into()],
            ..Manifests::default()
        };
        let k = |p: &str| classify(p, Some(""), false, &m);
        assert_eq!(k("tools/gen.rs"), FileKind::BuildRs);
        assert_eq!(k("build.rs"), FileKind::BuildRs);
        assert_eq!(k("vendor/bare/config"), FileKind::GitConfig);
        assert_eq!(k("vendor/bare/hooks/post-checkout"), FileKind::GitHook);
        assert_eq!(k("vendor/bare/hooks/x.sample"), FileKind::Text);
        assert_eq!(k("vendor/bareother/config"), FileKind::Text);
        assert_eq!(k(".git/modules/sub/config"), FileKind::GitConfig);
        assert_eq!(k(".git/modules/sub/hooks/pre-push"), FileKind::GitHook);
        assert_eq!(
            k(".git/modules/sub/info/attributes"),
            FileKind::GitAttributes
        );
    }

    #[test]
    fn shebangs() {
        assert_eq!(kind("bin/run", "#!/bin/sh\n"), FileKind::Shell);
        assert_eq!(kind("bin/run", "#!/usr/bin/env bash\n"), FileKind::Shell);
        assert_eq!(
            kind("bin/run", "#!/usr/bin/env node\n"),
            FileKind::JavaScript
        );
        assert_eq!(kind("bin/run", "#!/usr/bin/python3\n"), FileKind::Python);
        assert_eq!(
            kind("bin/run", "#!/usr/bin/env pwsh\n"),
            FileKind::PowerShell
        );
        assert_eq!(kind("bin/run", "plain\n"), FileKind::Text);
    }

    #[test]
    fn binary_detection() {
        assert_eq!(decode_text(b"hello\0world").as_deref(), Some("helloworld"));
        let noise: Vec<u8> = (0..400u32).map(|i| (i * 37 % 256) as u8).collect();
        assert!(decode_text(&noise).is_none());
        assert!(decode_text(b"\x7fELF no nul").is_none());
        assert!(decode_text("héllo".as_bytes()).is_some());
        let mut late_nul = vec![b'a'; BINARY_PROBE_BYTES + 10];
        late_nul.push(0);
        assert!(decode_text(&late_nul).is_some());
    }

    #[test]
    fn utf16_with_bom_is_text() {
        let mut le = vec![0xff, 0xfe];
        for u in "hi\n".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_text(&le).as_deref(), Some("hi\n"));
        let mut be = vec![0xfe, 0xff];
        for u in "hi".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(decode_text(&be).as_deref(), Some("hi"));
    }

    #[test]
    fn executable_magic_numbers() {
        assert_eq!(exec_format(b"\x7fELF\x02"), Some(ExecFormat::Elf));
        assert_eq!(
            exec_format(&[0xcf, 0xfa, 0xed, 0xfe]),
            Some(ExecFormat::MachO)
        );
        let mut pe = vec![0u8; 0x90];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(exec_format(&pe), Some(ExecFormat::Pe));
        pe[0x3c] = 0xff;
        assert_eq!(exec_format(&pe), None);
        assert_eq!(exec_format(b"MZ"), None);
        assert_eq!(exec_format(b"plain"), None);
    }
}
