//! Rust source analyzer (lane 2).
//!
//! Every `.rs` file is parsed with `syn` and walked with `syn::visit`; nothing is compiled or
//! run. A file is *build-time* code when the scanner lists it in
//! `ScanContext::build_time_files`: package build scripts, the modules and `include!` files they
//! load, and proc-macro crate sources outside `tests/`, `benches/` and `examples/`. Such code
//! runs on the machine that builds the crate, so most detections are more severe there.
//! Everything else is *runtime* code: key stealers such as `faster_log` (2025) did their work at
//! runtime, so runtime code is analyzed too.
//!
//! Detections are collected per function or item, and each detection kind is reported at most
//! once per function or item, at its first occurrence. Key hunting (PG-RUST-070) and the
//! combinations (PG-RUST-100/101) are decided per file. Macro bodies are parsed as a
//! comma-separated expression list when possible and scanned token by token otherwise.
//! Imports (`use` items) are resolved, so `use std::process::Command; Command::new(..)` and
//! `use clap::Command; Command::new(..)` are told apart.
//!
//! PG-RUST-050 follows decoded or embedded bytes inside one function: through `let` bindings,
//! `unwrap()`-style calls and `String::from_utf8`, into `fs::write` or a `File::create` handle,
//! and from there to `set_permissions` or `Command::new` on the same path expression, or
//! directly into `Command` arguments or a child's standard input. Bytes handed to any other
//! function are not followed.
//!
//! Untrusted input may be built to exhaust the stack. The file is first lexed (proc-macro2's
//! lexer is iterative) and its nesting depth estimated without recursion; a file above
//! [`MAX_NESTING`] is not parsed. Parsing and walking then run on a dedicated thread with a
//! [`PARSE_STACK_BYTES`] stack, which also frees proc-macro2's thread-local source map when the
//! thread ends.

use crate::model::{
    Analyzer, FileKind, Finding, Location, Origin, ScanContext, ScannedFile, Severity,
};
use crate::rules::{text, RuleMeta};
use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Lit, Meta, Token, UseTree};

pub struct RustBuildAnalyzer;

/// Files whose estimated syntax-tree depth is above this are not parsed (PG-RUST-090).
pub const MAX_NESTING: usize = 10_000;

/// Stack size of the parser thread.
const PARSE_STACK_BYTES: usize = 128 << 20;

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

struct RustRule {
    id: &'static str,
    /// The highest severity the rule reports (its severity in `prebuild-guard rules`).
    severity: Severity,
    title: &'static str,
    description: &'static str,
}

const NET_BUILD: RustRule = RustRule {
    id: "PG-RUST-010",
    severity: Severity::High,
    title: "Network access in build-time code",
    description: "A build script or proc-macro crate uses std::net (TcpStream, UdpSocket, \
                  TcpListener), reqwest, ureq, hyper, curl, isahc, attohttpc or lettre/SMTP. \
                  Build-time code runs on the machine that builds the crate.",
};
const NET_RUNTIME: RustRule = RustRule {
    id: "PG-RUST-011",
    severity: Severity::Low,
    title: "Network access in runtime code",
    description: "Runtime code uses std::net, reqwest, ureq, hyper, curl, isahc, attohttpc or \
                  lettre/SMTP. Normal for many crates; it matters together with a key read \
                  (PG-RUST-101) or key hunting (PG-RUST-100).",
};
const CMD_TOOLCHAIN: RustRule = RustRule {
    id: "PG-RUST-020",
    severity: Severity::Info,
    title: "Build-time code runs a toolchain program or system probe",
    description: "Build-time code runs rustc, cargo, rustup, cc, c++, clang, gcc, ar, ld, lld, \
                  link, cl, pkg-config, cmake, make, git, perl, nasm, protoc, xcrun, windres, rc, \
                  emcc or em++; a program named by a toolchain environment variable (RUSTC, \
                  RUSTC_WRAPPER, RUSTC_WORKSPACE_WRAPPER, CARGO, CC, CXX, AR, LD, NASM, PERL, \
                  ...) or by a constant holding such a name; or a system probe (freebsd-version, \
                  uname, sw_vers, getconf).",
};
const CMD_OTHER: RustRule = RustRule {
    id: "PG-RUST-021",
    severity: Severity::High,
    title: "Build-time code runs a non-toolchain program",
    description: "Build-time code runs a program named by a string literal (directly, through a \
                  local binding or a constant) that is not a toolchain program or system probe, \
                  for example sh, bash, cmd, powershell, curl or wget, or calls libc/nix system \
                  or exec. Common in -sys crates that run sh ./configure.",
};
const CMD_CHOSEN: RustRule = RustRule {
    id: "PG-RUST-023",
    severity: Severity::Medium,
    title: "Build-time code runs a program chosen at run time",
    description: "Build-time code runs a program whose name is not a string literal and does \
                  not come from a toolchain environment variable or a constant: a function \
                  parameter, another environment variable, or a computed value. Build scripts \
                  that pick perl or nasm elsewhere do this; check where the name comes from.",
};
const CMD_RUNTIME: RustRule = RustRule {
    id: "PG-RUST-022",
    severity: Severity::Low,
    title: "Runtime code spawns a process",
    description: "Runtime code runs another program (std::process::Command, tokio::process, \
                  libc/nix exec or system calls).",
};
const SECRET_PATH: RustRule = RustRule {
    id: "PG-RUST-030",
    severity: Severity::Medium,
    title: "Wallet key or credential path named",
    description: "A string names a wallet key or credential file (~/.config/solana, id.json, \
                  .ssh, .aws, .sui, sui.keystore, .aptos, browser Login Data / Local State, \
                  MetaMask or Phantom extension ids) without reading it in the same function. Low \
                  in runtime code, Medium in build-time code.",
};
const SECRET_READ: RustRule = RustRule {
    id: "PG-RUST-031",
    severity: Severity::High,
    title: "Wallet key or credential file read",
    description: "A function names a wallet key or credential path and also resolves the home \
                  directory (dirs::home_dir, home::home_dir, env HOME/USERPROFILE) or reads files \
                  (std::fs::read*, File::open, include_str!/include_bytes!). The weaker names \
                  .env, Config.toml and keystore count only together with a home-directory lookup. \
                  High in build-time code, Medium in runtime code (wallet CLIs do this).",
};
const ENV_ITER: RustRule = RustRule {
    id: "PG-RUST-040",
    severity: Severity::High,
    title: "Environment variables enumerated",
    description: "Code iterates std::env::vars()/vars_os(), collecting every environment \
                  variable including tokens. High in build-time code, Medium in runtime code.",
};
const ENV_TOKEN: RustRule = RustRule {
    id: "PG-RUST-041",
    severity: Severity::Medium,
    title: "Token-like environment variable read",
    description: "Code reads an environment variable that usually holds a secret (GITHUB_TOKEN, \
                  NPM_TOKEN, CARGO_REGISTRY_TOKEN, AWS_SECRET_ACCESS_KEY, *PRIVATE_KEY*, *_TOKEN, \
                  SOLANA_*), with env::var, env::var_os, env! or option_env!.",
};
const DECODE_EXEC: RustRule = RustRule {
    id: "PG-RUST-050",
    severity: Severity::Critical,
    title: "Decoded or embedded bytes executed",
    description: "A function base64/hex-decodes data or embeds bytes with include_bytes!, and the \
                  bytes flow into a file that the function then makes executable (set_permissions \
                  with an exec bit) or runs (Command::new on that path), or into a process \
                  (Command arguments or a child's standard input): the pattern of a dropper.",
};
const STARTUP_HOOK: RustRule = RustRule {
    id: "PG-RUST-060",
    severity: Severity::High,
    title: "Start-up hook runs code before main",
    description:
        "#[ctor], #[ctor::ctor], #[dtor] or #[link_section] into .init_array, .CRT$XCU or \
                  __DATA,__mod_init_func runs code automatically when a binary or library is \
                  loaded, as in the evm-units crate (2025).",
};
const KEY_HUNT: RustRule = RustRule {
    id: "PG-RUST-070",
    severity: Severity::High,
    title: "Code hunts for base58 private keys",
    description: "One finding per file that walks directories or reads files in bulk \
                  (fs::read_dir, walkdir, glob, or file reads inside a loop or an iterator \
                  closure) and also decodes base58 or holds a regex for 87-88 base58 characters, \
                  the length of a Solana secret key.",
};
const PARSE_FAILED: RustRule = RustRule {
    id: "PG-RUST-090",
    severity: Severity::Info,
    title: "Rust file could not be parsed",
    description: "The file could not be parsed (or is nested too deeply to parse safely); it was \
                  analyzed by text rules only.",
};
const COMBINATION: RustRule = RustRule {
    id: "PG-RUST-100",
    severity: Severity::Critical,
    title: "Key theft or dropper pattern",
    description: "One extra finding per file when build-time code reads a wallet key or \
                  credential file (PG-RUST-031) or hunts for keys (PG-RUST-070) and uses the \
                  network; when any code hunts for keys and uses the network; or when decoded or \
                  embedded bytes are executed (PG-RUST-050).",
};
const COMBINATION_RUNTIME: RustRule = RustRule {
    id: "PG-RUST-101",
    severity: Severity::High,
    title: "Wallet key read and network use in runtime code",
    description: "One extra finding per runtime file that reads a wallet key or credential file \
                  (PG-RUST-031) and uses the network. Wallet CLIs and clients do this (they read \
                  ~/.config/solana/id.json and talk to an RPC node); check that the key bytes \
                  never reach a network call.",
};

const ALL_RULES: [&RustRule; 16] = [
    &NET_BUILD,
    &NET_RUNTIME,
    &CMD_TOOLCHAIN,
    &CMD_OTHER,
    &CMD_RUNTIME,
    &CMD_CHOSEN,
    &SECRET_PATH,
    &SECRET_READ,
    &ENV_ITER,
    &ENV_TOKEN,
    &DECODE_EXEC,
    &STARTUP_HOOK,
    &KEY_HUNT,
    &PARSE_FAILED,
    &COMBINATION,
    &COMBINATION_RUNTIME,
];

/// Metadata of the rules this analyzer reports (for `prebuild-guard rules` and SARIF).
pub fn rules() -> Vec<RuleMeta> {
    ALL_RULES
        .iter()
        .map(|r| RuleMeta::new(r.id, r.severity, r.title, r.description))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Wallet key / credential path names (shared with the JavaScript analyzer)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NeedleStrength {
    /// Names a key or credential file on its own.
    Strong,
    /// Common in benign code (`.env`, `Config.toml`, `keystore`); counts only near a
    /// home-directory lookup.
    Weak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SecretNeedle {
    pub label: &'static str,
    pub strength: NeedleStrength,
}

const METAMASK_ID: &str = "nkbihfbeogaeaoehlefnkodbefgpgknn";
const PHANTOM_ID: &str = "bfnaelmomeimhlpmgjnjophhpkkoljpa";

/// The wallet key or credential file named by a string value, if any. Strong names win.
pub(crate) fn secret_path_needle(value: &str) -> Option<SecretNeedle> {
    let strong = |label| {
        Some(SecretNeedle {
            label,
            strength: NeedleStrength::Strong,
        })
    };
    let weak = |label| {
        Some(SecretNeedle {
            label,
            strength: NeedleStrength::Weak,
        })
    };
    let norm = value.replace('\\', "/");
    if norm.contains(".config/solana") {
        return strong("the Solana CLI keypair directory (.config/solana)");
    }
    if norm.contains("Login Data") {
        return strong("a browser password database (Login Data)");
    }
    if norm.contains("Local State") {
        return strong("a browser key file (Local State)");
    }
    if norm.contains(METAMASK_ID) {
        return strong("the MetaMask extension id (nkbihfbeogaeaoehlefnkodbefgpgknn)");
    }
    if norm.contains(PHANTOM_ID) {
        return strong("the Phantom extension id (bfnaelmomeimhlpmgjnjophhpkkoljpa)");
    }
    let components: Vec<&str> = norm
        .split(|c: char| c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ','))
        .filter(|c| !c.is_empty())
        .collect();
    for c in &components {
        match *c {
            "id.json" => return strong("a Solana keypair file (id.json)"),
            ".ssh" => return strong("the SSH key directory (.ssh)"),
            ".aws" => return strong("the AWS credentials directory (.aws)"),
            ".sui" => return strong("the Sui config directory (.sui)"),
            "sui.keystore" => return strong("the Sui keystore (sui.keystore)"),
            ".aptos" => return strong("the Aptos CLI config directory (.aptos)"),
            _ => {}
        }
    }
    for c in &components {
        if *c == ".env" || c.starts_with(".env.") {
            return weak("a dotenv file (.env)");
        }
        if *c == "Config.toml" {
            return weak("a Config.toml file");
        }
        if c.to_ascii_lowercase().contains("keystore") {
            return weak("a keystore");
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------------------------

impl Analyzer for RustBuildAnalyzer {
    fn id(&self) -> &'static str {
        "rust_build"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        file.text.is_some()
            && (matches!(file.kind, FileKind::RustSource | FileKind::BuildRs)
                || file.rel_path.ends_with(".rs"))
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(src) = file.text else {
            return Vec::new();
        };
        let where_ = context_of(file, ctx);
        let out = Output {
            src,
            rel_path: file.rel_path,
            origin: &ctx.origin,
        };
        analyze_source(&out, where_)
    }
}

/// Where a file's code runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Where {
    /// A package build script.
    BuildScript,
    /// Another build-time file: a module loaded by a build script, or a proc-macro crate source.
    BuildTime,
    Runtime,
}

impl Where {
    fn build_time(self) -> bool {
        self != Where::Runtime
    }

    fn phrase(self) -> &'static str {
        match self {
            Where::BuildScript => "a build script",
            Where::BuildTime => "build-time code",
            Where::Runtime => "runtime code",
        }
    }
}

/// Build-time code is exactly what the scanner lists in `ScanContext::build_time_files`.
fn context_of(file: &ScannedFile<'_>, ctx: &ScanContext) -> Where {
    let me = normalize_rel_path(file.rel_path);
    if !ctx
        .build_time_files
        .iter()
        .any(|f| normalize_rel_path(f) == me)
    {
        Where::Runtime
    } else if file.kind == FileKind::BuildRs {
        Where::BuildScript
    } else {
        Where::BuildTime
    }
}

/// A relative path with forward slashes and without leading `./`.
pub(crate) fn normalize_rel_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    let mut s = p.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_string()
}

/// What every finding of one file shares.
struct Output<'a> {
    src: &'a str,
    rel_path: &'a str,
    origin: &'a Origin,
}

impl Output<'_> {
    fn finding(&self, rule: &RustRule, severity: Severity, at: Pos, message: String) -> Finding {
        Finding {
            rule_id: rule.id.to_string(),
            severity,
            title: rule.title.to_string(),
            message: capitalize(&message),
            location: Location {
                path: self.rel_path.to_string(),
                line: Some(at.line),
                column: Some(at.col),
            },
            snippet: Some(text::snippet_at(self.src, byte_offset(self.src, at))),
            origin: self.origin.clone(),
        }
    }

    fn parse_failed(&self, at: Pos, why: &str) -> Vec<Finding> {
        vec![self.finding(
            &PARSE_FAILED,
            Severity::Info,
            at,
            format!("file could not be parsed; analyzed by text rules only ({why})."),
        )]
    }
}

fn analyze_source(out: &Output<'_>, where_: Where) -> Vec<Finding> {
    let estimate = match nesting_estimate(out.src) {
        Ok(n) => n,
        Err(at) => return out.parse_failed(at, "the file is not valid Rust tokens"),
    };
    if estimate > MAX_NESTING {
        return out.parse_failed(
            Pos { line: 1, col: 1 },
            &format!(
                "nested too deeply to parse safely: estimated depth {estimate}, limit {MAX_NESTING}"
            ),
        );
    }
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("prebuild-guard-rust-parse".into())
            .stack_size(PARSE_STACK_BYTES)
            .spawn_scoped(scope, || parse_and_collect(out, where_))
            .map(|handle| handle.join())
    });
    match result {
        Ok(Ok(findings)) => findings,
        Ok(Err(_panic)) => out.parse_failed(
            Pos { line: 1, col: 1 },
            "the parser stopped on an internal error",
        ),
        Err(e) => out.parse_failed(
            Pos { line: 1, col: 1 },
            &format!("cannot start the parser thread: {e}"),
        ),
    }
}

/// Runs on the parser thread: every span is created and read here.
fn parse_and_collect(out: &Output<'_>, where_: Where) -> Vec<Finding> {
    let file = match syn::parse_file(out.src) {
        Ok(f) => f,
        Err(e) => return out.parse_failed(pos(e.span()), &e.to_string()),
    };
    let imports = Imports::from_file(&file);
    let consts = collect_consts(&file, &imports);
    let mut collector = Collector::new(&imports, &consts);
    collector.visit_file(&file);
    evaluate(collector.finish(), where_, out)
}

/// An upper estimate of the syntax-tree depth, computed without recursion: bracket depth plus
/// the operators (and `else` / `as`) chained between separators at each level.
fn nesting_estimate(src: &str) -> Result<usize, Pos> {
    let tokens = TokenStream::from_str(src).map_err(|e| pos(e.span()))?;
    let mut stack: Vec<(proc_macro2::token_stream::IntoIter, usize, usize)> =
        vec![(tokens.into_iter(), 0, 0)];
    let mut max = 0usize;
    while let Some(top) = stack.last_mut() {
        let Some(tt) = top.0.next() else {
            stack.pop();
            continue;
        };
        match tt {
            TokenTree::Group(g) => {
                let inner_base = top.1 + top.2 + 1;
                max = max.max(inner_base);
                stack.push((g.stream().into_iter(), inner_base, 0));
            }
            TokenTree::Punct(p) => {
                match p.as_char() {
                    ',' | ';' => top.2 = 0,
                    ':' | '#' | '$' | '\'' => {}
                    _ => top.2 += 1,
                }
                max = max.max(top.1 + top.2);
            }
            TokenTree::Ident(id) => {
                if id == "else" || id == "as" {
                    top.2 += 1;
                    max = max.max(top.1 + top.2);
                }
            }
            TokenTree::Literal(_) => {}
        }
    }
    Ok(max)
}

// ---------------------------------------------------------------------------------------------
// Positions
// ---------------------------------------------------------------------------------------------

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// 1-based line and character column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Pos {
    line: u32,
    col: u32,
}

fn pos(span: Span) -> Pos {
    let lc = span.start();
    Pos {
        line: to_u32(lc.line.max(1)),
        col: to_u32(lc.column + 1),
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Byte offset of a 1-based line / character column in `src` (clamped to the line end).
fn byte_offset(src: &str, at: Pos) -> usize {
    let mut start = 0usize;
    for _ in 1..at.line {
        match src[start..].find('\n') {
            Some(i) => start += i + 1,
            None => return src.len(),
        }
    }
    let line_end = src[start..].find('\n').map_or(src.len(), |i| start + i);
    let skip = usize::try_from(at.col.saturating_sub(1)).unwrap_or(usize::MAX);
    src[start..line_end]
        .char_indices()
        .nth(skip)
        .map_or(line_end, |(i, _)| start + i)
}

// ---------------------------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------------------------

/// `use` items of a file: local name -> full path, plus the roots of glob imports.
#[derive(Default)]
struct Imports {
    names: HashMap<String, Vec<String>>,
    glob_roots: HashSet<String>,
}

impl Imports {
    fn from_file(file: &syn::File) -> Self {
        let mut c = ImportCollector::default();
        c.visit_file(file);
        c.imports
    }

    /// Replace a leading imported name by its full path.
    fn resolve(&self, segs: &[String]) -> Vec<String> {
        if let Some(full) = segs.first().and_then(|f| self.names.get(f)) {
            let mut out = full.clone();
            out.extend(segs[1..].iter().cloned());
            return out;
        }
        segs.to_vec()
    }
}

#[derive(Default)]
struct ImportCollector {
    imports: Imports,
}

impl ImportCollector {
    fn add(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.add(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                if name == "self" {
                    if let Some(last) = prefix.last() {
                        self.imports.names.insert(last.clone(), prefix.clone());
                    }
                } else {
                    let mut full = prefix.clone();
                    full.push(name.clone());
                    self.imports.names.insert(name, full);
                }
            }
            UseTree::Rename(r) => {
                let mut full = prefix.clone();
                if r.ident != "self" {
                    full.push(r.ident.to_string());
                }
                self.imports.names.insert(r.rename.to_string(), full);
            }
            UseTree::Glob(_) => {
                if let Some(root) = prefix.first() {
                    self.imports.glob_roots.insert(root.clone());
                }
            }
            UseTree::Group(g) => {
                for t in &g.items {
                    self.add(prefix, t);
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for ImportCollector {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.add(&mut Vec::new(), &node.tree);
    }
}

fn segments(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

// ---------------------------------------------------------------------------------------------
// Path classification
// ---------------------------------------------------------------------------------------------

const NET_TYPES: [&str; 3] = ["TcpStream", "UdpSocket", "TcpListener"];
const NET_CRATES: [&str; 7] = [
    "reqwest",
    "ureq",
    "hyper",
    "curl",
    "isahc",
    "attohttpc",
    "lettre",
];

const TOOLCHAIN_PROGRAMS: [&str; 26] = [
    "rustc",
    "cargo",
    "rustup",
    "cc",
    "c++",
    "clang",
    "clang++",
    "gcc",
    "g++",
    "ar",
    "pkg-config",
    "cmake",
    "make",
    "git",
    "perl",
    "nasm",
    "protoc",
    "xcrun",
    "ld",
    "lld",
    "cl",
    "link",
    "windres",
    "rc",
    "emcc",
    "em++",
];

/// Programs that build scripts run to learn about the host system.
const SYSTEM_PROBES: [&str; 4] = ["freebsd-version", "uname", "sw_vers", "getconf"];

const TOOLCHAIN_ENV: [&str; 19] = [
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "LD",
    "RUSTDOC",
    "CC",
    "CXX",
    "AR",
    "CARGO",
    "HOST_CC",
    "HOST_CXX",
    "TARGET_CC",
    "TARGET_CXX",
    "TARGET_AR",
    "PKG_CONFIG",
    "CMAKE",
    "MAKE",
    "NASM",
    "PERL",
];

const HOME_ENV: [&str; 5] = [
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
];

const TOKEN_ENV: [&str; 7] = [
    "GITHUB_TOKEN",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "PRIVATE_KEY",
];

fn last_two(segs: &[String]) -> (Option<&str>, Option<&str>) {
    let n = segs.len();
    let last = segs.last().map(String::as_str);
    let prev = n.checked_sub(2).map(|i| segs[i].as_str());
    (prev, last)
}

fn network_path(segs: &[String]) -> Option<String> {
    let hit = segs.iter().any(|s| NET_TYPES.contains(&s.as_str()))
        || (segs.len() >= 2 && NET_CRATES.contains(&segs[0].as_str()))
        || segs.iter().any(|s| s == "SmtpTransport");
    hit.then(|| segs.join("::"))
}

fn is_env_vars(segs: &[String]) -> bool {
    matches!(last_two(segs), (Some("env"), Some("vars" | "vars_os")))
}

fn is_env_read(segs: &[String]) -> bool {
    matches!(last_two(segs), (Some("env"), Some("var" | "var_os")))
}

fn is_home_dir(segs: &[String]) -> bool {
    segs.last().is_some_and(|l| l == "home_dir")
        || (segs.len() >= 2
            && matches!(
                segs[0].as_str(),
                "dirs" | "dirs_next" | "directories" | "directories_next" | "shellexpand"
            ))
}

fn is_fs_read(segs: &[String]) -> bool {
    matches!(
        last_two(segs),
        (Some("fs"), Some("read" | "read_to_string")) | (Some("File"), Some("open"))
    )
}

fn is_dir_walk(segs: &[String]) -> bool {
    matches!(last_two(segs), (Some("fs"), Some("read_dir")))
        || segs.iter().any(|s| s == "WalkDir")
        || segs
            .first()
            .is_some_and(|r| r == "walkdir" || r == "globwalk")
        || (segs.first().is_some_and(|r| r == "glob") && segs.last().is_some_and(|l| l == "glob"))
}

fn is_b58_decode_path(segs: &[String]) -> bool {
    segs.first().is_some_and(|r| r == "bs58") && segs.iter().any(|s| s == "decode")
}

fn has_codec_marker(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    [
        "base64",
        "b64",
        "standard",
        "url_safe",
        "engine",
        "general_purpose",
        "hex",
    ]
    .iter()
    .any(|m| l.contains(m))
}

fn is_decode_fn(segs: &[String]) -> bool {
    let Some(last) = segs.last() else {
        return false;
    };
    if last == "from_hex" {
        return true;
    }
    last.starts_with("decode")
        && segs.first().is_some_and(|r| r != "bs58")
        && segs[..segs.len() - 1].iter().any(|s| has_codec_marker(s))
}

/// libc / nix calls that replace or fork the process or run a shell.
fn exec_fn(segs: &[String]) -> Option<String> {
    let root = segs.first()?;
    let last = segs.last()?;
    let hit = matches!(root.as_str(), "libc" | "nix")
        && matches!(
            last.as_str(),
            "system"
                | "execv"
                | "execve"
                | "execvp"
                | "execvpe"
                | "execl"
                | "execlp"
                | "fork"
                | "posix_spawn"
                | "posix_spawnp"
        );
    hit.then(|| segs.join("::"))
}

fn is_command_new(segs: &[String], imports: &Imports) -> bool {
    let n = segs.len();
    if n < 2 || segs[n - 1] != "new" || segs[n - 2] != "Command" {
        return false;
    }
    if segs.iter().any(|s| s == "clap") {
        return false;
    }
    if segs[..n - 2].iter().any(|s| s.ends_with("process")) {
        return true;
    }
    n == 2 && !imports.glob_roots.contains("clap")
}

/// The file name of a program, lower case, without `.exe`, `.bat` or `.cmd`.
fn program_base(s: &str) -> String {
    let base = s
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(s)
        .to_ascii_lowercase();
    [".exe", ".bat", ".cmd"]
        .iter()
        .find_map(|ext| base.strip_suffix(ext))
        .map_or(base.clone(), str::to_string)
}

fn is_toolchain_program(s: &str) -> bool {
    TOOLCHAIN_PROGRAMS.contains(&program_base(s).as_str())
}

fn is_system_probe(s: &str) -> bool {
    SYSTEM_PROBES.contains(&program_base(s).as_str())
}

fn is_toolchain_env(name: &str) -> bool {
    TOOLCHAIN_ENV.contains(&name)
        || ["CC_", "CXX_", "AR_"].iter().any(|p| name.starts_with(p))
        || ["_CC", "_CXX", "_AR"].iter().any(|s| name.ends_with(s))
}

fn is_token_like(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    TOKEN_ENV.contains(&n.as_str())
        || n.starts_with("SOLANA_")
        || n.ends_with("_TOKEN")
        || n.ends_with("_SECRET")
        || ["SECRET_KEY", "PRIVATE_KEY", "MNEMONIC", "SEED_PHRASE"]
            .iter()
            .any(|p| n.contains(p))
}

/// An integer mode with an execute bit, or a mode that is not a literal.
fn mode_is_exec(mode: Option<u64>) -> bool {
    mode.is_none_or(|m| m & 0o111 != 0)
}

fn is_init_section(s: &str) -> bool {
    [
        ".init_array",
        ".ctors",
        ".fini_array",
        ".dtors",
        ".CRT$XC",
        ".CRT$XI",
        ".CRT$XT",
        ".CRT$XP",
    ]
    .iter()
    .any(|p| s.starts_with(p))
        || ["__mod_init_func", "__mod_term_func", "__init_offsets"]
            .iter()
            .any(|p| s.contains(p))
}

/// What a base58 character class in a string literal looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base58Class {
    /// 87-88 characters (or at least 64): the length of a secret key.
    KeyLength,
    /// Any other length (addresses are 32-44 characters).
    Other,
}

const BASE58_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Find a regex character class equal to the base58 alphabet and classify its quantifier.
fn base58_class(s: &str) -> Option<Base58Class> {
    if !s.contains('[') {
        return None;
    }
    let alphabet: HashSet<char> = BASE58_ALPHABET.chars().collect();
    let chars: Vec<char> = s.chars().collect();
    let mut found = None;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '[' || chars.get(i + 1) == Some(&'^') {
            i += 1;
            continue;
        }
        let start = i + 1;
        let Some(rel) = chars[start..].iter().position(|&c| c == ']') else {
            break;
        };
        let end = start + rel;
        if expand_class(&chars[start..end]).as_ref() == Some(&alphabet) {
            let (min, max) = quantifier(&chars[end + 1..]);
            let key = min >= 64 || max.is_some_and(|m| (80..=90).contains(&m));
            if key {
                return Some(Base58Class::KeyLength);
            }
            found = Some(Base58Class::Other);
        }
        i = end + 1;
    }
    found
}

/// The set of characters of a simple class body (`a-z0-9_`); None when it is not simple.
fn expand_class(body: &[char]) -> Option<HashSet<char>> {
    let mut set = HashSet::new();
    let mut j = 0;
    while j < body.len() {
        if body[j] == '\\' {
            return None;
        }
        if j + 2 < body.len() && body[j + 1] == '-' {
            let (a, b) = (body[j], body[j + 2]);
            if b < a || (b as u32 - a as u32) > 128 {
                return None;
            }
            set.extend(a..=b);
            j += 3;
        } else {
            set.insert(body[j]);
            j += 1;
        }
    }
    Some(set)
}

/// (min, max) repetitions of the quantifier at the start of `rest`; max None = unbounded.
fn quantifier(rest: &[char]) -> (u64, Option<u64>) {
    match rest.first() {
        Some('+') => (1, None),
        Some('*') => (0, None),
        Some('?') => (0, Some(1)),
        Some('{') => {
            let Some(close) = rest.iter().position(|&c| c == '}') else {
                return (1, Some(1));
            };
            let body: String = rest[1..close].iter().collect();
            let mut parts = body.splitn(2, ',');
            let min = parts
                .next()
                .and_then(|p| p.trim().parse().ok())
                .unwrap_or(0);
            match parts.next() {
                None => (min, Some(min)),
                Some(p) if p.trim().is_empty() => (min, None),
                Some(p) => (min, p.trim().parse().ok()),
            }
        }
        _ => (1, Some(1)),
    }
}

// ---------------------------------------------------------------------------------------------
// Call arguments
// ---------------------------------------------------------------------------------------------

/// What the arguments of a call contain.
#[derive(Debug, Default)]
struct ArgInfo {
    /// The first argument, when it is a string literal.
    first_str: Option<String>,
    /// The first argument, when it is an integer literal.
    first_int: Option<u64>,
    /// Every string literal, except the names given to env::var / env!.
    strs: Vec<String>,
    /// Every identifier of a path or method call.
    idents: Vec<String>,
    /// An env read of a toolchain variable (RUSTC, CC, ...) appears in the arguments.
    toolchain_env: bool,
}

fn arg_info<'e>(imports: &Imports, args: impl IntoIterator<Item = &'e Expr>) -> ArgInfo {
    let mut probe = ArgProbe {
        imports,
        info: ArgInfo::default(),
    };
    for (i, e) in args.into_iter().enumerate() {
        if i == 0 {
            match literal_of(e) {
                Some(Lit::Str(s)) => probe.info.first_str = Some(s.value()),
                Some(Lit::Int(n)) => probe.info.first_int = n.base10_parse().ok(),
                _ => {}
            }
        }
        probe.visit_expr(e);
    }
    probe.info
}

fn literal_of(e: &Expr) -> Option<&Lit> {
    match e {
        Expr::Lit(l) => Some(&l.lit),
        Expr::Reference(r) => literal_of(&r.expr),
        Expr::Paren(p) => literal_of(&p.expr),
        Expr::Group(g) => literal_of(&g.expr),
        _ => None,
    }
}

struct ArgProbe<'i> {
    imports: &'i Imports,
    info: ArgInfo,
}

impl ArgProbe<'_> {
    fn env_name(&mut self, name: &str) {
        if is_toolchain_env(name) {
            self.info.toolchain_env = true;
        }
    }
}

impl<'ast> Visit<'ast> for ArgProbe<'_> {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*node.func {
            let segs = self.imports.resolve(&segments(&p.path));
            if is_env_read(&segs) {
                if let Some(Lit::Str(s)) = node.args.first().and_then(literal_of) {
                    self.env_name(&s.value());
                    self.visit_expr(&node.func);
                    for a in node.args.iter().skip(1) {
                        self.visit_expr(a);
                    }
                    return;
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    /// The message of `expect(..)` is not a value.
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if matches!(name.as_str(), "expect" | "expect_err") {
            self.info.idents.push(name);
            self.visit_expr(&node.receiver);
            return;
        }
        self.info.idents.push(name);
        visit::visit_expr_method_call(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.info.strs.push(node.value());
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        self.info.idents.extend(segments(node));
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node.path.segments.last().map(|s| s.ident.to_string());
        if matches!(name.as_deref(), Some("env" | "option_env")) {
            if let Some(n) = first_lit_str(node.tokens.clone()) {
                self.env_name(&n);
            }
            return;
        }
        // Conditions and messages are not values.
        if name
            .as_deref()
            .is_some_and(|n| NON_VALUE_MACROS.contains(&n))
        {
            return;
        }
        match node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            Ok(exprs) => {
                for e in &exprs {
                    self.visit_expr(e);
                }
            }
            Err(_) => {
                let toks: Vec<TokenTree> = node.tokens.clone().into_iter().collect();
                collect_tokens(self.imports, &toks, &mut self.info);
            }
        }
    }
}

/// Macros whose string literals are conditions or messages, never a value of the expression.
const NON_VALUE_MACROS: [&str; 15] = [
    "cfg",
    "panic",
    "unreachable",
    "todo",
    "unimplemented",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "println",
    "eprintln",
    "print",
    "eprint",
];

/// The value of the first token when it is a string literal.
fn first_lit_str(ts: TokenStream) -> Option<String> {
    match ts.into_iter().next() {
        Some(TokenTree::Literal(l)) => match Lit::new(l) {
            Lit::Str(s) => Some(s.value()),
            _ => None,
        },
        _ => None,
    }
}

/// Argument information of a call written as tokens (inside an unparsed macro body).
fn token_arg_info(imports: &Imports, ts: TokenStream) -> ArgInfo {
    let toks: Vec<TokenTree> = ts.into_iter().collect();
    let mut info = ArgInfo::default();
    let single =
        toks.len() == 1 || matches!(toks.get(1), Some(TokenTree::Punct(p)) if p.as_char() == ',');
    if let (Some(TokenTree::Literal(l)), true) = (toks.first(), single) {
        match Lit::new(l.clone()) {
            Lit::Str(s) => info.first_str = Some(s.value()),
            Lit::Int(n) => info.first_int = n.base10_parse().ok(),
            _ => {}
        }
    }
    collect_tokens(imports, &toks, &mut info);
    info
}

fn collect_tokens(imports: &Imports, toks: &[TokenTree], info: &mut ArgInfo) {
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Ident(_) => {
                let (segs, next) = read_path(toks, i);
                info.idents.extend(segs.iter().cloned());
                if is_env_read(&imports.resolve(&segs)) {
                    if let Some(TokenTree::Group(g)) = toks.get(next) {
                        if let Some(name) = first_lit_str(g.stream()) {
                            if is_toolchain_env(&name) {
                                info.toolchain_env = true;
                            }
                            i = next + 1;
                            continue;
                        }
                    }
                }
                i = next;
            }
            TokenTree::Literal(l) => {
                if let Lit::Str(s) = Lit::new(l.clone()) {
                    info.strs.push(s.value());
                }
                i += 1;
            }
            TokenTree::Group(g) => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                collect_tokens(imports, &inner, info);
                i += 1;
            }
            TokenTree::Punct(_) => i += 1,
        }
    }
}

/// Identifiers joined by `::`, starting at the identifier at `i`; returns the segments and the
/// index of the first token after them.
fn read_path(toks: &[TokenTree], i: usize) -> (Vec<String>, usize) {
    let mut segs = Vec::new();
    let mut j = i;
    while let Some(TokenTree::Ident(id)) = toks.get(j) {
        segs.push(id.to_string());
        j += 1;
        let colons = matches!(
            (toks.get(j), toks.get(j + 1)),
            (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b)))
                if a.as_char() == ':' && b.as_char() == ':'
        );
        if colons && matches!(toks.get(j + 2), Some(TokenTree::Ident(_))) {
            j += 2;
        } else {
            break;
        }
    }
    (segs, j)
}

/// Identifiers of a method-call receiver chain (`a.b.c()` -> a, b, c), with imports resolved.
fn receiver_idents(imports: &Imports, e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Path(p) => out.extend(imports.resolve(&segments(&p.path))),
        Expr::Field(f) => {
            if let syn::Member::Named(id) = &f.member {
                out.push(id.to_string());
            }
            receiver_idents(imports, &f.base, out);
        }
        Expr::MethodCall(m) => {
            out.push(m.method.to_string());
            receiver_idents(imports, &m.receiver, out);
        }
        Expr::Call(c) => receiver_idents(imports, &c.func, out),
        Expr::Reference(r) => receiver_idents(imports, &r.expr, out),
        Expr::Paren(p) => receiver_idents(imports, &p.expr, out),
        _ => {}
    }
}

/// What kind of program a `Command::new(..)` runs, from the least to the most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ProgramKind {
    /// A toolchain program: PG-RUST-020.
    Toolchain,
    /// A system probe: PG-RUST-020.
    Probe,
    /// Not a literal and not from a toolchain variable or constant: PG-RUST-023.
    Chosen,
    /// A literal non-toolchain program, or libc/nix system/exec: PG-RUST-021.
    Literal,
}

/// A classified program and how a finding describes it.
#[derive(Debug, Clone)]
struct Program {
    kind: ProgramKind,
    what: String,
}

impl Program {
    fn new(kind: ProgramKind, what: impl Into<String>) -> Self {
        Self {
            kind,
            what: what.into(),
        }
    }
}

/// File-level `const` / `static` names and the string literals of their values.
type Consts = HashMap<String, Vec<String>>;

fn collect_consts(file: &syn::File, imports: &Imports) -> Consts {
    struct ConstCollector<'i> {
        imports: &'i Imports,
        consts: Consts,
    }
    impl ConstCollector<'_> {
        fn add(&mut self, name: &syn::Ident, value: &Expr) {
            let strs = arg_info(self.imports, [value]).strs;
            if !strs.is_empty() {
                self.consts.insert(name.to_string(), strs);
            }
        }
    }
    impl<'ast> Visit<'ast> for ConstCollector<'_> {
        fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
            self.add(&node.ident, &node.expr);
        }
        fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
            self.add(&node.ident, &node.expr);
        }
        fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
            self.add(&node.ident, &node.expr);
        }
    }
    let mut c = ConstCollector {
        imports,
        consts: Consts::new(),
    };
    c.visit_file(file);
    c.consts
}

/// Classify the string literals a program name is made of: Toolchain when every one is a
/// toolchain program, Probe when every one is a toolchain program or system probe, else Literal.
fn classify_literals(strs: &[String]) -> Program {
    if let Some(bad) = strs
        .iter()
        .find(|s| !is_toolchain_program(s) && !is_system_probe(s))
    {
        return Program::new(ProgramKind::Literal, format!("\"{bad}\""));
    }
    match strs.iter().find(|s| is_system_probe(s)) {
        Some(probe) => Program::new(ProgramKind::Probe, format!("\"{probe}\", a system probe")),
        None => Program::new(
            ProgramKind::Toolchain,
            format!("\"{}\", a toolchain program", strs[0]),
        ),
    }
}

/// The program an expression names, from its string literals (with constants resolved), a
/// toolchain environment variable, or local bindings classified earlier.
fn classify_program(
    info: &ArgInfo,
    bindings: &HashMap<String, Program>,
    consts: &Consts,
) -> Program {
    let mut strs = info.strs.clone();
    for id in &info.idents {
        if let Some(values) = consts.get(id) {
            strs.extend(values.iter().cloned());
        }
    }
    if !strs.is_empty() {
        return classify_literals(&strs);
    }
    if info.toolchain_env {
        return Program::new(
            ProgramKind::Toolchain,
            "a toolchain program named by an environment variable",
        );
    }
    let bound = info
        .idents
        .iter()
        .filter_map(|i| bindings.get(i).map(|p| (i, p)))
        .max_by_key(|(_, p)| p.kind);
    if let Some((name, p)) = bound {
        return Program::new(p.kind, format!("`{name}` ({})", p.what));
    }
    if info.idents.iter().any(|i| i == "get_compiler") {
        return Program::new(
            ProgramKind::Toolchain,
            "the compiler chosen by the cc crate",
        );
    }
    let what = info
        .idents
        .first()
        .map_or("a computed program name".to_string(), |i| format!("`{i}`"));
    Program::new(ProgramKind::Chosen, what)
}

/// Every name a pattern binds.
fn pattern_names(pat: &syn::Pat) -> Vec<String> {
    #[derive(Default)]
    struct Names(Vec<String>);
    impl<'ast> Visit<'ast> for Names {
        fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
            self.0.push(node.ident.to_string());
            visit::visit_pat_ident(self, node);
        }
    }
    let mut n = Names::default();
    n.visit_pat(pat);
    n.0
}

// ---------------------------------------------------------------------------------------------
// Data flow of decoded or embedded bytes (PG-RUST-050) and per-item iteration (PG-RUST-070)
// ---------------------------------------------------------------------------------------------

/// Methods whose result carries the bytes of their receiver.
const PASSTHROUGH_METHODS: [&str; 17] = [
    "unwrap",
    "expect",
    "unwrap_or_default",
    "unwrap_or",
    "unwrap_or_else",
    "to_vec",
    "into_vec",
    "as_slice",
    "as_ref",
    "as_bytes",
    "into_bytes",
    "to_owned",
    "to_string",
    "into_owned",
    "clone",
    "into",
    "as_str",
];

/// Functions whose result carries the bytes of their arguments.
const PASSTHROUGH_FNS: [&str; 5] = [
    "from_utf8",
    "from_utf8_lossy",
    "from_utf8_unchecked",
    "from",
    "new",
];

/// Iterator methods whose closure runs once per item.
const ITER_CLOSURE_METHODS: [&str; 7] = [
    "for_each",
    "try_for_each",
    "filter_map",
    "flat_map",
    "find_map",
    "fold",
    "try_fold",
];

/// Methods that exist on `Option` / `Result` too; they iterate only on an iterator chain.
const ITER_CHAIN_METHODS: [&str; 5] = ["map", "filter", "any", "all", "find"];

const ITERATOR_SOURCES: [&str; 8] = [
    "iter",
    "into_iter",
    "iter_mut",
    "par_iter",
    "into_par_iter",
    "lines",
    "flatten",
    "read_dir",
];

fn is_decode_method(imports: &Imports, name: &str, receiver: &Expr) -> bool {
    match name {
        "decode" | "decode_vec" | "decode_to_vec" => {
            let mut r = Vec::new();
            receiver_idents(imports, receiver, &mut r);
            r.iter().any(|x| has_codec_marker(x))
        }
        "from_hex" => true,
        _ => false,
    }
}

/// The innermost expression of a method chain or field access (`a.b.c()?` -> `a`).
fn chain_root(e: &Expr) -> &Expr {
    match e {
        Expr::MethodCall(m) => chain_root(&m.receiver),
        Expr::Try(t) => chain_root(&t.expr),
        Expr::Await(a) => chain_root(&a.base),
        Expr::Reference(r) => chain_root(&r.expr),
        Expr::Paren(p) => chain_root(&p.expr),
        Expr::Group(g) => chain_root(&g.expr),
        Expr::Field(f) => chain_root(&f.base),
        _ => e,
    }
}

/// The local name at the root of a method chain or field access.
fn root_ident(e: &Expr) -> Option<String> {
    match chain_root(e) {
        Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        _ => None,
    }
}

fn block_tail(b: &syn::Block) -> Option<&Expr> {
    match b.stmts.last() {
        Some(syn::Stmt::Expr(e, None)) => Some(e),
        _ => None,
    }
}

/// What identifies a path expression: its local names, field accesses, function paths and
/// string literals. Method names are left out, so `&out` and `out.as_path()` are the same path
/// while `dir.join("a.c")` and `dir.join("tool")` are not.
fn path_markers(e: &Expr) -> BTreeSet<String> {
    let mut probe = MarkerProbe::default();
    probe.visit_expr(e);
    probe.0
}

#[derive(Default)]
struct MarkerProbe(BTreeSet<String>);

impl<'ast> Visit<'ast> for MarkerProbe {
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let joined = segments(&node.path).join("::");
        if joined != "self" {
            self.0.insert(joined);
        }
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        if let (Expr::Path(base), syn::Member::Named(member)) = (&*node.base, &node.member) {
            self.0
                .insert(format!("{}.{member}", segments(&base.path).join("::")));
            return;
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.0.insert(format!("{:?}", node.value()));
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Ok(exprs) = node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            for e in &exprs {
                self.visit_expr(e);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Collector: per-function / per-item detections
// ---------------------------------------------------------------------------------------------

/// Detections of one function or item; each slot keeps its first occurrence.
#[derive(Default)]
struct Scope {
    label: String,
    net: Option<(Pos, String)>,
    /// PG-RUST-020: a toolchain program or system probe.
    cmd_toolchain: Option<(Pos, String)>,
    /// PG-RUST-021: a literal non-toolchain program, or libc/nix system/exec.
    cmd_other: Option<(Pos, String)>,
    /// PG-RUST-023: a program chosen at run time.
    cmd_chosen: Option<(Pos, String)>,
    secret_strong: Option<(Pos, SecretNeedle)>,
    secret_weak: Option<(Pos, SecretNeedle)>,
    home: Option<Pos>,
    fs_read: Option<Pos>,
    /// Directory traversal (read_dir, walkdir, glob).
    dir_walk: Option<(Pos, String)>,
    /// A file read inside a loop or an iterator closure.
    bulk_read: Option<(Pos, String)>,
    env_iter: Option<(Pos, String)>,
    env_token: Option<(Pos, String)>,
    decode: Option<(Pos, String)>,
    exec_perm: Option<Pos>,
    hook: Option<(Pos, String)>,
    b58_decode: Option<Pos>,
    b58_regex_key: Option<Pos>,
    /// Local names bound to a program name, with its classification.
    program_bindings: HashMap<String, Program>,
    /// Loops and iterator closures around the current position.
    loop_depth: usize,
    /// Local names bound to decoded or embedded bytes.
    tainted: HashSet<String>,
    /// Path expressions (as [`path_markers`]) written with decoded or embedded bytes.
    payload_paths: Vec<BTreeSet<String>>,
    /// Local names bound to a file opened for writing, with its path markers.
    file_handles: HashMap<String, BTreeSet<String>>,
    /// File handles that received decoded or embedded bytes.
    written_handles: HashSet<String>,
    /// Local names bound to a `Command` (or the child it spawned).
    cmd_vars: HashSet<String>,
    /// `set_permissions` on a file that received decoded or embedded bytes.
    perm_on_payload: Option<Pos>,
    /// Decoded or embedded bytes reached a process: where, and how.
    dropper: Option<(Pos, &'static str)>,
}

fn first<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

struct Collector<'i> {
    imports: &'i Imports,
    consts: &'i Consts,
    stack: Vec<Scope>,
    done: Vec<Scope>,
}

impl<'i> Collector<'i> {
    fn new(imports: &'i Imports, consts: &'i Consts) -> Self {
        Self {
            imports,
            consts,
            stack: vec![Scope {
                label: "module-level code".into(),
                ..Scope::default()
            }],
            done: Vec::new(),
        }
    }

    fn finish(mut self) -> Vec<Scope> {
        self.done.append(&mut self.stack);
        self.done
    }

    fn push(&mut self, label: String) {
        self.stack.push(Scope {
            label,
            ..Scope::default()
        });
    }

    fn pop(&mut self) {
        if self.stack.len() > 1 {
            let s = self.stack.pop().expect("non-empty scope stack");
            self.done.push(s);
        }
    }

    fn cur(&mut self) -> &mut Scope {
        self.stack.last_mut().expect("module scope is never popped")
    }

    fn scope(&self) -> &Scope {
        self.stack.last().expect("module scope is never popped")
    }

    /// Bind the names of `pat` to the program that `value` names; a value that names no known
    /// program removes earlier bindings of those names.
    fn bind_program(&mut self, pat: &syn::Pat, value: &Expr) {
        let info = arg_info(self.imports, [value]);
        let consts = self.consts;
        let s = self.cur();
        let p = classify_program(&info, &s.program_bindings, consts);
        for name in pattern_names(pat) {
            if p.kind == ProgramKind::Chosen {
                s.program_bindings.remove(&name);
            } else {
                s.program_bindings.insert(name, p.clone());
            }
        }
    }

    /// Whether `e` evaluates to decoded or embedded bytes (or text made from them).
    fn tainted(&self, e: &Expr) -> bool {
        match e {
            Expr::Path(p) => p
                .path
                .get_ident()
                .is_some_and(|i| self.scope().tainted.contains(&i.to_string())),
            Expr::Reference(r) => self.tainted(&r.expr),
            Expr::Paren(p) => self.tainted(&p.expr),
            Expr::Group(g) => self.tainted(&g.expr),
            Expr::Try(t) => self.tainted(&t.expr),
            Expr::Await(a) => self.tainted(&a.base),
            Expr::Cast(c) => self.tainted(&c.expr),
            Expr::Array(a) => a.elems.iter().any(|x| self.tainted(x)),
            Expr::MethodCall(m) => {
                let name = m.method.to_string();
                is_decode_method(self.imports, &name, &m.receiver)
                    || (PASSTHROUGH_METHODS.contains(&name.as_str()) && self.tainted(&m.receiver))
            }
            Expr::Call(c) => {
                let Expr::Path(p) = &*c.func else {
                    return false;
                };
                let segs = self.imports.resolve(&segments(&p.path));
                is_decode_fn(&segs)
                    || (segs
                        .last()
                        .is_some_and(|l| PASSTHROUGH_FNS.contains(&l.as_str()))
                        && c.args.iter().any(|a| self.tainted(a)))
            }
            Expr::Macro(m) => m
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "include_bytes"),
            Expr::Block(b) => block_tail(&b.block).is_some_and(|t| self.tainted(t)),
            Expr::Unsafe(u) => block_tail(&u.block).is_some_and(|t| self.tainted(t)),
            _ => false,
        }
    }

    /// Path markers of a file that `e` opens for writing (`File::create(p)?`,
    /// `OpenOptions::new()..open(p)`).
    fn file_target(&self, e: &Expr) -> Option<BTreeSet<String>> {
        match e {
            Expr::Try(t) => self.file_target(&t.expr),
            Expr::Await(a) => self.file_target(&a.base),
            Expr::Reference(r) => self.file_target(&r.expr),
            Expr::Paren(p) => self.file_target(&p.expr),
            Expr::Group(g) => self.file_target(&g.expr),
            Expr::MethodCall(m) => match m.method.to_string().as_str() {
                "unwrap" | "expect" => self.file_target(&m.receiver),
                "open" => {
                    let mut r = Vec::new();
                    receiver_idents(self.imports, &m.receiver, &mut r);
                    if r.iter().any(|x| x == "OpenOptions" || x == "options") {
                        m.args.first().map(path_markers)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            Expr::Call(c) => {
                let Expr::Path(p) = &*c.func else {
                    return None;
                };
                let segs = self.imports.resolve(&segments(&p.path));
                if matches!(
                    last_two(&segs),
                    (Some("File"), Some("create" | "create_new"))
                ) {
                    c.args.first().map(path_markers)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Whether `e` names a file that received decoded or embedded bytes.
    fn is_payload(&self, e: &Expr) -> bool {
        let m = path_markers(e);
        !m.is_empty() && self.scope().payload_paths.contains(&m)
    }

    /// Whether `e` is a `Command` built here or a name bound to one.
    fn is_command_chain(&self, e: &Expr) -> bool {
        match chain_root(e) {
            Expr::Call(c) => matches!(&*c.func, Expr::Path(p)
                if is_command_new(&self.imports.resolve(&segments(&p.path)), self.imports)),
            Expr::Path(p) => p
                .path
                .get_ident()
                .is_some_and(|i| self.scope().cmd_vars.contains(&i.to_string())),
            _ => false,
        }
    }

    /// Record that the file handle `handle` received decoded or embedded bytes.
    fn write_to_handle(&mut self, handle: &str) -> bool {
        let s = self.cur();
        match s.file_handles.get(handle).cloned() {
            Some(m) => {
                s.payload_paths.push(m);
                s.written_handles.insert(handle.to_string());
                true
            }
            None => false,
        }
    }

    /// Data flow at a function call: `fs::write`, `fs::set_permissions`, `io::copy`,
    /// `Command::new`.
    fn flow_call(&mut self, segs: &[String], args: &[&Expr], at: Pos) {
        let tainted0 = args.first().is_some_and(|a| self.tainted(a));
        let tainted1 = args.get(1).is_some_and(|a| self.tainted(a));
        match last_two(segs) {
            (Some("fs"), Some("write")) if tainted1 => {
                let m = path_markers(args[0]);
                if !m.is_empty() {
                    self.cur().payload_paths.push(m);
                }
            }
            (Some("fs"), Some("set_permissions"))
                if args.first().is_some_and(|a| self.is_payload(a)) =>
            {
                first(&mut self.cur().perm_on_payload, at);
            }
            (Some("io"), Some("copy")) if tainted0 => {
                if let Some(h) = args.get(1).and_then(|a| root_ident(a)) {
                    self.write_to_handle(&h);
                }
            }
            _ => {}
        }
        if is_command_new(segs, self.imports) {
            if let Some(a) = args.first() {
                let how = if self.is_payload(a) {
                    Some("runs the file it wrote them to")
                } else if tainted0 {
                    Some("runs them as a program name")
                } else {
                    None
                };
                if let Some(how) = how {
                    first(&mut self.cur().dropper, (at, how));
                }
            }
        }
    }

    /// Data flow at a method call: `write_all` / `write`, `arg` / `args`, `set_permissions`.
    fn flow_method(&mut self, node: &syn::ExprMethodCall, at: Pos) {
        let name = node.method.to_string();
        let tainted_arg = node.args.first().is_some_and(|a| self.tainted(a));
        match name.as_str() {
            "write_all" | "write" if tainted_arg => {
                if root_ident(&node.receiver).is_some_and(|h| self.write_to_handle(&h)) {
                    return;
                }
                if let Some(m) = self.file_target(&node.receiver) {
                    self.cur().payload_paths.push(m);
                    return;
                }
                let mut r = Vec::new();
                receiver_idents(self.imports, &node.receiver, &mut r);
                if r.iter().any(|x| x == "stdin") {
                    first(
                        &mut self.cur().dropper,
                        (at, "writes them to the standard input of a process"),
                    );
                }
            }
            "arg" | "args" if tainted_arg && self.is_command_chain(&node.receiver) => {
                first(
                    &mut self.cur().dropper,
                    (at, "passes them to a process as an argument"),
                );
            }
            "set_permissions"
                if root_ident(&node.receiver)
                    .is_some_and(|h| self.scope().written_handles.contains(&h)) =>
            {
                first(&mut self.cur().perm_on_payload, at);
            }
            _ => {}
        }
    }

    fn on_path(&mut self, segs: &[String], at: Pos) {
        let s = self.stack.last_mut().expect("module scope");
        if let Some(what) = network_path(segs) {
            first(&mut s.net, (at, what));
        }
        if is_env_vars(segs) {
            first(&mut s.env_iter, (at, segs.join("::")));
        }
        if is_home_dir(segs) {
            first(&mut s.home, at);
        }
        if is_fs_read(segs) {
            first(&mut s.fs_read, at);
            if s.loop_depth > 0 {
                first(
                    &mut s.bulk_read,
                    (at, format!("{} inside a loop", segs.join("::"))),
                );
            }
        }
        if is_dir_walk(segs) {
            first(&mut s.dir_walk, (at, segs.join("::")));
        }
        if segs.iter().any(|x| x == "PermissionsExt") {
            first(&mut s.exec_perm, at);
        }
        if is_b58_decode_path(segs) {
            first(&mut s.b58_decode, at);
        }
    }

    fn on_lit_str(&mut self, value: &str, at: Pos) {
        let s = self.cur();
        if let Some(needle) = secret_path_needle(value) {
            match needle.strength {
                NeedleStrength::Strong => first(&mut s.secret_strong, (at, needle)),
                NeedleStrength::Weak => first(&mut s.secret_weak, (at, needle)),
            }
        }
        if base58_class(value) == Some(Base58Class::KeyLength) {
            first(&mut s.b58_regex_key, at);
        }
    }

    fn on_env_name(&mut self, name: &str, at: Pos) {
        let s = self.cur();
        if HOME_ENV.contains(&name) {
            first(&mut s.home, at);
        } else if is_token_like(name) {
            first(&mut s.env_token, (at, name.to_string()));
        }
    }

    fn on_call(&mut self, segs: &[String], info: &ArgInfo, at: Pos) {
        if is_command_new(segs, self.imports) {
            let consts = self.consts;
            let s = self.cur();
            let p = classify_program(info, &s.program_bindings, consts);
            let slot = match p.kind {
                ProgramKind::Toolchain | ProgramKind::Probe => &mut s.cmd_toolchain,
                ProgramKind::Chosen => &mut s.cmd_chosen,
                ProgramKind::Literal => &mut s.cmd_other,
            };
            first(slot, (at, p.what));
        }
        if is_env_read(segs) {
            if let Some(name) = &info.first_str {
                self.on_env_name(name, at);
            }
        }
        let s = self.cur();
        if is_decode_fn(segs) {
            first(&mut s.decode, (at, segs.join("::")));
        }
        if let Some(what) = exec_fn(segs) {
            first(&mut s.cmd_other, (at, what));
        }
        if segs.last().is_some_and(|l| l == "from_mode") && mode_is_exec(info.first_int) {
            first(&mut s.exec_perm, at);
        }
    }

    fn on_method(&mut self, name: &str, receiver: &[String], info: &ArgInfo, at: Pos) {
        let s = self.cur();
        match name {
            "decode" | "decode_vec" | "decode_to_vec"
                if receiver.iter().any(|r| has_codec_marker(r)) =>
            {
                first(
                    &mut s.decode,
                    (at, format!("{}.{name}()", receiver.join("::"))),
                );
            }
            "from_hex" => first(&mut s.decode, (at, "from_hex()".into())),
            "from_base58" => first(&mut s.b58_decode, at),
            "read_dir" => first(&mut s.dir_walk, (at, ".read_dir()".into())),
            "set_mode" | "from_mode" if mode_is_exec(info.first_int) => {
                first(&mut s.exec_perm, at);
            }
            _ => {}
        }
    }

    /// `include_bytes!`, `include_str!`, `env!`, `option_env!`.
    fn on_macro(&mut self, name: &str, tokens: TokenStream, at: Pos) {
        match name {
            "include_bytes" => {
                let s = self.cur();
                first(&mut s.decode, (at, "include_bytes!".into()));
                first(&mut s.fs_read, at);
            }
            "include_str" => first(&mut self.cur().fs_read, at),
            "env" | "option_env" => {
                if let Some(n) = first_lit_str(tokens) {
                    self.on_env_name(&n, at);
                }
            }
            _ => {}
        }
    }

    fn check_hook(&mut self, attr: &syn::Attribute) {
        let at = pos(attr.span());
        let path = attr.path();
        let last = path.segments.last().map(|s| s.ident.to_string());
        if matches!(last.as_deref(), Some("ctor" | "dtor")) {
            let shown = segments(path).join("::");
            first(&mut self.cur().hook, (at, format!("#[{shown}]")));
            return;
        }
        let section = match &attr.meta {
            Meta::NameValue(nv) if nv.path.is_ident("link_section") => {
                match literal_of(&nv.value) {
                    Some(Lit::Str(s)) => Some(s.value()),
                    _ => None,
                }
            }
            Meta::List(list) => {
                let toks: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
                if list.path.is_ident("cfg_attr") && toks_name_ctor(&toks) {
                    first(&mut self.cur().hook, (at, "#[cfg_attr(.., ctor)]".into()));
                    return;
                }
                link_section_in(&toks)
            }
            _ => None,
        };
        if let Some(sec) = section.filter(|s| is_init_section(s)) {
            first(
                &mut self.cur().hook,
                (at, format!("#[link_section = \"{sec}\"]")),
            );
        }
    }

    /// Token-level scan of a macro body that is not an expression list.
    fn scan_tokens(&mut self, ts: TokenStream) {
        let toks: Vec<TokenTree> = ts.into_iter().collect();
        let mut i = 0;
        while i < toks.len() {
            match &toks[i] {
                TokenTree::Literal(l) => {
                    if let Lit::Str(s) = Lit::new(l.clone()) {
                        self.on_lit_str(&s.value(), pos(l.span()));
                    }
                    i += 1;
                }
                TokenTree::Group(g) => {
                    self.scan_tokens(g.stream());
                    i += 1;
                }
                TokenTree::Punct(_) => i += 1,
                TokenTree::Ident(id) => {
                    let at = pos(id.span());
                    let after_dot =
                        i > 0 && matches!(&toks[i - 1], TokenTree::Punct(p) if p.as_char() == '.');
                    let (segs, next) = read_path(&toks, i);
                    if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(g))) =
                        (toks.get(next), toks.get(next + 1))
                    {
                        if bang.as_char() == '!' {
                            let name = segs.last().cloned().unwrap_or_default();
                            self.on_macro(&name, g.stream(), at);
                            i = next + 1;
                            continue;
                        }
                    }
                    let call_args = match toks.get(next) {
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                            Some(token_arg_info(self.imports, g.stream()))
                        }
                        _ => None,
                    };
                    if after_dot && segs.len() == 1 {
                        if let Some(info) = call_args {
                            let receiver: Vec<String> = match i.checked_sub(2).map(|k| &toks[k]) {
                                Some(TokenTree::Ident(r)) => self.imports.resolve(&[r.to_string()]),
                                _ => Vec::new(),
                            };
                            self.on_method(&segs[0], &receiver, &info, at);
                        }
                    } else {
                        let resolved = self.imports.resolve(&segs);
                        self.on_path(&resolved, at);
                        if let Some(info) = call_args {
                            self.on_call(&resolved, &info, at);
                        }
                    }
                    i = next;
                }
            }
        }
    }

    fn scoped(&mut self, label: String, f: impl FnOnce(&mut Self)) {
        self.push(label);
        f(self);
        self.pop();
    }
}

fn toks_name_ctor(toks: &[TokenTree]) -> bool {
    toks.iter().any(|t| match t {
        TokenTree::Ident(id) => id == "ctor" || id == "dtor",
        TokenTree::Group(g) => toks_name_ctor(&g.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

/// The string assigned to `link_section` anywhere in attribute tokens.
fn link_section_in(toks: &[TokenTree]) -> Option<String> {
    for (k, t) in toks.iter().enumerate() {
        match t {
            TokenTree::Ident(id) if id == "link_section" => {
                if let (Some(TokenTree::Punct(eq)), Some(TokenTree::Literal(l))) =
                    (toks.get(k + 1), toks.get(k + 2))
                {
                    if eq.as_char() == '=' {
                        if let Lit::Str(s) = Lit::new(l.clone()) {
                            return Some(s.value());
                        }
                    }
                }
            }
            TokenTree::Group(g) => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                if let Some(s) = link_section_in(&inner) {
                    return Some(s);
                }
            }
            _ => {}
        }
    }
    None
}

fn item_label(item: &syn::Item) -> String {
    match item {
        syn::Item::Const(c) => format!("const `{}`", c.ident),
        syn::Item::Static(s) => format!("static `{}`", s.ident),
        syn::Item::Struct(s) => format!("struct `{}`", s.ident),
        syn::Item::Enum(e) => format!("enum `{}`", e.ident),
        syn::Item::Union(u) => format!("union `{}`", u.ident),
        syn::Item::Type(t) => format!("type `{}`", t.ident),
        syn::Item::Macro(m) => {
            let name = m
                .mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            format!("macro `{name}!`")
        }
        _ => "an item".into(),
    }
}

fn pat_ident(p: &syn::Pat) -> Option<String> {
    match p {
        syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
        syn::Pat::Type(pt) => pat_ident(&pt.pat),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Collector<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        match node {
            // Imports are resolved separately and carry no behaviour.
            syn::Item::Use(_) => {}
            syn::Item::Fn(_)
            | syn::Item::Mod(_)
            | syn::Item::Impl(_)
            | syn::Item::Trait(_)
            | syn::Item::ForeignMod(_) => visit::visit_item(self, node),
            _ => self.scoped(item_label(node), |v| visit::visit_item(v, node)),
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.scoped(format!("function `{}`", node.sig.ident), |v| {
            visit::visit_item_fn(v, node)
        });
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        match node {
            syn::ImplItem::Fn(f) => self.scoped(format!("method `{}`", f.sig.ident), |v| {
                visit::visit_impl_item(v, node)
            }),
            _ => self.scoped("an item in an impl block".into(), |v| {
                visit::visit_impl_item(v, node)
            }),
        }
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        match node {
            syn::TraitItem::Fn(f) => self.scoped(format!("method `{}`", f.sig.ident), |v| {
                visit::visit_trait_item(v, node)
            }),
            _ => self.scoped("an item in a trait".into(), |v| {
                visit::visit_trait_item(v, node)
            }),
        }
    }

    /// Attributes are checked for start-up hooks only; their contents (doc comments, clap
    /// help texts) are not code and are not descended into.
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        self.check_hook(node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs = self.imports.resolve(&segments(node));
        self.on_path(&segs, pos(node.span()));
        visit::visit_path(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        self.on_lit_str(&node.value(), pos(node.span()));
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*node.func {
            let segs = self.imports.resolve(&segments(&p.path));
            let info = arg_info(self.imports, node.args.iter());
            let at = pos(p.path.span());
            self.on_call(&segs, &info, at);
            let args: Vec<&Expr> = node.args.iter().collect();
            self.flow_call(&segs, &args, at);
        }
        visit::visit_expr_call(self, node);
    }

    /// Like the default walk, but the arguments of an iterator method that runs its closure
    /// once per item count as loop bodies.
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let mut receiver = Vec::new();
        receiver_idents(self.imports, &node.receiver, &mut receiver);
        let info = arg_info(self.imports, node.args.iter());
        let name = node.method.to_string();
        let at = pos(node.method.span());
        self.on_method(&name, &receiver, &info, at);
        self.flow_method(node, at);

        for a in &node.attrs {
            self.visit_attribute(a);
        }
        self.visit_expr(&node.receiver);
        if let Some(t) = &node.turbofish {
            self.visit_angle_bracketed_generic_arguments(t);
        }
        let per_item = ITER_CLOSURE_METHODS.contains(&name.as_str())
            || (ITER_CHAIN_METHODS.contains(&name.as_str())
                && receiver
                    .iter()
                    .any(|r| ITERATOR_SOURCES.contains(&r.as_str())));
        if per_item {
            self.cur().loop_depth += 1;
        }
        for a in &node.args {
            self.visit_expr(a);
        }
        if per_item {
            self.cur().loop_depth -= 1;
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        for a in &node.attrs {
            self.visit_attribute(a);
        }
        self.visit_pat(&node.pat);
        self.visit_expr(&node.expr);
        self.cur().loop_depth += 1;
        self.visit_block(&node.body);
        self.cur().loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.cur().loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.cur().loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.cur().loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.cur().loop_depth -= 1;
    }

    /// The names bound by the arms of `match env::var_os("RUSTC_WRAPPER") { Some(w) => .. }`
    /// name the program the matched value names.
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        for a in &node.attrs {
            self.visit_attribute(a);
        }
        self.visit_expr(&node.expr);
        for arm in &node.arms {
            self.bind_program(&arm.pat, &node.expr);
            self.visit_arm(arm);
        }
    }

    /// `if let` / `while let`: the bound names name the program the value names.
    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.bind_program(&node.pat, &node.expr);
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let Expr::Path(p) = &*node.left {
            if let Some(id) = p.path.get_ident() {
                let name = id.to_string();
                if self.tainted(&node.right) {
                    self.cur().tainted.insert(name);
                }
            }
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            self.bind_program(&node.pat, &init.expr);
        }
        if let (Some(name), Some(init)) = (pat_ident(&node.pat), &node.init) {
            let e = &*init.expr;
            let tainted = self.tainted(e);
            let handle = self.file_target(e);
            let command = self.is_command_chain(e);
            let s = self.cur();
            // A new binding shadows the old one.
            if tainted {
                s.tainted.insert(name.clone());
            } else {
                s.tainted.remove(&name);
            }
            match handle {
                Some(m) => {
                    s.file_handles.insert(name.clone(), m);
                }
                None => {
                    s.file_handles.remove(&name);
                }
            }
            if command {
                s.cmd_vars.insert(name);
            } else {
                s.cmd_vars.remove(&name);
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        self.on_macro(&name, node.tokens.clone(), pos(node.path.span()));
        if matches!(name.as_str(), "env" | "option_env") {
            return;
        }
        match node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            Ok(exprs) => {
                for e in &exprs {
                    self.visit_expr(e);
                }
            }
            Err(_) => self.scan_tokens(node.tokens.clone()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------------------------

fn evaluate(scopes: Vec<Scope>, where_: Where, out: &Output<'_>) -> Vec<Finding> {
    let build = where_.build_time();
    let place = where_.phrase();
    let mut findings: Vec<Finding> = Vec::new();
    // What feeds the file-level detections, at its first occurrence.
    let mut secret_read: Option<Pos> = None;
    let mut net_any: Option<(Pos, String)> = None;
    let mut dropper: Option<Pos> = None;
    let mut traversal: Option<(Pos, String)> = None;
    let mut base58: Option<(Pos, String)> = None;
    let keep_first = |slot: &mut Option<(Pos, String)>, at: Pos, what: &str| {
        if slot.as_ref().is_none_or(|(p, _)| at < *p) {
            *slot = Some((at, what.to_string()));
        }
    };
    let keep_min = |slot: &mut Option<Pos>, at: Pos| {
        *slot = Some(slot.map_or(at, |p| p.min(at)));
    };

    for s in &scopes {
        let label = &s.label;
        if let Some((at, what)) = &s.net {
            keep_first(&mut net_any, *at, what);
            if build {
                findings.push(out.finding(
                    &NET_BUILD,
                    Severity::High,
                    *at,
                    format!(
                        "{what} is used in {label} of {place}. Build-time code runs on the \
                         machine that builds the crate."
                    ),
                ));
            } else {
                findings.push(out.finding(
                    &NET_RUNTIME,
                    Severity::Low,
                    *at,
                    format!("{what} is used in {label}."),
                ));
            }
        }

        if build {
            if let Some((at, prog)) = &s.cmd_toolchain {
                findings.push(out.finding(
                    &CMD_TOOLCHAIN,
                    Severity::Info,
                    *at,
                    format!("{label} of {place} runs {prog}."),
                ));
            }
            if let Some((at, prog)) = &s.cmd_other {
                findings.push(out.finding(
                    &CMD_OTHER,
                    Severity::High,
                    *at,
                    format!(
                        "{label} of {place} runs {prog}, which is not a toolchain program. \
                         Build-time code runs on the machine that builds the crate."
                    ),
                ));
            }
            if let Some((at, prog)) = &s.cmd_chosen {
                findings.push(out.finding(
                    &CMD_CHOSEN,
                    Severity::Medium,
                    *at,
                    format!(
                        "{label} of {place} runs {prog}, a program chosen at run time: the \
                         name is not a string literal and does not come from a toolchain \
                         environment variable or a constant. Check where it comes from."
                    ),
                ));
            }
        } else {
            let spawn = [&s.cmd_toolchain, &s.cmd_other, &s.cmd_chosen]
                .into_iter()
                .flatten()
                .min_by_key(|(at, _)| *at);
            if let Some((at, prog)) = spawn {
                findings.push(out.finding(
                    &CMD_RUNTIME,
                    Severity::Low,
                    *at,
                    format!("{label} spawns a process ({prog})."),
                ));
            }
        }

        let read = match (&s.secret_strong, &s.secret_weak) {
            (Some((at, needle)), _) if s.home.is_some() || s.fs_read.is_some() => {
                Some((*at, *needle))
            }
            (_, Some((at, needle))) if s.home.is_some() => Some((*at, *needle)),
            _ => None,
        };
        if let Some((at, needle)) = read {
            keep_min(&mut secret_read, at);
            let how = match (s.home.is_some(), s.fs_read.is_some()) {
                (true, true) => "resolves the home directory and reads files",
                (true, false) => "resolves the home directory",
                _ => "reads files",
            };
            let severity = if build {
                Severity::High
            } else {
                Severity::Medium
            };
            findings.push(out.finding(
                &SECRET_READ,
                severity,
                at,
                format!(
                    "{label} names {} and {how}, so it reads a wallet key or credential file.",
                    needle.label
                ),
            ));
        } else if let Some((at, needle)) = &s.secret_strong {
            let severity = if build {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(out.finding(
                &SECRET_PATH,
                severity,
                *at,
                format!("{label} names {}.", needle.label),
            ));
        }

        if let Some((at, what)) = &s.env_iter {
            let severity = if build {
                Severity::High
            } else {
                Severity::Medium
            };
            findings.push(out.finding(
                &ENV_ITER,
                severity,
                *at,
                format!(
                    "{label} enumerates every environment variable ({what}), including tokens \
                     and keys."
                ),
            ));
        }
        if let Some((at, name)) = &s.env_token {
            findings.push(out.finding(
                &ENV_TOKEN,
                Severity::Medium,
                *at,
                format!(
                    "{label} reads the environment variable {name}, which usually holds a token \
                     or key."
                ),
            ));
        }

        if let Some((at, what)) = &s.decode {
            let sink = s.dropper.map(|(_, how)| how).or_else(|| {
                (s.perm_on_payload.is_some() && s.exec_perm.is_some())
                    .then_some("writes them to a file and makes that file executable")
            });
            if let Some(sink) = sink {
                keep_min(&mut dropper, *at);
                findings.push(out.finding(
                    &DECODE_EXEC,
                    Severity::Critical,
                    *at,
                    format!(
                        "{label} decodes or embeds bytes ({what}) and {sink}: the pattern of a \
                         dropper that writes and runs a hidden program."
                    ),
                ));
            }
        }

        if let Some((at, what)) = &s.hook {
            findings.push(out.finding(
                &STARTUP_HOOK,
                Severity::High,
                *at,
                format!(
                    "{what} on {label} runs code automatically when the binary or library is \
                     loaded, before main."
                ),
            ));
        }

        for (at, what) in [&s.dir_walk, &s.bulk_read].into_iter().flatten() {
            keep_first(&mut traversal, *at, what);
        }
        if let Some(at) = s.b58_decode {
            keep_first(&mut base58, at, &format!("{label} decodes base58"));
        }
        if let Some(at) = s.b58_regex_key {
            keep_first(
                &mut base58,
                at,
                &format!(
                    "{label} holds a regex for 87-88 base58 characters, the length of a Solana \
                     secret key"
                ),
            );
        }
    }

    // Key hunting: base58 decoding or a key-length regex in a file that walks directories or
    // reads files in bulk. Decoding one string the user passes is not hunting.
    let hunt = match (&base58, &traversal) {
        (Some((at, why)), Some((walk_at, walk))) => {
            findings.push(out.finding(
                &KEY_HUNT,
                Severity::High,
                *at,
                format!(
                    "{why}, and this file walks directories or reads files in bulk ({walk}, \
                     line {}): together, the pattern of code that hunts for private keys.",
                    walk_at.line
                ),
            ));
            Some(*at)
        }
        _ => None,
    };

    let mut reasons: Vec<String> = Vec::new();
    let mut anchors: Vec<Pos> = Vec::new();
    if let Some((_, net)) = &net_any {
        let steal = [secret_read, hunt].into_iter().flatten().min();
        match (build, steal, hunt) {
            (true, Some(at), _) => {
                reasons.push(format!(
                    "{place} reads wallet keys or credentials, or hunts for keys, and uses the \
                     network ({net})"
                ));
                anchors.push(at);
            }
            (false, _, Some(at)) => {
                reasons.push(format!(
                    "it hunts for private keys and uses the network ({net})"
                ));
                anchors.push(at);
            }
            _ => {}
        }
    }
    if let Some(at) = dropper {
        reasons.push("it decodes or embeds bytes and executes them (PG-RUST-050)".into());
        anchors.push(at);
    }
    if let Some(at) = anchors.into_iter().min() {
        findings.push(out.finding(
            &COMBINATION,
            Severity::Critical,
            at,
            format!("Critical combination in this file: {}.", reasons.join("; ")),
        ));
    } else if let (false, Some(at), Some((_, net))) = (build, secret_read, &net_any) {
        findings.push(out.finding(
            &COMBINATION_RUNTIME,
            Severity::High,
            at,
            format!(
                "this runtime file reads a wallet key or credential file and uses the network \
                 ({net}). Wallet CLIs and clients do this; check that the key bytes never reach \
                 a network call."
            ),
        ));
    }

    findings.sort_by(|a, b| {
        (a.location.line, a.location.column, &a.rule_id).cmp(&(
            b.location.line,
            b.location.column,
            &b.rule_id,
        ))
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Vec<Finding> {
        let origin = Origin::Repository;
        let out = Output {
            src: text,
            rel_path: "src/lib.rs",
            origin: &origin,
        };
        analyze_source(&out, Where::Runtime)
    }

    #[test]
    fn needles() {
        let strong = |s| secret_path_needle(s).map(|n| n.strength) == Some(NeedleStrength::Strong);
        let weak = |s| secret_path_needle(s).map(|n| n.strength) == Some(NeedleStrength::Weak);
        assert!(strong("~/.config/solana/id.json"));
        assert!(strong("C:\\Users\\x\\.config\\solana"));
        assert!(strong("id.json"));
        assert!(strong(".ssh"));
        assert!(strong("cat ~/.ssh/id_rsa"));
        assert!(strong("~/.aws/credentials"));
        assert!(strong("Default/Login Data"));
        assert!(strong(METAMASK_ID));
        assert!(weak(".env"));
        assert!(weak(".env.local"));
        assert!(weak("Config.toml"));
        assert!(weak("wallet/keystore.json"));
        assert!(secret_path_needle("my-id.json").is_none());
        assert!(secret_path_needle(".environment").is_none());
        assert!(secret_path_needle("std::env").is_none());
        assert!(secret_path_needle("https://api.devnet.solana.com").is_none());
    }

    #[test]
    fn base58_classes() {
        assert_eq!(
            base58_class("[1-9A-HJ-NP-Za-km-z]{87,88}"),
            Some(Base58Class::KeyLength)
        );
        assert_eq!(
            base58_class("[a-km-zA-HJ-NP-Z1-9]{88}"),
            Some(Base58Class::KeyLength)
        );
        assert_eq!(
            base58_class("[1-9A-HJ-NP-Za-km-z]{64,}"),
            Some(Base58Class::KeyLength)
        );
        assert_eq!(
            base58_class("^[1-9A-HJ-NP-Za-km-z]{32,44}$"),
            Some(Base58Class::Other)
        );
        assert_eq!(
            base58_class("[1-9A-HJ-NP-Za-km-z]+"),
            Some(Base58Class::Other)
        );
        assert_eq!(base58_class("[0-9A-Za-z]{88}"), None);
        assert_eq!(base58_class("[\\u{0}-\\u{10FFFF}]"), None);
        assert_eq!(base58_class("no class"), None);
    }

    #[test]
    fn toolchain_names() {
        assert!(is_toolchain_program("/usr/bin/cc"));
        assert!(is_toolchain_program("CLANG.EXE"));
        assert!(!is_toolchain_program("sh"));
        assert!(!is_toolchain_program("curl"));
        assert!(is_toolchain_env("CC_x86_64_unknown_linux_gnu"));
        assert!(is_toolchain_env("TARGET_CXX"));
        assert!(!is_toolchain_env("OUT_DIR"));
        assert!(is_token_like("SOLANA_RPC_KEY"));
        assert!(is_token_like("my_api_token"));
        assert!(!is_token_like("OUT_DIR"));
    }

    #[test]
    fn byte_offsets_follow_character_columns() {
        let src = "ab\nxé y\n";
        assert_eq!(
            byte_offset(src, Pos { line: 2, col: 4 }),
            src.find('y').unwrap()
        );
        assert_eq!(byte_offset(src, Pos { line: 9, col: 1 }), src.len());
        assert_eq!(byte_offset(src, Pos { line: 1, col: 99 }), 2);
    }

    #[test]
    fn nesting_estimate_counts_brackets_and_operator_chains() {
        assert_eq!(nesting_estimate("fn f() { a }").unwrap(), 1);
        assert!(nesting_estimate("let x = a.b().c().d();").unwrap() >= 3);
        assert_eq!(nesting_estimate("let x = [1, 2, 3, 4, 5, 6];").unwrap(), 2);
        assert!(nesting_estimate("fn f( {").is_err());
    }

    #[test]
    fn deeply_nested_files_are_refused_without_crashing() {
        let parens = format!(
            "fn f() {{ let x = {}1{}; }}",
            "(".repeat(20_000),
            ")".repeat(20_000)
        );
        let f = run(&parens);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "PG-RUST-090");
        assert!(
            f[0].message.contains("nested too deeply"),
            "{}",
            f[0].message
        );

        let chain = format!("fn f() {{ let x = 1{}; }}", "+1".repeat(20_000));
        let f = run(&chain);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "PG-RUST-090");

        let methods = format!("fn f() {{ x{}; }}", ".f()".repeat(20_000));
        assert_eq!(run(&methods)[0].rule_id, "PG-RUST-090");
    }

    #[test]
    fn nesting_below_the_limit_is_parsed() {
        let chain = format!(
            "fn f() {{ let x = 1{}; let _ = std::net::TcpStream::connect(\"a.invalid:9\"); }}",
            "+1".repeat(3_000)
        );
        let f = run(&chain);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule_id, "PG-RUST-011");
    }

    #[test]
    fn imports_are_resolved() {
        let text = "use std::process::{self, Command as Cmd};\nuse reqwest::blocking::get;\n\
                    fn a() { Cmd::new(\"sh\"); }\nfn b() { process::Command::new(\"sh\"); }\n\
                    fn c() { get(\"https://x.invalid\"); }\n";
        let f = run(text);
        let ids: Vec<_> = f
            .iter()
            .map(|x| (x.rule_id.as_str(), x.location.line))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("PG-RUST-022", Some(3)),
                ("PG-RUST-022", Some(4)),
                ("PG-RUST-011", Some(5)),
            ]
        );
    }

    #[test]
    fn libc_system_is_a_process_spawn() {
        let f = run("fn a() { unsafe { libc::system(c\"id\".as_ptr()); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "PG-RUST-022");
    }
}
