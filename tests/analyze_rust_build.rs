//! Tests of the Rust source analyzer (`RustBuildAnalyzer`), driven through `analyze()` with a
//! hand-built `ScannedFile` / `ScanContext`. The fixtures under `tests/fixtures/rust_*` are inert
//! text that is never compiled.

use prebuild_guard::analyze::rust_build::{self, RustBuildAnalyzer};
use prebuild_guard::model::{
    Analyzer, FileKind, Finding, Origin, ScanContext, ScannedFile, Severity,
};
use prebuild_guard::rules::{RegexAnalyzer, RulePack};

fn fixture(rel: &str) -> String {
    let path = format!("{}/tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn ctx_with(proc_macro_dirs: &[&str]) -> ScanContext {
    ScanContext {
        root: ".".into(),
        origin: Origin::Repository,
        proc_macro_dirs: proc_macro_dirs.iter().map(|s| s.to_string()).collect(),
        lifecycle_script_targets: Vec::new(),
    }
}

fn run_text(rel_path: &str, kind: FileKind, text: &str, ctx: &ScanContext) -> Vec<Finding> {
    let file = ScannedFile {
        rel_path,
        kind,
        text: Some(text),
        bytes: text.as_bytes(),
    };
    let analyzer = RustBuildAnalyzer;
    assert!(
        analyzer.applies_to(&file, ctx),
        "analyzer must apply to {rel_path}"
    );
    analyzer.analyze(&file, ctx)
}

/// Analyze a fixture as `rel_path` with `kind` and no proc-macro dirs.
fn run(fixture_rel: &str, rel_path: &str, kind: FileKind) -> Vec<Finding> {
    run_text(rel_path, kind, &fixture(fixture_rel), &ctx_with(&[]))
}

fn with_id<'a>(findings: &'a [Finding], id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == id).collect()
}

fn ids(findings: &[Finding]) -> Vec<(String, Severity)> {
    findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.severity))
        .collect()
}

/// Exactly one finding with `id`; returns it.
fn one<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
    let hits = with_id(findings, id);
    assert_eq!(hits.len(), 1, "expected one {id}, got {:?}", ids(findings));
    hits[0]
}

#[test]
fn network_in_build_script_is_high_plus_critical_combination() {
    let f = run("rust_network_build/build.rs", "build.rs", FileKind::BuildRs);
    let net = one(&f, "PG-RUST-010");
    assert_eq!(net.severity, Severity::High);
    assert_eq!(net.location.path, "build.rs");
    assert_eq!(net.location.line, Some(6));
    assert_eq!(net.location.column, Some(18));
    assert!(net
        .snippet
        .as_deref()
        .unwrap()
        .contains("TcpStream::connect"));
    assert_eq!(net.origin, Origin::Repository);
    let combo = one(&f, "PG-RUST-100");
    assert_eq!(combo.severity, Severity::Critical);
    assert!(with_id(&f, "PG-RUST-011").is_empty());
}

#[test]
fn network_in_runtime_code_is_low_once_per_function() {
    let f = run(
        "rust_network_runtime/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let net = one(&f, "PG-RUST-011");
    assert_eq!(net.severity, Severity::Low);
    assert_eq!(net.location.line, Some(3));
    assert!(with_id(&f, "PG-RUST-100").is_empty(), "{:?}", ids(&f));
    assert!(with_id(&f, "PG-RUST-010").is_empty());
}

#[test]
fn proc_macro_crate_code_is_build_time() {
    let text = fixture("rust_network_runtime/src/lib.rs");
    let ctx = ctx_with(&["macros"]);
    let f = run_text("macros/src/lib.rs", FileKind::RustSource, &text, &ctx);
    assert_eq!(one(&f, "PG-RUST-010").severity, Severity::High);
    assert_eq!(one(&f, "PG-RUST-100").severity, Severity::Critical);

    // A proc-macro crate at the scan root.
    let root_ctx = ctx_with(&[""]);
    let f = run_text("src/lib.rs", FileKind::RustSource, &text, &root_ctx);
    assert_eq!(one(&f, "PG-RUST-010").severity, Severity::High);

    // Its tests do not run inside the compiler, and other crates are not affected.
    let f = run_text("macros/tests/t.rs", FileKind::RustSource, &text, &ctx);
    assert_eq!(one(&f, "PG-RUST-011").severity, Severity::Low);
    let f = run_text("macros-extra/src/lib.rs", FileKind::RustSource, &text, &ctx);
    assert_eq!(one(&f, "PG-RUST-011").severity, Severity::Low);
}

#[test]
fn benign_build_script_gives_only_info() {
    let f = run("rust_build_benign/build.rs", "build.rs", FileKind::BuildRs);
    assert!(!f.is_empty(), "the toolchain calls are reported as Info");
    for finding in &f {
        assert_eq!(finding.severity, Severity::Info, "{:?}", ids(&f));
    }
    // rustc (through env RUSTC) and git are two calls in one function: one finding.
    let info = one(&f, "PG-RUST-020");
    assert_eq!(info.location.line, Some(9));
}

#[test]
fn shell_in_build_script_is_high_plus_critical() {
    let f = run(
        "rust_command_shell_build/build.rs",
        "build.rs",
        FileKind::BuildRs,
    );
    let cmd = one(&f, "PG-RUST-021");
    assert_eq!(cmd.severity, Severity::High);
    assert_eq!(cmd.location.line, Some(5));
    assert!(cmd.message.contains("sh"), "{}", cmd.message);
    assert_eq!(one(&f, "PG-RUST-100").severity, Severity::Critical);
    assert!(with_id(&f, "PG-RUST-020").is_empty());
}

#[test]
fn process_spawn_in_runtime_code_is_medium() {
    let f = run(
        "rust_command_runtime/src/main.rs",
        "src/main.rs",
        FileKind::RustSource,
    );
    assert_eq!(one(&f, "PG-RUST-022").severity, Severity::Medium);
    assert!(with_id(&f, "PG-RUST-100").is_empty());
    assert_eq!(f.len(), 1, "{:?}", ids(&f));
}

#[test]
fn clap_command_is_not_a_process() {
    let f = run(
        "rust_clap_command/src/main.rs",
        "src/main.rs",
        FileKind::RustSource,
    );
    assert!(f.is_empty(), "{:?}", ids(&f));
    let f = run(
        "rust_clap_command/src/main.rs",
        "build.rs",
        FileKind::BuildRs,
    );
    assert!(f.is_empty(), "{:?}", ids(&f));
}

#[test]
fn wallet_read_from_home_dir_is_high() {
    let f = run(
        "rust_secret_read/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let read = one(&f, "PG-RUST-031");
    assert_eq!(read.severity, Severity::High);
    assert_eq!(read.location.line, Some(4));
    assert!(read.message.contains(".config/solana"), "{}", read.message);
    assert!(
        with_id(&f, "PG-RUST-030").is_empty(),
        "031 replaces 030 in the same function"
    );
    assert!(
        with_id(&f, "PG-RUST-100").is_empty(),
        "no network in this file"
    );
}

#[test]
fn secret_path_literal_alone_is_low_at_runtime_and_medium_at_build_time() {
    let f = run(
        "rust_secret_literal/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let lit = one(&f, "PG-RUST-030");
    assert_eq!(lit.severity, Severity::Low);
    assert_eq!(lit.location.line, Some(2));
    let f = run(
        "rust_secret_literal/src/lib.rs",
        "build.rs",
        FileKind::BuildRs,
    );
    assert_eq!(one(&f, "PG-RUST-030").severity, Severity::Medium);
}

#[test]
fn env_harvesting_is_high_at_build_time_and_medium_at_runtime() {
    let f = run("rust_env_harvest/build.rs", "build.rs", FileKind::BuildRs);
    let env = one(&f, "PG-RUST-040");
    assert_eq!(env.severity, Severity::High);
    assert_eq!(env.location.line, Some(4));
    let f = run(
        "rust_env_harvest/build.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    assert_eq!(one(&f, "PG-RUST-040").severity, Severity::Medium);
}

#[test]
fn token_like_env_reads_are_medium_per_function() {
    let f = run(
        "rust_env_token/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let tokens = with_id(&f, "PG-RUST-041");
    assert_eq!(tokens.len(), 2, "{:?}", ids(&f));
    assert!(tokens.iter().all(|t| t.severity == Severity::Medium));
    assert_eq!(tokens[0].location.line, Some(5));
    assert!(tokens[0].message.contains("CARGO_REGISTRY_TOKEN"));
    assert_eq!(tokens[1].location.line, Some(9));
    assert!(tokens[1].message.contains("SOLANA_PRIVATE_KEY"));
    assert_eq!(f.len(), 2, "OUT_DIR is not token-like: {:?}", ids(&f));
}

#[test]
fn decode_then_execute_is_critical() {
    let f = run("rust_decode_exec/build.rs", "build.rs", FileKind::BuildRs);
    let dropper = one(&f, "PG-RUST-050");
    assert_eq!(dropper.severity, Severity::Critical);
    assert_eq!(dropper.location.line, Some(10), "the .decode(...) call");
    // The program it runs is computed, so it is not a known toolchain program.
    assert_eq!(one(&f, "PG-RUST-021").severity, Severity::High);
    assert_eq!(one(&f, "PG-RUST-100").severity, Severity::Critical);
}

#[test]
fn embedded_bytes_made_executable_at_runtime_are_critical() {
    let text = r#"
use std::os::unix::fs::PermissionsExt;
pub fn drop_payload() {
    let bytes = include_bytes!("payload.bin");
    std::fs::write("/nonexistent/fixture", bytes).ok();
    let perms = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions("/nonexistent/fixture", perms).ok();
}
pub fn just_assets() -> &'static [u8] {
    include_bytes!("logo.png")
}
pub fn plain_decode(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_default()
}
"#;
    let f = run_text("src/lib.rs", FileKind::RustSource, text, &ctx_with(&[]));
    let dropper = one(&f, "PG-RUST-050");
    assert_eq!(dropper.severity, Severity::Critical);
    assert_eq!(dropper.location.line, Some(4));
    assert_eq!(f.len(), 1, "{:?}", ids(&f));
}

#[test]
fn startup_hooks_are_high_per_item() {
    let f = run("rust_ctor/src/lib.rs", "src/lib.rs", FileKind::RustSource);
    let hooks = with_id(&f, "PG-RUST-060");
    assert_eq!(hooks.len(), 2, "{:?}", ids(&f));
    assert!(hooks.iter().all(|h| h.severity == Severity::High));
    assert_eq!(hooks[0].location.line, Some(2));
    assert_eq!(hooks[1].location.line, Some(8));
    assert!(hooks[1].message.contains(".init_array"));
    assert_eq!(f.len(), 2, "{:?}", ids(&f));
}

#[test]
fn startup_hook_variants() {
    let text = r#"
#[ctor]
fn a() {}
#[dtor::dtor]
fn b() {}
#[cfg_attr(target_os = "windows", link_section = ".CRT$XCU")]
static C: extern "C" fn() = c;
#[link_section = "__DATA,__mod_init_func"]
static D: extern "C" fn() = c;
#[link_section = ".rodata.custom"]
static E: u8 = 0;
extern "C" fn c() {}
"#;
    let f = run_text("src/lib.rs", FileKind::RustSource, text, &ctx_with(&[]));
    let lines: Vec<_> = with_id(&f, "PG-RUST-060")
        .iter()
        .map(|h| h.location.line.unwrap())
        .collect();
    assert_eq!(lines, vec![2, 4, 6, 8], "{:?}", ids(&f));
}

#[test]
fn key_hunting_is_high() {
    let f = run(
        "rust_key_hunt/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let hunts = with_id(&f, "PG-RUST-070");
    assert_eq!(
        hunts.len(),
        2,
        "bs58 on file contents + key-length regex: {:?}",
        ids(&f)
    );
    assert!(hunts.iter().all(|h| h.severity == Severity::High));
    assert_eq!(hunts[1].location.line, Some(21));
    // An address-length regex alone is not key hunting.
    assert!(hunts.iter().all(|h| h.location.line != Some(25)));
}

#[test]
fn secret_read_plus_network_in_one_file_is_critical() {
    let f = run(
        "rust_exfil_combo/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    assert_eq!(one(&f, "PG-RUST-031").severity, Severity::High);
    assert_eq!(one(&f, "PG-RUST-011").severity, Severity::Low);
    let combo = one(&f, "PG-RUST-100");
    assert_eq!(combo.severity, Severity::Critical);
    assert_eq!(combo.location.line, Some(6));
    assert!(combo.message.contains("network"), "{}", combo.message);
}

#[test]
fn key_hunting_plus_network_is_critical() {
    let mut text = fixture("rust_key_hunt/src/lib.rs");
    text.push_str(
        "\npub fn send() { let _ = ureq::post(\"https://x.example.invalid\").send(\"f\"); }\n",
    );
    let f = run_text("src/lib.rs", FileKind::RustSource, &text, &ctx_with(&[]));
    assert_eq!(one(&f, "PG-RUST-100").severity, Severity::Critical);
}

#[test]
fn unparsable_file_gives_one_info_finding() {
    let f = run(
        "rust_unparsable/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let parse = one(&f, "PG-RUST-090");
    assert_eq!(parse.severity, Severity::Info);
    assert_eq!(f.len(), 1);
    assert!(
        parse.message.contains("could not be parsed"),
        "{}",
        parse.message
    );
    assert!(parse.location.line.is_some());
}

#[test]
fn macro_bodies_are_analyzed() {
    let f = run(
        "rust_macro_body/src/lib.rs",
        "src/lib.rs",
        FileKind::RustSource,
    );
    let net = one(&f, "PG-RUST-011");
    assert_eq!(net.location.line, Some(3));
    let token = one(&f, "PG-RUST-041");
    assert_eq!(token.location.line, Some(7));
    assert!(token.message.contains("GITHUB_TOKEN"));
}

#[test]
fn benign_solana_client_has_no_high_finding() {
    let text = fixture("rust_solana_client/src/main.rs");
    let ctx = ctx_with(&[]);
    let file = ScannedFile {
        rel_path: "src/main.rs",
        kind: FileKind::RustSource,
        text: Some(&text),
        bytes: text.as_bytes(),
    };
    let solana_pack =
        std::fs::read_to_string(format!("{}/rules/solana.toml", env!("CARGO_MANIFEST_DIR")))
            .unwrap();
    let regex = RegexAnalyzer::new(RulePack::from_toml_str(&solana_pack).unwrap());
    let mut all = RustBuildAnalyzer.analyze(&file, &ctx);
    all.extend(regex.analyze(&file, &ctx));
    assert!(
        all.iter().all(|f| f.severity < Severity::High),
        "{:?}",
        ids(&all)
    );
    // The keypair API is reported as information only.
    assert!(all
        .iter()
        .any(|f| f.rule_id == "PG-SOL-005" && f.severity == Severity::Info));
}

#[test]
fn applies_only_to_rust_text() {
    let ctx = ctx_with(&[]);
    let js = ScannedFile {
        rel_path: "index.js",
        kind: FileKind::JavaScript,
        text: Some("x"),
        bytes: b"x",
    };
    assert!(!RustBuildAnalyzer.applies_to(&js, &ctx));
    let binary = ScannedFile {
        rel_path: "src/lib.rs",
        kind: FileKind::RustSource,
        text: None,
        bytes: b"\0\0",
    };
    assert!(!RustBuildAnalyzer.applies_to(&binary, &ctx));
    assert!(RustBuildAnalyzer.analyze(&binary, &ctx).is_empty());
}

#[test]
fn dependency_origin_is_copied_into_findings() {
    let ctx = ScanContext {
        root: ".".into(),
        origin: Origin::Dependency {
            ecosystem: prebuild_guard::model::Ecosystem::Cargo,
            name: "evil".into(),
            version: "0.1.0".into(),
        },
        proc_macro_dirs: Vec::new(),
        lifecycle_script_targets: Vec::new(),
    };
    let text = fixture("rust_network_build/build.rs");
    let f = run_text("build.rs", FileKind::BuildRs, &text, &ctx);
    assert!(f.iter().all(|x| x.origin == ctx.origin));
}

#[test]
fn rules_list_every_emitted_id() {
    let metas = rust_build::rules();
    let listed: Vec<_> = metas.iter().map(|m| m.id.as_str()).collect();
    for id in [
        "PG-RUST-010",
        "PG-RUST-011",
        "PG-RUST-020",
        "PG-RUST-021",
        "PG-RUST-022",
        "PG-RUST-030",
        "PG-RUST-031",
        "PG-RUST-040",
        "PG-RUST-041",
        "PG-RUST-050",
        "PG-RUST-060",
        "PG-RUST-070",
        "PG-RUST-090",
        "PG-RUST-100",
    ] {
        assert!(listed.contains(&id), "{id} missing from rules()");
    }
    assert_eq!(listed.len(), 14);
    assert!(metas
        .iter()
        .all(|m| !m.title.is_empty() && !m.description.is_empty()));
}
