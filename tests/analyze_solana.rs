//! Tests of the regex rules in `rules/solana.toml` (PG-SOL-001..005), applied through the
//! regex rule analyzer to inert fixtures under `tests/fixtures/solana_*`.

use prebuild_guard::model::{
    Analyzer, FileKind, Finding, Origin, ScanContext, ScannedFile, Severity,
};
use prebuild_guard::rules::{RegexAnalyzer, RulePack};

/// An obviously fake 88-character base58 string (a repeated phrase, no 0/O/I/l).
fn fake_key(len: usize) -> String {
    let s: String = "FakeKeyDoNotUse".repeat(7).chars().take(len).collect();
    assert_eq!(s.len(), len);
    s
}

fn fixture(rel: &str) -> String {
    let path = format!("{}/tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn solana_pack() -> RulePack {
    let path = format!("{}/rules/solana.toml", env!("CARGO_MANIFEST_DIR"));
    RulePack::from_toml_str(&std::fs::read_to_string(path).unwrap()).expect("solana.toml is valid")
}

fn run_text(rel_path: &str, kind: FileKind, text: &str) -> Vec<Finding> {
    let ctx = ScanContext {
        root: ".".into(),
        origin: Origin::Repository,
        proc_macro_dirs: Vec::new(),
        lifecycle_script_targets: Vec::new(),
        build_time_files: Vec::new(),
    };
    let file = ScannedFile {
        rel_path,
        kind,
        text: Some(text),
        bytes: text.as_bytes(),
    };
    RegexAnalyzer::new(solana_pack()).analyze(&file, &ctx)
}

fn run(rel: &str, kind: FileKind) -> Vec<Finding> {
    let name = rel.rsplit('/').next().unwrap();
    run_text(name, kind, &fixture(rel))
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

#[test]
fn pack_has_the_five_rules_with_their_severities() {
    let pack = solana_pack();
    let got: Vec<_> = pack
        .metas()
        .into_iter()
        .map(|m| (m.id, m.severity))
        .collect();
    assert_eq!(
        got,
        vec![
            ("PG-SOL-001".to_string(), Severity::Info),
            ("PG-SOL-002".to_string(), Severity::Low),
            ("PG-SOL-003".to_string(), Severity::Low),
            ("PG-SOL-004".to_string(), Severity::Medium),
            ("PG-SOL-005".to_string(), Severity::Info),
        ]
    );
}

#[test]
fn keypair_path_is_info() {
    let f = run("solana_keypair_path/deploy.sh", FileKind::Shell);
    let hits = with_id(&f, "PG-SOL-001");
    assert_eq!(hits.len(), 1, "{:?}", ids(&f));
    assert_eq!(hits[0].severity, Severity::Info);
    assert_eq!(hits[0].location.line, Some(2));
    for text in [
        "let p = home.join(\".config\").join(\"solana\").join(\"id.json\");",
        "const p = SOLANA_DIR + '/id.json';",
        "const p = 'C:\\\\Users\\\\x\\\\.config\\\\solana\\\\id.json';",
    ] {
        let f = run_text("a.js", FileKind::JavaScript, text);
        assert_eq!(with_id(&f, "PG-SOL-001").len(), 1, "{text}");
    }
    let f = run_text("a.js", FileKind::JavaScript, "const p = 'package/id.json';");
    assert!(
        with_id(&f, "PG-SOL-001").is_empty(),
        "id.json without solana"
    );
}

#[test]
fn keypair_path_in_docs_and_configs_is_not_reported() {
    let text = "Deploy with `--keypair ~/.config/solana/id.json`.\nwallet = \"~/.config/solana/id.json\"\n";
    assert!(run_text("README.md", FileKind::Text, text).is_empty());
    assert!(run_text("Anchor.toml", FileKind::Text, text).is_empty());
}

#[test]
fn base58_secret_key_is_low_and_masked() {
    let f = run("solana_base58_secret/config.js", FileKind::JavaScript);
    let hits = with_id(&f, "PG-SOL-002");
    assert_eq!(hits.len(), 1, "{:?}", ids(&f));
    assert_eq!(hits[0].severity, Severity::Low);
    assert_eq!(hits[0].location.line, Some(2));
    // A 64-byte transaction signature has the same length; the message says so.
    assert!(
        hits[0].message.to_lowercase().contains("signature"),
        "{}",
        hits[0].message
    );
    let snippet = hits[0].snippet.as_deref().unwrap();
    assert!(
        !snippet.contains("FakeKeyDoNotUse"),
        "snippet leaks the key: {snippet}"
    );
    assert!(snippet.contains("<redacted>"), "{snippet}");
}

#[test]
fn base58_length_window_is_87_to_88() {
    for (len, hit) in [(86, false), (87, true), (88, true), (89, false)] {
        let text = format!("key: \"{}\"\n", fake_key(len));
        let f = run_text("a.yaml", FileKind::Text, &text);
        assert_eq!(
            with_id(&f, "PG-SOL-002").len(),
            usize::from(hit),
            "len {len}"
        );
    }
    // A dotenv line, at the start and at the end of a line.
    let text = format!("SOLANA_PRIVATE_KEY={}\n{}\n", fake_key(88), fake_key(87));
    let f = run_text(".env", FileKind::Text, &text);
    let lines: Vec<_> = with_id(&f, "PG-SOL-002")
        .iter()
        .map(|h| h.location.line.unwrap())
        .collect();
    assert_eq!(lines, vec![1, 2]);
}

#[test]
fn base64_and_hex_runs_are_not_base58_keys() {
    let f = run("solana_lockfiles/yarn.lock", FileKind::Text);
    assert!(with_id(&f, "PG-SOL-002").is_empty(), "{:?}", ids(&f));
    let hex = format!("sum = \"{}\"\n", "ab12".repeat(32));
    assert!(run_text("a.toml", FileKind::Text, &hex).is_empty());
    let b64 = format!(
        "data = \"{}/{}+{}\"\n",
        fake_key(88),
        fake_key(88),
        fake_key(88)
    );
    assert!(with_id(&run_text("a.txt", FileKind::Text, &b64), "PG-SOL-002").is_empty());
}

#[test]
fn keypair_byte_array_is_low() {
    let f = run("solana_keypair_json/wallet.json", FileKind::Text);
    let hits = with_id(&f, "PG-SOL-003");
    assert_eq!(hits.len(), 1, "{:?}", ids(&f));
    assert_eq!(hits[0].severity, Severity::Low);
    assert_eq!(hits[0].location.line, Some(1));

    let pretty = format!(
        "const KEY: [u8; 64] = [\n{}\n];\n",
        vec!["    255,"; 64].join("\n")
    );
    assert_eq!(
        with_id(
            &run_text("k.rs", FileKind::RustSource, &pretty),
            "PG-SOL-003"
        )
        .len(),
        1
    );

    for n in [63, 65] {
        let text = format!("[{}]", vec!["7"; n].join(","));
        assert!(
            run_text("a.json", FileKind::Text, &text).is_empty(),
            "{n} numbers"
        );
    }
    let big = format!("[{}]", vec!["256"; 64].join(","));
    assert!(
        run_text("a.json", FileKind::Text, &big).is_empty(),
        "values above 255"
    );
}

#[test]
fn lockfiles_never_trigger_key_rules() {
    let f = run("solana_lockfiles/Cargo.lock", FileKind::CargoLock);
    assert!(f.is_empty(), "{:?}", ids(&f));
    let f = run("solana_lockfiles/package-lock.json", FileKind::PackageLock);
    assert!(f.is_empty(), "{:?}", ids(&f));
}

#[test]
fn sui_and_aptos_keystores_are_medium() {
    let f = run("solana_sui_aptos/paths.py", FileKind::Python);
    let hits = with_id(&f, "PG-SOL-004");
    assert_eq!(hits.len(), 2, "{:?}", ids(&f));
    assert!(hits.iter().all(|h| h.severity == Severity::Medium));
    assert_eq!(hits[0].location.line, Some(3));
    assert_eq!(hits[1].location.line, Some(4));
}

#[test]
fn keypair_constructors_are_info() {
    let f = run("solana_keypair_api/sign.ts", FileKind::TypeScript);
    let hits = with_id(&f, "PG-SOL-005");
    assert_eq!(hits.len(), 1, "{:?}", ids(&f));
    assert_eq!(hits[0].severity, Severity::Info);
    let f = run("solana_keypair_api/sign.rs", FileKind::RustSource);
    let lines: Vec<_> = with_id(&f, "PG-SOL-005")
        .iter()
        .map(|h| h.location.line.unwrap())
        .collect();
    assert_eq!(lines, vec![3, 6]);
    assert!(
        f.iter().all(|x| x.severity == Severity::Info),
        "{:?}",
        ids(&f)
    );
}
