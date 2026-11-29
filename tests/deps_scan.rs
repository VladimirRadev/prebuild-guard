//! End-to-end dependency scanning with a fake fetcher. No live network.

mod deps_support;

use deps_support::{
    cargo_lock, crate_archive, crate_url, fixture, npm_archive, sha256_hex, sri_sha512, targz,
    targz_big_file, FakeFetcher, RawEntry, Workspace,
};
use prebuild_guard::deps::{rules, scan_dependencies_with, DepsOptions};
use prebuild_guard::model::{Ecosystem, Finding, Origin, Severity};
use prebuild_guard::scan::{ScanOptions, ScanResult};
use std::path::Path;

fn opts(ws: &Workspace) -> DepsOptions {
    DepsOptions {
        cache_dir: ws.cache.clone(),
        offline: false,
        max_packages: 2000,
        concurrency: 4,
    }
}

fn offline(ws: &Workspace) -> DepsOptions {
    DepsOptions {
        offline: true,
        ..opts(ws)
    }
}

fn run(ws: &Workspace, fetcher: &FakeFetcher, deps_opts: &DepsOptions) -> ScanResult {
    scan_dependencies_with(&ws.repo, &ScanOptions::default(), deps_opts, fetcher, None).unwrap()
}

fn with_rule<'a>(res: &'a ScanResult, id: &str) -> Vec<&'a Finding> {
    res.findings.iter().filter(|f| f.rule_id == id).collect()
}

fn dep(ecosystem: Ecosystem, name: &str, version: &str) -> Origin {
    Origin::Dependency {
        ecosystem,
        name: name.to_string(),
        version: version.to_string(),
    }
}

fn has_prefixed_finding(res: &ScanResult, origin: &Origin, prefix: &str) -> bool {
    res.findings
        .iter()
        .any(|f| &f.origin == origin && f.location.path.starts_with(prefix))
}

/// The files of the inert malicious fixture crate (its build.rs spawns `sh` as text only).
fn evil_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("Cargo.toml", fixture("deps_malicious_crate/Cargo.toml")),
        ("build.rs", fixture("deps_malicious_crate/build.rs")),
        ("src/lib.rs", fixture("deps_malicious_crate/src/lib.rs")),
    ]
}

fn evil_archive() -> Vec<u8> {
    let files = evil_files();
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (*p, d.as_slice())).collect();
    crate_archive("pgfake-evil", "0.1.0", &refs)
}

fn cache_entries(cache: &Path, ecosystem: &str) -> Vec<String> {
    match std::fs::read_dir(cache.join(ecosystem)) {
        // Directories only: cache entries and any leftover temporary directories.
        Ok(rd) => rd
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_dir())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn npm_lock(entries: &str) -> String {
    format!(
        "{{\n  \"name\": \"pgfake-app\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{ \"name\": \"pgfake-app\" }}{entries}\n  }}\n}}\n"
    )
}

fn npm_entry(name: &str, version: &str, integrity: &str, extra: &str) -> String {
    let base = name.rsplit('/').next().unwrap();
    format!(
        ",\n    \"node_modules/{name}\": {{\n      \"version\": \"{version}\",\n      \
         \"resolved\": \"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz\",\n      \
         \"integrity\": \"{integrity}\"{extra}\n    }}"
    )
}

#[test]
fn rules_list_every_dep_rule_with_its_severity() {
    let metas = rules();
    let get = |id: &str| {
        metas
            .iter()
            .find(|m| m.id == id)
            .unwrap_or_else(|| panic!("{id} missing"))
            .severity
    };
    assert_eq!(get("PG-DEP-001"), Severity::Medium);
    assert_eq!(get("PG-DEP-002"), Severity::Low);
    assert_eq!(get("PG-DEP-003"), Severity::Medium);
    assert_eq!(get("PG-DEP-004"), Severity::High);
    assert_eq!(get("PG-DEP-005"), Severity::High);
    assert_eq!(get("PG-DEP-006"), Severity::Medium);
    assert_eq!(get("PG-DEP-007"), Severity::Info);
    assert_eq!(metas.len(), 7);
    assert!(metas
        .iter()
        .all(|m| !m.title.is_empty() && !m.description.is_empty()));
}

#[test]
fn default_cache_dir_is_under_dot_cache_prebuild_guard() {
    let d = DepsOptions::default();
    assert!(
        d.cache_dir.ends_with(".cache/prebuild-guard/deps"),
        "{:?}",
        d.cache_dir
    );
    assert!(!d.offline);
    assert_eq!(d.max_packages, 2000);
    assert_eq!(d.concurrency, 8);
}

#[test]
fn no_lock_files_means_no_findings() {
    let ws = Workspace::new();
    let res = run(&ws, &FakeFetcher::new(), &opts(&ws));
    assert!(res.findings.is_empty());
    assert_eq!(res.files_scanned, 0);
}

#[test]
fn verified_crate_is_extracted_into_the_cache_and_reused() {
    let ws = Workspace::new();
    let archive = crate_archive(
        "pgfake-a",
        "1.0.0",
        &[
            ("Cargo.toml", b"[package]\nname = \"pgfake-a\"\n"),
            ("src/lib.rs", b"pub fn f() {}\n"),
        ],
    );
    let sum = sha256_hex(&archive);
    ws.write("Cargo.lock", &cargo_lock(&[("pgfake-a", "1.0.0", &sum)]));
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-a", "1.0.0"), archive);

    let res = run(&ws, &fetcher, &opts(&ws));
    assert!(
        res.findings
            .iter()
            .all(|f| !f.rule_id.starts_with("PG-DEP")),
        "{:#?}",
        res.findings
    );
    assert_eq!(fetcher.calls(), vec![crate_url("pgfake-a", "1.0.0")]);
    let dir = ws
        .cache
        .join("cargo")
        .join(format!("pgfake-a-1.0.0-{}", &sum[..12]));
    assert!(dir.join("Cargo.toml").is_file());
    assert!(dir.join("src/lib.rs").is_file());
    assert_eq!(
        cache_entries(&ws.cache, "cargo").len(),
        1,
        "temporary dirs left behind"
    );

    // A second run is served from the cache without any download.
    let empty = FakeFetcher::new();
    let again = run(&ws, &empty, &opts(&ws));
    assert!(empty.calls().is_empty());
    assert!(again
        .findings
        .iter()
        .all(|f| !f.rule_id.starts_with("PG-DEP")));
}

#[test]
fn a_cache_directory_without_the_full_digest_record_is_not_trusted() {
    let ws = Workspace::new();
    let archive = crate_archive("pgfake-a", "1.0.0", &[("src/lib.rs", b"pub fn f() {}\n")]);
    let sum = sha256_hex(&archive);
    ws.write("Cargo.lock", &cargo_lock(&[("pgfake-a", "1.0.0", &sum)]));
    // A directory under the right name (same 12-hex prefix) but not written by a verified
    // extraction, e.g. planted, or a prefix collision.
    let planted = ws
        .cache
        .join("cargo")
        .join(format!("pgfake-a-1.0.0-{}", &sum[..12]));
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(planted.join("planted.rs"), "// planted\n").unwrap();

    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-a", "1.0.0"), archive);
    let res = run(&ws, &fetcher, &opts(&ws));
    assert_eq!(
        fetcher.calls().len(),
        1,
        "the planted directory was trusted"
    );
    assert!(
        res.findings
            .iter()
            .all(|f| !f.location.path.contains("planted")),
        "{:#?}",
        res.findings
    );
    assert_eq!(res.files_scanned, 1);
}

#[test]
fn checksum_mismatch_gives_dep005_and_the_package_is_not_scanned() {
    let ws = Workspace::new();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-evil", "0.1.0", &"ee".repeat(32))]),
    );
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-evil", "0.1.0"), evil_archive());

    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-005");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(hits[0].location.path, "Cargo.lock");
    assert_eq!(hits[0].location.line, Some(9));
    assert_eq!(
        hits[0].origin,
        dep(Ecosystem::Cargo, "pgfake-evil", "0.1.0")
    );
    assert!(hits[0].message.contains(&"ee".repeat(32)));
    assert!(res
        .findings
        .iter()
        .all(|f| !f.location.path.starts_with("deps/")));
    assert_eq!(res.files_scanned, 0);
    assert!(cache_entries(&ws.cache, "cargo").is_empty());
}

#[test]
fn git_dependency_gives_dep001_without_any_fetch() {
    let ws = Workspace::new();
    ws.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"pgfake-gitdep\"\nversion = \"0.9.0\"\n\
         source = \"git+https://github.com/example/pgfake-gitdep#0123456789abcdef0123456789abcdef01234567\"\n",
    );
    let fetcher = FakeFetcher::new();
    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-001");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Medium);
    assert_eq!(
        hits[0].message,
        "git dependency from github.com, not fetched"
    );
    assert_eq!(hits[0].location.line, Some(4));
    assert!(fetcher.calls().is_empty());
}

#[test]
fn install_script_gives_dep003_even_offline() {
    let ws = Workspace::new();
    let entry = npm_entry(
        "pgfake-gyp",
        "1.0.0",
        &sri_sha512(b"never fetched"),
        ",\n      \"hasInstallScript\": true",
    );
    ws.write("package-lock.json", &npm_lock(&entry));
    let fetcher = FakeFetcher::new();
    let res = run(&ws, &fetcher, &offline(&ws));
    let hits = with_rule(&res, "PG-DEP-003");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].severity, Severity::Medium);
    assert_eq!(hits[0].location.path, "package-lock.json");
    assert_eq!(hits[0].origin, dep(Ecosystem::Npm, "pgfake-gyp", "1.0.0"));
    assert!(fetcher.calls().is_empty());
}

#[test]
fn npm_registry_packages_are_fetched_from_resolved_and_verified() {
    let ws = Workspace::new();
    let plain = npm_archive(&[
        ("package.json", b"{\"name\":\"pgfake-n\"}"),
        ("index.js", b"1;\n"),
    ]);
    let scoped = npm_archive(&[("package.json", b"{\"name\":\"@pgfake/s\"}")]);
    let entries = npm_entry("pgfake-n", "1.0.0", &sri_sha512(&plain), "")
        + &npm_entry("@pgfake/s", "2.0.0", &sri_sha512(&scoped), "");
    ws.write("package-lock.json", &npm_lock(&entries));
    let fetcher = FakeFetcher::new()
        .serve(
            "https://registry.npmjs.org/pgfake-n/-/pgfake-n-1.0.0.tgz",
            plain.clone(),
        )
        .serve(
            "https://registry.npmjs.org/@pgfake/s/-/s-2.0.0.tgz",
            scoped.clone(),
        );

    let res = run(&ws, &fetcher, &opts(&ws));
    assert!(
        res.findings
            .iter()
            .all(|f| !f.rule_id.starts_with("PG-DEP")),
        "{:#?}",
        res.findings
    );
    let mut calls = fetcher.calls();
    calls.sort();
    assert_eq!(calls.len(), 2);
    let mut cached = cache_entries(&ws.cache, "npm");
    cached.sort();
    assert_eq!(cached.len(), 2, "{cached:?}");
    assert!(cached[0].starts_with("@pgfake+s-2.0.0-"), "{cached:?}");
    assert!(cached[1].starts_with("pgfake-n-1.0.0-"), "{cached:?}");
    assert!(ws
        .cache
        .join("npm")
        .join(&cached[1])
        .join("index.js")
        .is_file());
}

#[test]
fn npm_integrity_mismatch_gives_dep005() {
    let ws = Workspace::new();
    let real = npm_archive(&[("index.js", b"1;\n")]);
    let entry = npm_entry("pgfake-n", "1.0.0", &sri_sha512(b"something else"), "");
    ws.write("package-lock.json", &npm_lock(&entry));
    let fetcher = FakeFetcher::new().serve(
        "https://registry.npmjs.org/pgfake-n/-/pgfake-n-1.0.0.tgz",
        real,
    );
    let res = run(&ws, &fetcher, &opts(&ws));
    assert_eq!(
        with_rule(&res, "PG-DEP-005").len(),
        1,
        "{:#?}",
        res.findings
    );
    assert!(cache_entries(&ws.cache, "npm").is_empty());
}

#[test]
fn traversal_entry_gives_dep004_with_the_prefixed_path_and_is_not_cached() {
    let ws = Workspace::new();
    let archive = targz(&[
        RawEntry::file("pgfake-a-1.0.0/Cargo.toml", b"[package]\n"),
        RawEntry::file("pgfake-a-1.0.0/../../escaped.rs", b"// x\n"),
    ]);
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-a", "1.0.0", &sha256_hex(&archive))]),
    );
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-a", "1.0.0"), archive);
    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-004");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(
        hits[0].location.path,
        "deps/cargo/pgfake-a@1.0.0/pgfake-a-1.0.0/../../escaped.rs"
    );
    assert_eq!(hits[0].origin, dep(Ecosystem::Cargo, "pgfake-a", "1.0.0"));
    assert!(cache_entries(&ws.cache, "cargo").is_empty());
    assert!(!ws.cache.join("escaped.rs").exists());
}

#[test]
fn symlink_entry_in_an_npm_package_gives_dep004() {
    let ws = Workspace::new();
    let archive = targz(&[
        RawEntry::file("package/package.json", b"{}"),
        RawEntry::symlink("package/key.json", "../../../pgfake-outside.txt"),
    ]);
    let entry = npm_entry("pgfake-link", "1.0.0", &sri_sha512(&archive), "");
    ws.write("package-lock.json", &npm_lock(&entry));
    let fetcher = FakeFetcher::new().serve(
        "https://registry.npmjs.org/pgfake-link/-/pgfake-link-1.0.0.tgz",
        archive,
    );
    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-004");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(
        hits[0].location.path,
        "deps/npm/pgfake-link@1.0.0/package/key.json"
    );
    assert!(hits[0].message.contains("symbolic link"));
}

#[test]
fn oversize_archive_gives_dep006_and_is_not_scanned() {
    let ws = Workspace::new();
    let archive = targz_big_file("pgfake-big-1.0.0/blob.bin", 50 * 1024 * 1024 + 1);
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-big", "1.0.0", &sha256_hex(&archive))]),
    );
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-big", "1.0.0"), archive);
    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-006");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].severity, Severity::Medium);
    assert_eq!(res.files_scanned, 0);
    assert!(cache_entries(&ws.cache, "cargo").is_empty());
}

#[test]
fn unreadable_archive_with_a_matching_checksum_gives_dep004() {
    let ws = Workspace::new();
    let garbage = b"this is not a gzip stream".to_vec();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-a", "1.0.0", &sha256_hex(&garbage))]),
    );
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-a", "1.0.0"), garbage);
    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-004");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert!(hits[0].message.contains("could not be read"));
}

#[test]
fn malicious_dependency_findings_carry_the_dependency_origin_and_prefix() {
    let ws = Workspace::new();
    let archive = evil_archive();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-evil", "0.1.0", &sha256_hex(&archive))]),
    );
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-evil", "0.1.0"), archive);
    let res = run(&ws, &fetcher, &opts(&ws));
    assert!(
        has_prefixed_finding(
            &res,
            &dep(Ecosystem::Cargo, "pgfake-evil", "0.1.0"),
            "deps/cargo/pgfake-evil@0.1.0/"
        ),
        "{:#?}",
        res.findings
    );
    assert!(res.files_scanned >= 3);
}

#[test]
fn a_dependency_cannot_hide_behind_its_own_ignore_file_or_the_user_excludes() {
    let ws = Workspace::new();
    let mut files = evil_files();
    files.push((".prebuildguardignore", b"**\n".to_vec()));
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (*p, d.as_slice())).collect();
    let archive = crate_archive("pgfake-evil", "0.1.0", &refs);
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-evil", "0.1.0", &sha256_hex(&archive))]),
    );
    let fetcher = FakeFetcher::new().serve(&crate_url("pgfake-evil", "0.1.0"), archive);
    let user_opts = ScanOptions {
        exclude: vec!["**/build.rs".to_string(), "**".to_string()],
        respect_ignore_file: true,
        ..ScanOptions::default()
    };
    let res = scan_dependencies_with(&ws.repo, &user_opts, &opts(&ws), &fetcher, None).unwrap();
    assert!(
        has_prefixed_finding(
            &res,
            &dep(Ecosystem::Cargo, "pgfake-evil", "0.1.0"),
            "deps/cargo/pgfake-evil@0.1.0/build.rs"
        ),
        "{:#?}",
        res.findings
    );
}

#[test]
fn offline_missing_packages_give_one_dep007_and_no_fetch() {
    let ws = Workspace::new();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[
            ("pgfake-a", "1.0.0", &"aa".repeat(32)),
            ("pgfake-b", "2.0.0", &"bb".repeat(32)),
        ]),
    );
    let fetcher = FakeFetcher::new();
    let res = run(&ws, &fetcher, &offline(&ws));
    let hits = with_rule(&res, "PG-DEP-007");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].severity, Severity::Info);
    assert!(hits[0].message.contains("pgfake-a@1.0.0"));
    assert!(hits[0].message.contains("pgfake-b@2.0.0"));
    assert_eq!(hits[0].location.path, "Cargo.lock");
    assert!(fetcher.calls().is_empty());
}

#[test]
fn offline_mode_scans_packages_from_the_cache() {
    let ws = Workspace::new();
    let archive = evil_archive();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-evil", "0.1.0", &sha256_hex(&archive))]),
    );
    let online = FakeFetcher::new().serve(&crate_url("pgfake-evil", "0.1.0"), archive);
    run(&ws, &online, &opts(&ws));

    let none = FakeFetcher::new();
    let res = run(&ws, &none, &offline(&ws));
    assert!(none.calls().is_empty());
    assert!(
        with_rule(&res, "PG-DEP-007").is_empty(),
        "{:#?}",
        res.findings
    );
    assert!(has_prefixed_finding(
        &res,
        &dep(Ecosystem::Cargo, "pgfake-evil", "0.1.0"),
        "deps/cargo/pgfake-evil@0.1.0/"
    ));
}

#[test]
fn offline_mode_reads_crates_io_sources_from_the_cargo_registry() {
    let ws = Workspace::new();
    let src = ws.scratch("cargo-home/registry/src");
    let crate_dir = src.join("index.crates.io-0000000000000000/pgfake-evil-0.1.0");
    for (rel, data) in evil_files() {
        let path = crate_dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
    // A crate under a non-crates.io registry directory must not be used.
    let other = src.join("registry.example.com-1111111111111111/pgfake-other-1.0.0");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("lib.rs"), "pub fn f() {}\n").unwrap();

    ws.write(
        "Cargo.lock",
        &cargo_lock(&[
            ("pgfake-evil", "0.1.0", &"aa".repeat(32)),
            ("pgfake-other", "1.0.0", &"bb".repeat(32)),
        ]),
    );
    let fetcher = FakeFetcher::new();
    let res = scan_dependencies_with(
        &ws.repo,
        &ScanOptions::default(),
        &offline(&ws),
        &fetcher,
        Some(&src),
    )
    .unwrap();
    let missing = with_rule(&res, "PG-DEP-007");
    assert_eq!(missing.len(), 1, "{:#?}", res.findings);
    assert!(missing[0].message.contains("pgfake-other@1.0.0"));
    assert!(!missing[0].message.contains("pgfake-evil"));
    assert!(has_prefixed_finding(
        &res,
        &dep(Ecosystem::Cargo, "pgfake-evil", "0.1.0"),
        "deps/cargo/pgfake-evil@0.1.0/"
    ));
    // The registry copy is read only: nothing is added to it and nothing is cached.
    assert!(cache_entries(&ws.cache, "cargo").is_empty());
}

#[test]
fn fetch_failure_gives_dep002_with_the_reason() {
    let ws = Workspace::new();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[("pgfake-a", "1.0.0", &"aa".repeat(32))]),
    );
    let res = run(&ws, &FakeFetcher::new(), &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-002");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].severity, Severity::Low);
    assert!(hits[0].message.contains("404"), "{}", hits[0].message);
}

#[test]
fn packages_beyond_max_packages_give_dep002_and_are_not_fetched() {
    let ws = Workspace::new();
    ws.write(
        "Cargo.lock",
        &cargo_lock(&[
            ("pgfake-a", "1.0.0", &"aa".repeat(32)),
            ("pgfake-b", "1.0.0", &"bb".repeat(32)),
            ("pgfake-c", "1.0.0", &"cc".repeat(32)),
        ]),
    );
    let fetcher = FakeFetcher::new();
    let deps_opts = DepsOptions {
        max_packages: 1,
        ..opts(&ws)
    };
    let res = run(&ws, &fetcher, &deps_opts);
    assert_eq!(fetcher.calls().len(), 1);
    assert!(with_rule(&res, "PG-DEP-002")
        .iter()
        .any(|f| f.message.contains("max_packages") && f.message.contains('2')));
}

#[test]
fn sha1_only_npm_entries_and_v1_lock_files_give_dep002() {
    let ws = Workspace::new();
    let entry = npm_entry(
        "pgfake-legacy",
        "0.1.0",
        "sha1-IiIiIiIiIiIiIiIiIiIiIiIiIiI=",
        "",
    );
    ws.write("package-lock.json", &npm_lock(&entry));
    let fetcher = FakeFetcher::new();
    let res = run(&ws, &fetcher, &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-002");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert!(hits[0]
        .message
        .contains("not scanned: unsupported integrity algorithm (sha1)"));
    assert!(fetcher.calls().is_empty());

    let old = Workspace::new();
    old.write(
        "package-lock.json",
        &String::from_utf8(fixture("deps_npm_lock_v1/package-lock.json")).unwrap(),
    );
    let res = run(&old, &FakeFetcher::new(), &opts(&old));
    let hits = with_rule(&res, "PG-DEP-002");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert!(hits[0].message.contains("lockfileVersion"));
}

#[test]
fn a_lock_file_syntax_error_is_an_error() {
    let ws = Workspace::new();
    ws.write("Cargo.lock", "[[package]\nname = ");
    let res = scan_dependencies_with(
        &ws.repo,
        &ScanOptions::default(),
        &opts(&ws),
        &FakeFetcher::new(),
        None,
    );
    assert!(res.is_err());
}

#[cfg(unix)]
#[test]
fn a_symlinked_lock_file_is_not_followed() {
    let ws = Workspace::new();
    let outside = ws.scratch("outside").join("secret.txt");
    std::fs::write(&outside, "PGFAKE-SECRET-MATERIAL not toml [[[\n").unwrap();
    std::os::unix::fs::symlink(&outside, ws.repo.join("Cargo.lock")).unwrap();
    let res = run(&ws, &FakeFetcher::new(), &opts(&ws));
    let hits = with_rule(&res, "PG-DEP-002");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert!(hits[0].message.contains("symbolic link"));
    assert!(res
        .findings
        .iter()
        .all(|f| !f.message.contains("PGFAKE-SECRET")));
}

#[test]
fn npm_shrinkwrap_is_preferred_over_package_lock() {
    let ws = Workspace::new();
    let a = npm_archive(&[("package.json", b"{\"name\":\"pgfake-a\"}")]);
    let b = npm_archive(&[("package.json", b"{\"name\":\"pgfake-b\"}")]);
    ws.write(
        "npm-shrinkwrap.json",
        &npm_lock(&npm_entry("pgfake-a", "1.0.0", &sri_sha512(&a), "")),
    );
    ws.write(
        "package-lock.json",
        &npm_lock(&npm_entry("pgfake-b", "1.0.0", &sri_sha512(&b), "")),
    );
    let fetcher = FakeFetcher::new()
        .serve(
            "https://registry.npmjs.org/pgfake-a/-/pgfake-a-1.0.0.tgz",
            a.clone(),
        )
        .serve(
            "https://registry.npmjs.org/pgfake-b/-/pgfake-b-1.0.0.tgz",
            b.clone(),
        );
    let res = run(&ws, &fetcher, &opts(&ws));
    assert_eq!(
        fetcher.calls(),
        vec!["https://registry.npmjs.org/pgfake-a/-/pgfake-a-1.0.0.tgz"]
    );
    let entry = res
        .lock_entries
        .iter()
        .find(|e| e.name == "pgfake-a")
        .expect("lock entry for pgfake-a");
    assert_eq!(entry.lock_file, "npm-shrinkwrap.json");
    assert_eq!(entry.line, Some(6));
}

#[test]
fn unsupported_and_nested_lock_files_give_dep002() {
    let ws = Workspace::new();
    for rel in [
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "crates/x/Cargo.lock",
        "packages/app/package-lock.json",
        "packages/app/npm-shrinkwrap.json",
    ] {
        ws.write(rel, "# fixture\n");
    }
    ws.write("node_modules/dep/package-lock.json", "# fixture\n");
    let res = run(&ws, &FakeFetcher::new(), &opts(&ws));
    let mut paths: Vec<&str> = with_rule(&res, "PG-DEP-002")
        .iter()
        .map(|f| f.location.path.as_str())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec![
            "bun.lock",
            "bun.lockb",
            "crates/x/Cargo.lock",
            "packages/app/npm-shrinkwrap.json",
            "packages/app/package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
        ]
    );
    assert!(with_rule(&res, "PG-DEP-002").iter().all(|f| f
        .message
        .contains("lock file format not supported; dependencies listed there were not scanned")));
}

#[test]
fn a_lock_file_above_the_manifest_cap_gives_dep002_and_is_not_read() {
    let ws = Workspace::new();
    ws.write(
        "Cargo.lock",
        &format!("# {}\nversion = 4\n", "p".repeat(500)),
    );
    // The cap is the larger of max_manifest_bytes and max_file_bytes.
    let scan_opts = ScanOptions {
        max_manifest_bytes: 100,
        max_file_bytes: 50,
        ..ScanOptions::default()
    };
    let res = scan_dependencies_with(&ws.repo, &scan_opts, &opts(&ws), &FakeFetcher::new(), None)
        .unwrap();
    let hits = with_rule(&res, "PG-DEP-002");
    assert_eq!(hits.len(), 1, "{:#?}", res.findings);
    assert_eq!(hits[0].location.path, "Cargo.lock");
    assert!(
        hits[0].message.contains("larger than 100 bytes"),
        "{}",
        hits[0].message
    );
}
