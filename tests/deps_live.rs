//! Live network test. Ignored by default; run it by hand with
//! `cargo test --test deps_live -- --ignored`.

use prebuild_guard::deps::integrity::Integrity;
use prebuild_guard::deps::{scan_dependencies, DepsOptions, Fetcher, HttpFetcher};
use prebuild_guard::scan::ScanOptions;

/// itoa 1.0.19, the latest release on 2026-11-28. The checksum is the one crates.io publishes
/// (and the one in this repository's own Cargo.lock).
const ITOA_VERSION: &str = "1.0.19";
const ITOA_SHA256: &str = "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4";

#[test]
#[ignore = "downloads itoa from static.crates.io"]
fn fetches_itoa_from_crates_io_and_verifies_its_checksum() {
    let url = format!("https://static.crates.io/crates/itoa/itoa-{ITOA_VERSION}.crate");
    let bytes = HttpFetcher::new().get(&url).unwrap();
    assert!(Integrity::from_sha256_hex(ITOA_SHA256)
        .unwrap()
        .matches(&bytes));

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("Cargo.lock"),
        format!(
            "version = 4\n\n[[package]]\nname = \"itoa\"\nversion = \"{ITOA_VERSION}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"{ITOA_SHA256}\"\n"
        ),
    )
    .unwrap();
    let deps_opts = DepsOptions {
        cache_dir: tmp.path().join("cache"),
        ..DepsOptions::default()
    };
    let res = scan_dependencies(&repo, &ScanOptions::default(), &deps_opts).unwrap();
    assert!(
        res.findings
            .iter()
            .all(|f| f.rule_id != "PG-DEP-005" && f.rule_id != "PG-DEP-002"),
        "{:#?}",
        res.findings
    );
    let dir = tmp
        .path()
        .join("cache/cargo")
        .join(format!("itoa-{ITOA_VERSION}-{}", &ITOA_SHA256[..12]));
    assert!(dir.join("Cargo.toml").is_file());
    assert!(dir.join("src/lib.rs").is_file());
}

#[test]
fn the_http_fetcher_refuses_plain_http_without_touching_the_network() {
    let err = HttpFetcher::new()
        .get("http://static.crates.io/crates/itoa/itoa-1.0.19.crate")
        .unwrap_err();
    assert!(err.to_string().contains("HTTPS"), "{err}");
}
