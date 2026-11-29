//! Lock file parsing: Cargo.lock (v1 to v4) and package-lock.json (lockfileVersion 2 and 3).

mod deps_support;

use deps_support::fixture;
use prebuild_guard::deps::integrity::HashAlg;
use prebuild_guard::deps::lockfile::{
    parse_cargo_lock, parse_package_lock, LockError, LockedPackage, PackageSource,
};
use prebuild_guard::model::Ecosystem;

fn text(rel: &str) -> String {
    String::from_utf8(fixture(rel)).unwrap()
}

fn find<'a>(pkgs: &'a [LockedPackage], name: &str) -> &'a LockedPackage {
    pkgs.iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("package {name} not parsed"))
}

fn external(p: &LockedPackage) -> &str {
    match &p.source {
        PackageSource::External { description } => description,
        other => panic!("{} should be External, got {other:?}", p.name),
    }
}

fn not_scannable(p: &LockedPackage) -> &str {
    match &p.source {
        PackageSource::NotScannable { reason } => reason,
        other => panic!("{} should be NotScannable, got {other:?}", p.name),
    }
}

#[test]
fn cargo_lock_registry_packages_get_static_crates_io_urls_and_sha256() {
    let pkgs = parse_cargo_lock(&text("deps_cargo_lock/Cargo.lock")).unwrap();
    let alpha = find(&pkgs, "pgfake-alpha");
    assert_eq!(alpha.ecosystem, Ecosystem::Cargo);
    assert_eq!(alpha.version, "1.2.3");
    assert_eq!(alpha.line, Some(13));
    assert!(!alpha.has_install_script);
    match &alpha.source {
        PackageSource::Registry { url, integrity } => {
            assert_eq!(
                url,
                "https://static.crates.io/crates/pgfake-alpha/pgfake-alpha-1.2.3.crate"
            );
            assert_eq!(integrity.alg, HashAlg::Sha256);
            assert_eq!(integrity.digest, vec![0xaa; 32]);
        }
        other => panic!("expected Registry, got {other:?}"),
    }

    // The sparse index is crates.io too.
    let sparse = find(&pkgs, "pgfake-sparse");
    match &sparse.source {
        PackageSource::Registry { url, .. } => assert_eq!(
            url,
            "https://static.crates.io/crates/pgfake-sparse/pgfake-sparse-0.4.0-beta.1.crate"
        ),
        other => panic!("expected Registry, got {other:?}"),
    }
}

#[test]
fn cargo_lock_git_and_foreign_registry_sources_are_external() {
    let pkgs = parse_cargo_lock(&text("deps_cargo_lock/Cargo.lock")).unwrap();
    assert_eq!(
        external(find(&pkgs, "pgfake-gitdep")),
        "git dependency from github.com, not fetched"
    );
    assert_eq!(
        external(find(&pkgs, "pgfake-sshgit")),
        "git dependency from gitlab.example.org, not fetched"
    );
    assert!(external(find(&pkgs, "pgfake-altreg")).contains("registry.example.com"));
}

#[test]
fn cargo_lock_path_packages_are_local_and_missing_checksums_are_not_scannable() {
    let pkgs = parse_cargo_lock(&text("deps_cargo_lock/Cargo.lock")).unwrap();
    assert!(matches!(
        find(&pkgs, "pgfake-root").source,
        PackageSource::Local
    ));
    assert!(matches!(
        find(&pkgs, "pgfake-path-member").source,
        PackageSource::Local
    ));
    assert!(not_scannable(find(&pkgs, "pgfake-nosum")).contains("no checksum"));
    assert_eq!(pkgs.len(), 8);
}

#[test]
fn cargo_lock_v1_takes_checksums_from_the_metadata_table() {
    let pkgs = parse_cargo_lock(&text("deps_cargo_lock_v1/Cargo.lock")).unwrap();
    let old = find(&pkgs, "pgfake-old");
    assert_eq!(old.line, Some(3));
    match &old.source {
        PackageSource::Registry { integrity, .. } => {
            assert_eq!(integrity.digest, vec![0xdd; 32])
        }
        other => panic!("expected Registry, got {other:?}"),
    }
}

#[test]
fn cargo_lock_names_outside_the_crate_charset_are_not_fetched() {
    let lock = "version = 4\n\n[[package]]\nname = \"../../evil\"\nversion = \"1.0.0\"\n\
                source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                checksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";
    let pkgs = parse_cargo_lock(lock).unwrap();
    assert!(not_scannable(&pkgs[0]).contains("invalid"));
}

#[test]
fn cargo_lock_syntax_errors_are_parse_errors() {
    assert!(matches!(
        parse_cargo_lock("[[package]\nname = "),
        Err(LockError::Parse(_))
    ));
}

#[test]
fn package_lock_v3_registry_entries_use_resolved_and_sri() {
    let pkgs = parse_package_lock(&text("deps_npm_lock/package-lock.json")).unwrap();
    let left = find(&pkgs, "pgfake-left");
    assert_eq!(left.ecosystem, Ecosystem::Npm);
    assert_eq!(left.version, "1.0.0");
    assert_eq!(left.line, Some(12));
    match &left.source {
        PackageSource::Registry { url, integrity } => {
            assert_eq!(
                url,
                "https://registry.npmjs.org/pgfake-left/-/pgfake-left-1.0.0.tgz"
            );
            assert_eq!(integrity.alg, HashAlg::Sha512);
            assert_eq!(integrity.digest, vec![0x11; 64]);
        }
        other => panic!("expected Registry, got {other:?}"),
    }

    let scoped = find(&pkgs, "@pgfake/scoped");
    assert_eq!(scoped.line, Some(17));
    assert!(matches!(scoped.source, PackageSource::Registry { .. }));

    let sha256 = find(&pkgs, "pgfake-sha256");
    match &sha256.source {
        PackageSource::Registry { integrity, .. } => assert_eq!(integrity.alg, HashAlg::Sha256),
        other => panic!("expected Registry, got {other:?}"),
    }

    // Nested and workspace-nested node_modules entries are dependencies too.
    assert!(matches!(
        find(&pkgs, "pgfake-nested").source,
        PackageSource::Registry { .. }
    ));
    let wsdep = find(&pkgs, "pgfake-wsdep");
    assert_eq!(wsdep.line, Some(81));
    assert!(matches!(wsdep.source, PackageSource::Registry { .. }));

    // An alias install keeps the real package name from the `name` field.
    assert!(matches!(
        find(&pkgs, "pgfake-real").source,
        PackageSource::Registry { .. }
    ));
}

#[test]
fn package_lock_picks_the_strongest_algorithm_and_refuses_sha1_only() {
    let pkgs = parse_package_lock(&text("deps_npm_lock/package-lock.json")).unwrap();
    match &find(&pkgs, "pgfake-nested").source {
        PackageSource::Registry { integrity, .. } => {
            assert_eq!(integrity.alg, HashAlg::Sha512);
            assert_eq!(integrity.digest, vec![0x44; 64]);
        }
        other => panic!("expected Registry, got {other:?}"),
    }
    assert_eq!(
        not_scannable(find(&pkgs, "pgfake-legacy")),
        "not scanned: unsupported integrity algorithm (sha1)"
    );
}

#[test]
fn package_lock_non_registry_sources_are_external() {
    let pkgs = parse_package_lock(&text("deps_npm_lock/package-lock.json")).unwrap();
    assert_eq!(
        external(find(&pkgs, "pgfake-git")),
        "git dependency from github.com, not fetched"
    );
    assert!(external(find(&pkgs, "pgfake-file")).contains("file"));
    assert!(external(find(&pkgs, "pgfake-otherhost")).contains("npm.example.net"));
    assert!(external(find(&pkgs, "pgfake-plainhttp")).contains("not HTTPS"));
    // `https://registry.npmjs.org@host/` has registry.npmjs.org only as user info.
    assert!(external(find(&pkgs, "pgfake-tricky-host")).contains("npm.example.net"));
}

#[test]
fn package_lock_install_scripts_links_bundles_and_workspaces() {
    let pkgs = parse_package_lock(&text("deps_npm_lock/package-lock.json")).unwrap();
    assert!(find(&pkgs, "@pgfake/scoped").has_install_script);
    assert!(find(&pkgs, "pgfake-git").has_install_script);
    assert!(!find(&pkgs, "pgfake-left").has_install_script);
    for local in ["pgfake-ws", "pgfake-bundled"] {
        assert!(
            pkgs.iter()
                .filter(|p| p.name == local)
                .all(|p| matches!(p.source, PackageSource::Local)),
            "{local} should be Local"
        );
    }
    // Every entry except the root ("") is listed.
    assert_eq!(pkgs.len(), 15);
}

#[test]
fn package_lock_traversal_in_a_key_is_not_fetched() {
    let lock = r#"{"lockfileVersion": 3, "packages": {
        "node_modules/../../evil": {"version": "1.0.0",
          "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
          "integrity": "sha512-EREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREQ=="}
    }}"#;
    let pkgs = parse_package_lock(lock).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert!(not_scannable(&pkgs[0]).contains("invalid"));
}

#[test]
fn package_lock_v1_is_unsupported_and_bad_json_is_a_parse_error() {
    assert!(matches!(
        parse_package_lock(&text("deps_npm_lock_v1/package-lock.json")),
        Err(LockError::Unsupported(_))
    ));
    assert!(matches!(
        parse_package_lock("{\"lockfileVersion\": 3, "),
        Err(LockError::Parse(_))
    ));
}
