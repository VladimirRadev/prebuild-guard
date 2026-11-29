//! Safe extraction of .crate and npm .tgz archives (both tar.gz).

mod deps_support;

use deps_support::{targz, targz_big_file, RawEntry};
use prebuild_guard::deps::extract::{extract_tar_gz, ExtractError, Limits, Strip};
use std::path::Path;

fn npm() -> Strip {
    Strip::FirstComponent
}

fn krate() -> Strip {
    Strip::Exact("pgfake-a-1.0.0".to_string())
}

/// Extracts into `<tmp>/out` and returns (tmp, result) so tests can also look outside `out`.
fn run(
    entries: &[RawEntry],
    strip: Strip,
    limits: Limits,
) -> (
    tempfile::TempDir,
    Result<prebuild_guard::deps::extract::Extracted, ExtractError>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let result = extract_tar_gz(&targz(entries), &out, &strip, &limits);
    (tmp, result)
}

fn out(tmp: &tempfile::TempDir) -> std::path::PathBuf {
    tmp.path().join("out")
}

#[test]
fn npm_leading_package_directory_is_stripped() {
    let (tmp, res) = run(
        &[
            RawEntry::dir("package/"),
            RawEntry::file("package/package.json", b"{\"name\":\"pgfake\"}"),
            RawEntry::file("package/lib/index.js", b"module.exports = 1;\n"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);
    assert_eq!(report.files, 2);
    assert!(out(&tmp).join("package.json").is_file());
    assert!(out(&tmp).join("lib/index.js").is_file());
    assert!(!out(&tmp).join("package").exists());
}

#[test]
fn crate_prefix_is_stripped_and_entries_outside_it_are_rejected() {
    let (tmp, res) = run(
        &[
            RawEntry::file("pgfake-a-1.0.0/Cargo.toml", b"[package]\n"),
            RawEntry::file("pgfake-a-1.0.0/src/lib.rs", b"pub fn f() {}\n"),
            RawEntry::file("other-9.9.9/build.rs", b"fn main() {}\n"),
        ],
        krate(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert!(out(&tmp).join("Cargo.toml").is_file());
    assert!(out(&tmp).join("src/lib.rs").is_file());
    assert!(!out(&tmp).join("build.rs").exists());
    assert_eq!(report.rejected.len(), 1);
    assert_eq!(report.rejected[0].path, "other-9.9.9/build.rs");
}

#[test]
fn path_traversal_entries_are_rejected_and_nothing_is_written_outside() {
    let (tmp, res) = run(
        &[
            RawEntry::file("package/../../escaped.txt", b"x"),
            RawEntry::file("package/a/../../../escaped2.txt", b"x"),
            RawEntry::file("package/ok.txt", b"ok"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert_eq!(report.rejected.len(), 2, "{:?}", report.rejected);
    assert!(report.rejected.iter().all(|r| r.reason.contains("..")));
    assert!(out(&tmp).join("ok.txt").is_file());
    assert!(!tmp.path().join("escaped.txt").exists());
    assert!(!tmp.path().parent().unwrap().join("escaped.txt").exists());
    assert!(!tmp.path().join("escaped2.txt").exists());
}

#[test]
fn absolute_paths_are_rejected() {
    let (tmp, res) = run(
        &[
            RawEntry::file("/tmp/pgfake-absolute.txt", b"x"),
            RawEntry::file("\\windows\\pgfake.txt", b"x"),
            RawEntry::file("C:/pgfake.txt", b"x"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert_eq!(report.rejected.len(), 3, "{:?}", report.rejected);
    assert!(report
        .rejected
        .iter()
        .all(|r| r.reason.contains("absolute")));
    assert_eq!(std::fs::read_dir(out(&tmp)).unwrap().count(), 0);
}

#[test]
fn symlink_entries_are_rejected_and_no_link_is_created() {
    let (tmp, res) = run(
        &[
            RawEntry::symlink("package/target.txt", "/pgfake/outside/target.txt"),
            RawEntry::file("package/index.js", b"1"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert_eq!(report.rejected.len(), 1);
    assert!(report.rejected[0].reason.contains("symbolic link"));
    assert!(report.rejected[0]
        .reason
        .contains("/pgfake/outside/target.txt"));
    assert!(std::fs::symlink_metadata(out(&tmp).join("target.txt")).is_err());
    assert!(out(&tmp).join("index.js").is_file());
}

#[test]
fn hardlinks_devices_and_fifos_are_rejected() {
    let (tmp, res) = run(
        &[
            RawEntry::file("package/a.txt", b"a"),
            RawEntry::hardlink("package/b.txt", "package/a.txt"),
            RawEntry::special("package/tty", tar::EntryType::Char),
            RawEntry::special("package/disk", tar::EntryType::Block),
            RawEntry::special("package/pipe", tar::EntryType::Fifo),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    let reasons: Vec<&str> = report.rejected.iter().map(|r| r.reason.as_str()).collect();
    assert_eq!(reasons.len(), 4, "{reasons:?}");
    assert!(reasons[0].contains("hard link"));
    assert!(reasons[1].contains("device"));
    assert!(reasons[2].contains("device"));
    assert!(reasons[3].contains("FIFO"));
    for name in ["b.txt", "tty", "disk", "pipe"] {
        assert!(!out(&tmp).join(name).exists(), "{name} was written");
    }
}

#[test]
fn archives_over_the_byte_cap_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let data = targz_big_file("package/big.bin", 50 * 1024 * 1024 + 1);
    let res = extract_tar_gz(&data, tmp.path(), &npm(), &Limits::default());
    match res {
        Err(ExtractError::TooLarge(msg)) => assert!(msg.contains("MB"), "{msg}"),
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[test]
fn archives_over_the_entry_cap_are_refused() {
    let entries: Vec<RawEntry> = (0..6)
        .map(|i| RawEntry::file(&format!("package/f{i}.txt"), b"x"))
        .collect();
    let limits = Limits {
        max_bytes: 1024,
        max_entries: 5,
    };
    let (_tmp, res) = run(&entries, npm(), limits);
    match res {
        Err(ExtractError::TooLarge(msg)) => assert!(msg.contains("entries"), "{msg}"),
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[test]
fn the_byte_cap_counts_the_sum_of_all_files() {
    let entries: Vec<RawEntry> = (0..4)
        .map(|i| RawEntry::file(&format!("package/f{i}.txt"), &[b'x'; 300]))
        .collect();
    let limits = Limits {
        max_bytes: 1000,
        max_entries: 100,
    };
    let (_tmp, res) = run(&entries, npm(), limits);
    assert!(matches!(res, Err(ExtractError::TooLarge(_))), "{res:?}");
}

#[test]
fn garbage_is_an_invalid_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let res = extract_tar_gz(b"not a gzip stream", tmp.path(), &npm(), &Limits::default());
    assert!(matches!(res, Err(ExtractError::Invalid(_))), "{res:?}");
}

#[cfg(unix)]
#[test]
fn files_are_written_without_any_exec_bit() {
    use std::os::unix::fs::PermissionsExt;
    let (tmp, res) = run(
        &[RawEntry::file("package/run.sh", b"echo pgfake\n").with_mode(0o4777)],
        npm(),
        Limits::default(),
    );
    res.unwrap();
    let mode = std::fs::metadata(out(&tmp).join("run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7111, 0, "mode {mode:o}");
}

#[test]
fn a_shipped_ignore_file_is_extracted_like_any_other_file() {
    let (tmp, res) = run(
        &[RawEntry::file("package/.prebuildguardignore", b"**\n")],
        npm(),
        Limits::default(),
    );
    assert!(res.unwrap().rejected.is_empty());
    assert!(out(&tmp).join(".prebuildguardignore").is_file());
}

#[test]
fn duplicate_entries_are_reported_and_the_last_copy_wins() {
    let (tmp, res) = run(
        &[
            RawEntry::file("package/index.js", b"// first copy\n"),
            RawEntry::file("package/index.js", b"// second copy\n"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert_eq!(report.rejected.len(), 1);
    assert!(report.rejected[0].reason.contains("duplicate"));
    let text = std::fs::read_to_string(out(&tmp).join("index.js")).unwrap();
    assert_eq!(text, "// second copy\n");
}

#[test]
fn destination_must_exist() {
    let missing = Path::new("/nonexistent/prebuild-guard/out");
    let res = extract_tar_gz(
        &targz(&[RawEntry::file("package/a", b"a")]),
        missing,
        &npm(),
        &Limits::default(),
    );
    assert!(matches!(res, Err(ExtractError::Io(_))), "{res:?}");
}

#[test]
fn windows_drive_and_stream_components_are_rejected_on_every_platform() {
    let (tmp, res) = run(
        &[
            RawEntry::file("package/C:build.rs", b"x"),
            RawEntry::file("package/C:/x", b"x"),
            RawEntry::file("package/sub/C:x", b"x"),
            RawEntry::file("package/C:../x", b"x"),
            RawEntry::file("package/file.txt:stream", b"x"),
            RawEntry::file("package/ok.txt", b"ok"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    assert_eq!(report.rejected.len(), 5, "{:?}", report.rejected);
    assert!(
        report.rejected.iter().all(|r| r.reason.contains(':')),
        "{:?}",
        report.rejected
    );
    let written: Vec<_> = std::fs::read_dir(out(&tmp))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(written, vec!["ok.txt"]);

    let (tmp, res) = run(
        &[RawEntry::file("pgfake-a-1.0.0/C:/x", b"x")],
        krate(),
        Limits::default(),
    );
    assert_eq!(res.unwrap().rejected.len(), 1);
    assert_eq!(std::fs::read_dir(out(&tmp)).unwrap().count(), 0);
}

#[test]
fn windows_reserved_names_and_trailing_dots_or_spaces_are_rejected() {
    let (tmp, res) = run(
        &[
            RawEntry::file("package/NUL", b"x"),
            RawEntry::file("package/con.txt", b"x"),
            RawEntry::file("package/sub/Com1.js", b"x"),
            RawEntry::file("package/LPT9", b"x"),
            RawEntry::file("package/aux/x.js", b"x"),
            RawEntry::file("package/x.", b"x"),
            RawEntry::file("package/y ", b"x"),
            RawEntry::file("package/dir./z", b"x"),
            RawEntry::file("package/console.js", b"ok"),
            RawEntry::file("package/com10.js", b"ok"),
        ],
        npm(),
        Limits::default(),
    );
    let report = res.unwrap();
    let rejected: Vec<&str> = report.rejected.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(
        rejected,
        vec![
            "package/NUL",
            "package/con.txt",
            "package/sub/Com1.js",
            "package/LPT9",
            "package/aux/x.js",
            "package/x.",
            "package/y ",
            "package/dir./z",
        ]
    );
    assert!(out(&tmp).join("console.js").is_file());
    assert!(out(&tmp).join("com10.js").is_file());
    assert_eq!(report.files, 2);
}
