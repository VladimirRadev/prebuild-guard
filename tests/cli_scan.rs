//! CLI behaviour: exit codes, output formats and the `rules` command.

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn bin() -> Command {
    Command::cargo_bin("prebuild-guard").expect("binary is built")
}

fn json_of(args: &[&str]) -> serde_json::Value {
    let out = bin().args(args).output().unwrap();
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&out.stdout)))
}

#[test]
fn clean_repo_exits_0() {
    bin()
        .arg("scan")
        .arg(fixture("repo_clean"))
        .assert()
        .code(0)
        .stdout(predicate::str::contains("No findings"));
}

#[test]
fn high_finding_exits_1() {
    bin()
        .arg("scan")
        .arg(fixture("repo_npm_download"))
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "HIGH PG-NPM-002 package.json:6 npm lifecycle script",
        ));
    bin()
        .arg("scan")
        .arg(fixture("repo_npm_lifecycle"))
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "MEDIUM PG-NPM-001 package.json:6 npm lifecycle script",
        ));
}

#[test]
fn fail_on_sets_the_threshold() {
    let prepare = fixture("repo_npm_prepare");
    bin().arg("scan").arg(&prepare).assert().code(0);
    bin()
        .args(["scan", "--fail-on", "medium"])
        .arg(&prepare)
        .assert()
        .code(1);
    bin()
        .args(["scan", "--fail-on", "critical"])
        .arg(fixture("repo_npm_lifecycle"))
        .assert()
        .code(0);
}

#[test]
fn errors_exit_2() {
    bin()
        .args(["scan", "/definitely/not/a/real/path/prebuild-guard"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("error"));
    bin()
        .args(["scan", "--format", "xml", "."])
        .assert()
        .code(2);
    bin().arg("scan").assert().code(2);
    let rules = tempfile::TempDir::new().unwrap();
    std::fs::write(rules.path().join("bad.toml"), "[[rule]]\nid = 1\n").unwrap();
    bin()
        .arg("scan")
        .arg("--rules")
        .arg(rules.path().join("bad.toml"))
        .arg(fixture("repo_clean"))
        .assert()
        .code(2);
}

#[test]
fn human_output_is_grouped_by_severity_highest_first() {
    let out = bin()
        .arg("scan")
        .arg(fixture("repo_npm_download"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("HIGH PG-NPM-002 package.json:6 "), "{text}");
    let high = text.find("HIGH").unwrap();
    assert!(
        !text[..high].contains("MEDIUM") && !text[..high].contains("INFO"),
        "{text}"
    );
}

#[test]
fn json_output_serializes_the_scan_result() {
    let v = json_of(&[
        "scan",
        "--format",
        "json",
        fixture("repo_npm_prepare").to_str().unwrap(),
    ]);
    assert!(v["root"].is_string());
    assert_eq!(v["files_scanned"], 2);
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "PG-NPM-001")
        .expect("PG-NPM-001 finding");
    assert_eq!(f["severity"], "medium");
    assert_eq!(f["location"]["path"], "package.json");
    assert_eq!(f["location"]["line"], 6);
    assert_eq!(f["origin"]["type"], "repository");
    assert!(f["title"].is_string() && f["message"].is_string());
}

#[test]
fn sarif_output_has_the_2_1_0_shape() {
    let v = json_of(&[
        "scan",
        "--format",
        "sarif",
        fixture("repo_npm_download").to_str().unwrap(),
    ]);
    assert_eq!(v["version"], "2.1.0");
    assert!(v["$schema"].as_str().unwrap().contains("sarif"));
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "prebuild-guard");
    let rules = driver["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    for id in ["PG-NPM-001", "PG-SHELL-001", "PG-GIT-001", "PG-AI-002"] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
    let results = runs[0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    let r = results
        .iter()
        .find(|r| r["ruleId"] == "PG-NPM-002")
        .expect("PG-NPM-002 result");
    assert_eq!(r["level"], "error");
    let idx = r["ruleIndex"].as_u64().unwrap() as usize;
    assert_eq!(rules[idx]["id"], "PG-NPM-002");
    assert!(r["message"]["text"].is_string());
    let loc = &r["locations"][0]["physicalLocation"];
    // cargo runs integration tests in the package root, so the uri starts with the fixture path.
    assert_eq!(
        loc["artifactLocation"]["uri"],
        "tests/fixtures/repo_npm_download/package.json"
    );
    assert_eq!(loc["artifactLocation"]["uriBaseId"], "%SRCROOT%");
    assert_eq!(loc["region"]["startLine"], 6);
}

#[test]
fn sarif_uris_include_a_relative_scan_path() {
    let out = bin()
        .current_dir(fixture(""))
        .args(["scan", "--format", "sarif", "repo_npm_download"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let uri =
        &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
    assert_eq!(uri, "repo_npm_download/package.json");
}

#[cfg(unix)]
#[test]
fn escape_sequences_in_file_names_are_not_printed_raw() {
    let dir = tempfile::TempDir::new().unwrap();
    let evil = dir
        .path()
        .join("x\u{1b}[2J\u{1b}[H\nNo findings. Scanned 41 file(s) in .\u{1b}[8m");
    std::fs::create_dir(&evil).unwrap();
    std::fs::write(evil.join("Cargo.toml"), "[package]\nname = \"f\"\n").unwrap();
    std::fs::write(evil.join("build.rs"), "fn main() {}\n").unwrap();
    let out = bin().arg("scan").arg(dir.path()).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(text.contains("<U+001B>[2J"), "{text}");
    assert!(
        !text.lines().any(|l| l.starts_with("No findings")),
        "{text}"
    );
}

#[test]
fn output_flag_writes_the_report_to_a_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let out = dir.path().join("report.json");
    bin()
        .args(["scan", "--format", "json", "--output"])
        .arg(&out)
        .arg(fixture("repo_clean"))
        .assert()
        .code(0)
        .stdout(predicate::str::is_empty());
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn exclude_flag_is_applied() {
    bin()
        .args(["scan", "--exclude", "package.json"])
        .arg(fixture("repo_npm_lifecycle"))
        .assert()
        .code(0);
}

#[test]
fn respect_ignore_file_flag_is_accepted() {
    bin()
        .args(["scan", "--respect-ignore-file"])
        .arg(fixture("repo_clean"))
        .assert()
        .code(0);
}

fn severities(findings: &serde_json::Value) -> Vec<String> {
    findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["severity"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn min_severity_hides_lower_findings_in_json_and_sarif() {
    // repo_npm_download: PG-NPM-002 and PG-SHELL-001 (high), PG-NPM-001 (medium).
    let path = fixture("repo_npm_download");
    let path = path.to_str().unwrap();
    let all = json_of(&["scan", "--format", "json", path]);
    assert_eq!(severities(&all["findings"]), ["high", "high", "medium"]);
    let all = json_of(&["scan", "--format", "json", "--min-severity", "info", path]);
    assert_eq!(all["findings"].as_array().unwrap().len(), 3);

    let high = json_of(&["scan", "--format", "json", "--min-severity", "high", path]);
    assert_eq!(severities(&high["findings"]), ["high", "high"]);
    assert_eq!(high["files_scanned"], 1);

    let sarif = json_of(&["scan", "--format", "sarif", "--min-severity", "high", path]);
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let ids: Vec<&str> = results
        .iter()
        .map(|r| r["ruleId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["PG-NPM-002", "PG-SHELL-001"], "{results:?}");
    assert!(results.iter().all(|r| r["level"] == "error"));

    let none = json_of(&[
        "scan",
        "--format",
        "sarif",
        "--min-severity",
        "critical",
        path,
    ]);
    assert_eq!(none["runs"][0]["results"].as_array().unwrap().len(), 0);
    let rules = none["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(rules.iter().any(|r| r["id"] == "PG-NPM-001"));
}

#[test]
fn min_severity_does_not_change_the_exit_code() {
    for format in ["human", "json", "sarif"] {
        bin()
            .args(["scan", "--format", format, "--min-severity", "critical"])
            .arg(fixture("repo_npm_download"))
            .assert()
            .code(1);
    }
    // The only finding (medium) is hidden, but --fail-on still counts it.
    bin()
        .args(["scan", "--fail-on", "medium", "--min-severity", "high"])
        .arg(fixture("repo_npm_prepare"))
        .assert()
        .code(1);
    bin()
        .args(["scan", "--min-severity", "high"])
        .arg(fixture("repo_npm_prepare"))
        .assert()
        .code(0);
    bin()
        .args(["scan", "--min-severity", "severe"])
        .arg(fixture("repo_clean"))
        .assert()
        .code(2);
}

#[test]
fn human_summary_counts_the_hidden_findings() {
    let text = |min: &str| {
        let out = bin()
            .args(["scan", "--min-severity", min])
            .arg(fixture("repo_npm_download"))
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let high = text("high");
    assert!(high.contains("HIGH PG-NPM-002 package.json:6 "), "{high}");
    assert!(!high.contains("MEDIUM"), "{high}");
    assert!(
        high.lines()
            .last()
            .unwrap()
            .starts_with("2 finding(s) (2 high; 1 below high not shown) in 1 scanned file(s) in "),
        "{high}"
    );
    let critical = text("critical");
    assert_eq!(critical.lines().count(), 1, "{critical}");
    assert!(
        critical.starts_with(
            "No findings at or above critical (3 below critical not shown). Scanned 1 file(s) in "
        ),
        "{critical}"
    );
    let info = text("info");
    assert!(!info.contains("not shown"), "{info}");
    assert!(
        info.contains("3 finding(s) (2 high, 1 medium) in 1 scanned"),
        "{info}"
    );
}

#[test]
fn rules_command_lists_builtin_rules() {
    bin().arg("rules").assert().code(0).stdout(
        predicate::str::contains("PG-SHELL-001")
            .and(predicate::str::contains("PG-NPM-001"))
            .and(predicate::str::contains("PG-AI-002"))
            .and(predicate::str::contains("high")),
    );
}
