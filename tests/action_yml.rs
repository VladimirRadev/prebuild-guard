//! The composite action (`action.yml`) and the CI self-scan. The Scan step's bash script is run
//! with a stand-in scanner that only records its arguments; nothing else is executed.

use std::path::{Path, PathBuf};

fn repo_file(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The lines of the step that contains `marker` (from its `- name:` line to the next step).
fn step<'a>(yaml: &'a str, marker: &str) -> Vec<&'a str> {
    let lines: Vec<&str> = yaml.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == marker)
        .unwrap_or_else(|| panic!("{marker} not found"));
    let start = (0..=at)
        .rev()
        .find(|&i| lines[i].trim_start().starts_with("- name:"))
        .expect("step start");
    let indent = lines[start].len() - lines[start].trim_start().len();
    let end = (start + 1..lines.len())
        .find(|&i| {
            let l = lines[i];
            !l.trim().is_empty()
                && l.len() - l.trim_start().len() <= indent
                && l.trim_start().starts_with('-')
        })
        .unwrap_or(lines.len());
    lines[start..end].to_vec()
}

/// The `run: |` block of a step, dedented.
fn run_block(step: &[&str]) -> String {
    let at = step
        .iter()
        .position(|l| l.trim() == "run: |")
        .expect("run block");
    let base = step[at].len() - step[at].trim_start().len();
    let mut out = String::new();
    for l in &step[at + 1..] {
        if !l.trim().is_empty() && l.len() - l.trim_start().len() <= base {
            break;
        }
        out.push_str(l.get(base + 2..).unwrap_or(""));
        out.push('\n');
    }
    out
}

/// The lines of the action input `name` (its `  name:` line and the deeper-indented lines below).
fn input_block(yaml: &str, name: &str) -> String {
    let header = format!("  {name}:");
    let mut lines = yaml.lines().skip_while(|l| *l != header);
    let mut out: Vec<&str> = lines.next().into_iter().collect();
    assert!(!out.is_empty(), "input {name} not found");
    out.extend(lines.take_while(|l| l.starts_with("    ")));
    out.join("\n")
}

/// Runs the Scan step with the given inputs; returns the argument lists of each scanner call.
#[cfg(unix)]
fn run_scan_step(respect: &str, exclude: &str, min_severity: &str) -> (Vec<Vec<String>>, String) {
    use std::os::unix::fs::PermissionsExt;
    let yaml = repo_file("action.yml");
    let script = run_block(&step(&yaml, "id: scan"));
    let tmp = tempfile::TempDir::new().unwrap();
    let bin_dir: PathBuf = tmp.path().join("prebuild-guard/bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let log = tmp.path().join("calls.log");
    let fake = bin_dir.join("prebuild-guard");
    std::fs::write(
        &fake,
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$PG_TEST_LOG\"; done\necho '<end>' >> \"$PG_TEST_LOG\"\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = tmp.path().join("github_output");
    let status = std::process::Command::new("bash")
        .arg("-c")
        .arg(&script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("RUNNER_TEMP", tmp.path())
        .env("GITHUB_OUTPUT", &output)
        .env("PG_TEST_LOG", &log)
        .env("PG_PATH", "packages/app")
        .env("PG_DEPS", "false")
        .env("PG_FAIL_ON", "high")
        .env("PG_MIN_SEVERITY", min_severity)
        .env("PG_RESPECT_IGNORE", respect)
        .env("PG_EXCLUDE", exclude)
        .env("PG_SARIF", tmp.path().join("out.sarif"))
        .status()
        .unwrap();
    assert!(status.success());
    let calls = std::fs::read_to_string(&log)
        .unwrap_or_default()
        .split("<end>\n")
        .filter(|c| !c.is_empty())
        .map(|c| c.lines().map(str::to_string).collect())
        .collect();
    (calls, std::fs::read_to_string(&output).unwrap_or_default())
}

#[cfg(unix)]
#[test]
fn respect_ignore_file_is_passed_only_when_true() {
    let (calls, out) = run_scan_step("false", "", "medium");
    assert_eq!(calls.len(), 2, "{calls:?}");
    for c in &calls {
        assert!(!c.iter().any(|a| a == "--respect-ignore-file"), "{c:?}");
        assert!(!c.iter().any(|a| a == "--exclude"), "{c:?}");
        assert_eq!(c.last().map(String::as_str), Some("packages/app"));
    }
    assert!(out.contains("exit-code=0"), "{out}");

    let (calls, _) = run_scan_step("true", "", "medium");
    assert!(calls
        .iter()
        .all(|c| c.iter().any(|a| a == "--respect-ignore-file")));

    let (calls, out) = run_scan_step("maybe", "", "medium");
    assert!(calls.is_empty());
    assert!(out.contains("exit-code=2"), "{out}");
}

#[cfg(unix)]
#[test]
fn exclude_lines_become_repeated_exclude_flags() {
    let (calls, _) = run_scan_step(
        "false",
        "tests/**\n\n  vendor dir/  \nexamples/*.json\n",
        "medium",
    );
    assert_eq!(calls.len(), 2, "{calls:?}");
    for c in &calls {
        let pairs: Vec<&str> = c
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(
            pairs,
            vec!["tests/**", "vendor dir/", "examples/*.json"],
            "{c:?}"
        );
        let dashdash = c.iter().position(|a| a == "--").unwrap();
        assert!(c.iter().rposition(|a| a == "--exclude").unwrap() < dashdash);
    }
}

#[cfg(unix)]
#[test]
fn min_severity_is_passed_to_the_human_and_the_sarif_run() {
    let (calls, out) = run_scan_step("false", "", "low");
    assert_eq!(calls.len(), 2, "{calls:?}");
    let formats: Vec<&str> = calls
        .iter()
        .map(|c| {
            let at = c.iter().position(|a| a == "--format").unwrap();
            c[at + 1].as_str()
        })
        .collect();
    assert_eq!(formats, ["human", "sarif"]);
    for c in &calls {
        let values: Vec<&str> = c
            .windows(2)
            .filter(|w| w[0] == "--min-severity")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(values, ["low"], "{c:?}");
        let dashdash = c.iter().position(|a| a == "--").unwrap();
        assert!(c.iter().position(|a| a == "--min-severity").unwrap() < dashdash);
    }
    assert!(out.contains("exit-code=0"), "{out}");
}

#[test]
fn min_severity_input_reaches_the_scanner_only_through_env() {
    let yaml = repo_file("action.yml");
    let input = input_block(&yaml, "min-severity");
    assert!(input.contains("default: \"medium\""), "{input}");

    let env_line = "PG_MIN_SEVERITY: ${{ inputs.min-severity }}";
    let scan = step(&yaml, "id: scan").join("\n");
    assert!(scan.contains(env_line), "{scan}");
    assert!(
        run_block(&step(&yaml, "id: scan")).contains("--min-severity \"$PG_MIN_SEVERITY\""),
        "{scan}"
    );
    assert_eq!(
        yaml.matches("inputs.min-severity").count(),
        yaml.matches(env_line).count(),
        "inputs.min-severity used outside an env: entry"
    );
}

#[test]
fn inputs_reach_scripts_only_through_env() {
    let yaml = repo_file("action.yml");
    for marker in [
        "id: scan",
        "- name: Install prebuild-guard",
        "- name: Apply fail-on",
    ] {
        let lines = step(&yaml, marker);
        let script = run_block(&lines);
        assert!(
            !script.contains("${{"),
            "{marker}: expression inside run:\n{script}"
        );
    }
    let scan = step(&yaml, "id: scan").join("\n");
    assert!(scan.contains("PG_RESPECT_IGNORE: ${{ inputs.respect-ignore-file }}"));
    assert!(scan.contains("PG_EXCLUDE: ${{ inputs.exclude }}"));
    assert!(yaml.contains("  respect-ignore-file:\n"));
    assert!(yaml.contains("  exclude:\n"));
    let respect = &yaml[yaml.find("  respect-ignore-file:\n").unwrap()..];
    let respect = &respect[..respect.find("\n  exclude:").unwrap_or(respect.len())];
    assert!(respect.contains("default: \"false\""), "{respect}");
}

#[test]
fn the_toolchain_and_binary_cannot_come_from_the_scanned_checkout() {
    let yaml = repo_file("action.yml");
    let install = step(&yaml, "- name: Install prebuild-guard").join("\n");
    assert!(
        install.contains("working-directory: ${{ github.action_path }}"),
        "{install}"
    );
    assert!(install.contains("RUSTUP_TOOLCHAIN: stable"), "{install}");
    assert!(
        install.contains("--root \"$RUNNER_TEMP/prebuild-guard\""),
        "{install}"
    );
    let scan_step = step(&yaml, "id: scan");
    let scan = scan_step.join("\n");
    assert!(scan.contains("RUSTUP_TOOLCHAIN: stable"), "{scan}");
    let script = run_block(&scan_step);
    assert!(script.contains("\"$RUNNER_TEMP/prebuild-guard/bin/prebuild-guard\""));
    for line in script.lines() {
        let t = line.trim_start();
        assert!(
            !t.starts_with("prebuild-guard ") && !t.contains("|| prebuild-guard"),
            "PATH lookup of the scanner: {line}"
        );
    }
}

#[test]
fn ci_self_scan_reports_only_high_and_critical() {
    let ci = repo_file(".github/workflows/ci.yml");
    let at = ci.find("- uses: ./").expect("self-scan step");
    let step = &ci[at..];
    assert!(step.contains("\n          min-severity: high\n"), "{step}");
    assert!(step.contains("\n          fail-on: high\n"), "{step}");
}

#[test]
fn ci_self_scan_excludes_tests_instead_of_trusting_the_ignore_file() {
    let ci = repo_file(".github/workflows/ci.yml");
    let at = ci.find("- uses: ./").expect("self-scan step");
    let step = &ci[at..];
    assert!(step.contains("exclude: tests/**"), "{step}");
    assert!(!step.contains("respect-ignore-file: true"), "{step}");
}
