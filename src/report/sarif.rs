//! SARIF 2.1.0 output: one run, `tool.driver.name = "prebuild-guard"`, the rule list in
//! `tool.driver.rules` and one result per finding.
//!
//! Locations are relative to the current working directory (the scan path relative to it is
//! put in front, with `uriBaseId` `%SRCROOT%`), so GitHub code scanning finds the file when the
//! scan path is a subfolder. A scan root outside the working directory gets `file://` URIs.
//! A finding inside a dependency's source points at the repository's lock file (the package's
//! entry line, else line 1); its `deps/...` path goes into the message and a logical location.

use crate::model::{Ecosystem, Finding, Origin, Severity};
use crate::rules::{all_rule_meta, RuleMeta};
use crate::scan::ScanResult;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// SARIF `level` of a severity.
pub fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub code scanning `security-severity` score of a severity.
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

fn severity_name(s: Severity) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Percent-encode a relative path for a SARIF `uri`.
fn encode_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn rule_json(m: &RuleMeta) -> Value {
    json!({
        "id": m.id,
        "name": m.id.replace('-', ""),
        "shortDescription": { "text": m.title },
        "fullDescription": { "text": m.description },
        "defaultConfiguration": { "level": sarif_level(m.severity) },
        "properties": {
            "security-severity": security_severity(m.severity),
            "tags": ["security"],
        },
    })
}

/// How the URIs of one report are built.
enum UriBase {
    /// Relative to `%SRCROOT%` (the working directory); the prefix is empty or ends with `/`.
    Relative(String),
    /// An absolute `file://` URI prefix ending with `/`.
    Absolute(String),
}

impl UriBase {
    fn artifact(&self, path: &str) -> Value {
        match self {
            UriBase::Relative(prefix) => {
                json!({ "uri": format!("{prefix}{}", encode_uri(path)), "uriBaseId": "%SRCROOT%" })
            }
            UriBase::Absolute(prefix) => json!({ "uri": format!("{prefix}{}", encode_uri(path)) }),
        }
    }
}

/// Remove `.` and `..` without touching the file system.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn uri_base(root: &str, cwd: Option<&Path>) -> UriBase {
    let root_path = Path::new(root);
    let joined = match (root_path.is_absolute(), cwd) {
        (true, _) => lexical(root_path),
        (false, Some(cwd)) => lexical(&cwd.join(root_path)),
        (false, None) => lexical(root_path),
    };
    let base = cwd.map(lexical);
    let rel = match &base {
        Some(b) if joined.is_absolute() => joined.strip_prefix(b).ok().map(Path::to_path_buf),
        _ if !joined.is_absolute() => Some(joined.clone()),
        _ => None,
    };
    let encode_parts = |p: &Path| -> Vec<String> {
        p.components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(encode_uri(&n.to_string_lossy())),
                Component::Prefix(pre) => {
                    Some(pre.as_os_str().to_string_lossy().replace('\\', "/"))
                }
                _ => None,
            })
            .collect()
    };
    if let Some(rel) = rel.filter(|r| !r.starts_with("..")) {
        let parts = encode_parts(&rel);
        return UriBase::Relative(parts.iter().map(|p| format!("{p}/")).collect());
    }
    let parts = encode_parts(&joined);
    UriBase::Absolute(format!(
        "file:///{}",
        parts.iter().map(|p| format!("{p}/")).collect::<String>()
    ))
}

/// The lock file and line where a dependency is pinned.
fn lock_location(result: &ScanResult, origin: &Origin) -> Option<(String, u32)> {
    let Origin::Dependency {
        ecosystem,
        name,
        version,
    } = origin
    else {
        return None;
    };
    let entry = result
        .lock_entries
        .iter()
        .find(|e| e.ecosystem == *ecosystem && &e.name == name && &e.version == version);
    Some(match entry {
        Some(e) => (e.lock_file.clone(), e.line.unwrap_or(1)),
        None => (
            match ecosystem {
                Ecosystem::Cargo => "Cargo.lock",
                Ecosystem::Npm => "package-lock.json",
            }
            .to_string(),
            1,
        ),
    })
}

fn result_json(f: &Finding, rule_index: usize, base: &UriBase, result: &ScanResult) -> Value {
    let inner = f.location.path.starts_with("deps/");
    let mut message = f.message.clone();
    let mut location = json!({});
    match lock_location(result, &f.origin).filter(|_| inner) {
        Some((lock, line)) => {
            let mut shown = f.location.path.clone();
            if let Some(l) = f.location.line {
                shown.push_str(&format!(":{l}"));
            }
            message = format!("{message} (in {shown})");
            location["physicalLocation"] = json!({
                "artifactLocation": base.artifact(&lock),
                "region": { "startLine": line },
            });
            location["logicalLocations"] = json!([{
                "name": f.location.path.rsplit('/').next().unwrap_or(&f.location.path),
                "fullyQualifiedName": f.location.path,
                "kind": "module",
            }]);
        }
        None => {
            let mut physical = json!({ "artifactLocation": base.artifact(&f.location.path) });
            if let Some(line) = f.location.line {
                let mut region = json!({ "startLine": line });
                if let Some(col) = f.location.column {
                    region["startColumn"] = json!(col);
                }
                if let Some(snippet) = &f.snippet {
                    region["snippet"] = json!({ "text": snippet });
                }
                physical["region"] = region;
            }
            location["physicalLocation"] = physical;
        }
    }
    json!({
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": sarif_level(f.severity),
        "message": { "text": message },
        "locations": [ location ],
        "properties": {
            "severity": severity_name(f.severity),
            "title": f.title,
            "origin": f.origin,
        },
    })
}

/// SARIF 2.1.0 with one run; URIs relative to the current working directory.
pub fn render_sarif(result: &ScanResult) -> String {
    let cwd = std::env::current_dir().ok();
    render_sarif_from(result, cwd.as_deref())
}

/// [`render_sarif`] with an explicit working directory (`None`: the scan root is taken as is).
pub fn render_sarif_from(result: &ScanResult, cwd: Option<&Path>) -> String {
    let base = uri_base(&result.root, cwd);
    let mut rules = all_rule_meta();
    for f in &result.findings {
        if !rules.iter().any(|r| r.id == f.rule_id) {
            rules.push(RuleMeta::new(&f.rule_id, f.severity, &f.title, &f.message));
        }
    }
    let results: Vec<Value> = result
        .findings
        .iter()
        .map(|f| {
            let idx = rules.iter().position(|r| r.id == f.rule_id).unwrap_or(0);
            result_json(f, idx, &base, result)
        })
        .collect();
    let doc = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "prebuild-guard",
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules.iter().map(rule_json).collect::<Vec<_>>(),
                }
            },
            "results": results,
        }],
    });
    let mut s = serde_json::to_string_pretty(&doc).expect("SARIF always serializes");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_encoding() {
        assert_eq!(encode_uri("a b/c#d.rs"), "a%20b/c%23d.rs");
        assert_eq!(encode_uri("é"), "%C3%A9");
    }

    use crate::model::{Ecosystem, Location, Origin};
    use crate::scan::LockEntry;

    fn finding(path: &str, line: Option<u32>, origin: Origin) -> Finding {
        Finding {
            rule_id: "PG-NPM-001".into(),
            severity: Severity::Medium,
            title: "t".into(),
            message: "m".into(),
            location: Location {
                path: path.into(),
                line,
                column: Some(4),
            },
            snippet: Some("s".into()),
            origin,
        }
    }

    fn result(root: &str, findings: Vec<Finding>) -> ScanResult {
        ScanResult {
            root: root.into(),
            files_scanned: 1,
            findings,
            ..Default::default()
        }
    }

    fn first_location(doc: &str) -> Value {
        let v: Value = serde_json::from_str(doc).unwrap();
        v["runs"][0]["results"][0].clone()
    }

    #[test]
    fn uris_are_relative_to_the_working_directory() {
        let f = || vec![finding("package.json", Some(6), Origin::Repository)];
        let cwd = std::env::current_dir().unwrap();
        for (root, expected) in [
            ("packages/app", "packages/app/package.json"),
            ("./packages/app/", "packages/app/package.json"),
            (".", "package.json"),
        ] {
            let r = first_location(&render_sarif_from(&result(root, f()), Some(&cwd)));
            let art = &r["locations"][0]["physicalLocation"]["artifactLocation"];
            assert_eq!(art["uri"], expected, "{root}");
            assert_eq!(art["uriBaseId"], "%SRCROOT%");
        }
        let abs = cwd.join("sub dir").display().to_string();
        let r = first_location(&render_sarif_from(&result(&abs, f()), Some(&cwd)));
        assert_eq!(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "sub%20dir/package.json"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_root_outside_the_working_directory_gets_a_file_uri() {
        let r = first_location(&render_sarif_from(
            &result(
                "/elsewhere/x",
                vec![finding("a.js", None, Origin::Repository)],
            ),
            Some(Path::new("/work")),
        ));
        let art = &r["locations"][0]["physicalLocation"]["artifactLocation"];
        assert_eq!(art["uri"], "file:///elsewhere/x/a.js");
        assert!(art.get("uriBaseId").is_none());
    }

    #[test]
    fn dependency_findings_point_at_the_lock_file() {
        let dep = Origin::Dependency {
            ecosystem: Ecosystem::Cargo,
            name: "pgfake".into(),
            version: "1.0.0".into(),
        };
        let other = Origin::Dependency {
            ecosystem: Ecosystem::Npm,
            name: "unknown".into(),
            version: "2.0.0".into(),
        };
        let mut res = result(
            "packages/app",
            vec![
                finding("deps/cargo/pgfake@1.0.0/build.rs", Some(12), dep.clone()),
                finding("deps/npm/unknown@2.0.0/x.js", None, other),
                finding("Cargo.lock", Some(40), dep),
            ],
        );
        res.lock_entries.push(LockEntry {
            ecosystem: Ecosystem::Cargo,
            name: "pgfake".into(),
            version: "1.0.0".into(),
            lock_file: "Cargo.lock".into(),
            line: Some(33),
        });
        let cwd = std::env::current_dir().unwrap();
        let v: Value = serde_json::from_str(&render_sarif_from(&res, Some(&cwd))).unwrap();
        let results = v["runs"][0]["results"].as_array().unwrap();

        let r = &results[0];
        let phys = &r["locations"][0]["physicalLocation"];
        assert_eq!(phys["artifactLocation"]["uri"], "packages/app/Cargo.lock");
        assert_eq!(phys["region"]["startLine"], 33);
        assert!(phys["region"].get("startColumn").is_none());
        let msg = r["message"]["text"].as_str().unwrap();
        assert!(msg.contains("deps/cargo/pgfake@1.0.0/build.rs:12"), "{msg}");
        let logical = &r["locations"][0]["logicalLocations"][0];
        assert_eq!(
            logical["fullyQualifiedName"],
            "deps/cargo/pgfake@1.0.0/build.rs"
        );

        let phys = &results[1]["locations"][0]["physicalLocation"];
        assert_eq!(
            phys["artifactLocation"]["uri"],
            "packages/app/package-lock.json"
        );
        assert_eq!(phys["region"]["startLine"], 1);

        let phys = &results[2]["locations"][0]["physicalLocation"];
        assert_eq!(phys["artifactLocation"]["uri"], "packages/app/Cargo.lock");
        assert_eq!(phys["region"]["startLine"], 40);
        assert!(results[2]["locations"][0].get("logicalLocations").is_none());
    }

    #[test]
    fn levels() {
        assert_eq!(sarif_level(Severity::Critical), "error");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Info), "note");
    }
}
