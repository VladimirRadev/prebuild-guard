//! Report renderers: human, JSON and SARIF 2.1.0.

mod sarif;

use crate::model::{Finding, Origin, Severity};
use crate::scan::ScanResult;
use std::fmt::Write as _;

pub use sarif::render_sarif;

const SEVERITIES_DESC: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// Upper-case severity name, as printed in the human report.
pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

/// `path:line`, prefixed with `name@version/` for dependency findings.
pub fn location_label(f: &Finding) -> String {
    let mut s = match &f.origin {
        Origin::Repository => String::new(),
        Origin::Dependency { name, version, .. } => format!("{name}@{version}/"),
    };
    s.push_str(&f.location.path);
    if let Some(line) = f.location.line {
        let _ = write!(s, ":{line}");
    }
    s
}

/// Grouped by severity, highest first, one line per finding:
/// `SEVERITY rule_id path:line title`, then a summary line.
pub fn render_human(result: &ScanResult) -> String {
    let mut out = String::new();
    if result.findings.is_empty() {
        let _ = writeln!(
            out,
            "No findings. Scanned {} file(s) in {}.",
            result.files_scanned, result.root
        );
        return out;
    }
    let mut counts = Vec::new();
    for sev in SEVERITIES_DESC {
        let group: Vec<&Finding> = result
            .findings
            .iter()
            .filter(|f| f.severity == sev)
            .collect();
        if group.is_empty() {
            continue;
        }
        let label = severity_label(sev);
        let _ = writeln!(out, "{label} ({})", group.len());
        for f in &group {
            let _ = writeln!(
                out,
                "{label} {} {} {}",
                f.rule_id,
                location_label(f),
                f.title
            );
        }
        out.push('\n');
        counts.push(format!("{} {}", group.len(), label.to_lowercase()));
    }
    let _ = writeln!(
        out,
        "{} finding(s) ({}) in {} scanned file(s) in {}.",
        result.findings.len(),
        counts.join(", "),
        result.files_scanned,
        result.root
    );
    out
}

/// The `ScanResult` as pretty JSON.
pub fn render_json(result: &ScanResult) -> String {
    let mut s = serde_json::to_string_pretty(result).expect("ScanResult always serializes");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, Location};

    fn f(rule: &str, sev: Severity, path: &str, line: Option<u32>, origin: Origin) -> Finding {
        Finding {
            rule_id: rule.into(),
            severity: sev,
            title: "Title".into(),
            message: "m".into(),
            location: Location {
                path: path.into(),
                line,
                column: None,
            },
            snippet: None,
            origin,
        }
    }

    #[test]
    fn human_report_groups_and_formats_lines() {
        let result = ScanResult {
            root: "r".into(),
            files_scanned: 3,
            findings: vec![
                f(
                    "PG-A-001",
                    Severity::High,
                    "a.json",
                    Some(4),
                    Origin::Repository,
                ),
                f(
                    "PG-B-001",
                    Severity::Info,
                    "build.rs",
                    None,
                    Origin::Repository,
                ),
                f(
                    "PG-C-001",
                    Severity::High,
                    "src/x.rs",
                    Some(1),
                    Origin::Dependency {
                        ecosystem: Ecosystem::Cargo,
                        name: "dep".into(),
                        version: "1.2.3".into(),
                    },
                ),
            ],
        };
        let text = render_human(&result);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "HIGH (2)");
        assert_eq!(lines[1], "HIGH PG-A-001 a.json:4 Title");
        assert_eq!(lines[2], "HIGH PG-C-001 dep@1.2.3/src/x.rs:1 Title");
        assert_eq!(lines[4], "INFO (1)");
        assert_eq!(lines[5], "INFO PG-B-001 build.rs Title");
        assert!(lines
            .last()
            .unwrap()
            .starts_with("3 finding(s) (2 high, 1 info) in 3 scanned"));
    }

    #[test]
    fn human_report_without_findings() {
        let result = ScanResult {
            root: "r".into(),
            files_scanned: 2,
            findings: vec![],
        };
        assert_eq!(
            render_human(&result),
            "No findings. Scanned 2 file(s) in r.\n"
        );
    }
}
