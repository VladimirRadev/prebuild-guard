//! Report renderers: human, JSON and SARIF 2.1.0.

mod sarif;

use crate::model::{Finding, Severity};
use crate::rules::text::{code_point, is_c0_c1, is_hidden_char};
use crate::scan::ScanResult;
use std::fmt::Write as _;

pub use sarif::{render_sarif, render_sarif_from};

/// Text that is safe to print on a terminal: C0 and C1 control characters (ESC, CR, LF, the
/// 8-bit CSI U+009B, ...), the Unicode line and paragraph separators and every hidden character
/// of PG-AI-002 are written as `<U+XXXX>`. File names, archive entry names and dependency names
/// come from the scanned code; printed raw, an escape sequence could clear the screen and fake a
/// clean report. JSON and SARIF keep the real text (serde escapes it there).
pub fn terminal_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_c0_c1(c) || is_hidden_char(c) || matches!(c, '\u{2028}' | '\u{2029}') {
            out.push('<');
            out.push_str(&code_point(c));
            out.push('>');
        } else {
            out.push(c);
        }
    }
    out
}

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

/// `path:line`, terminal-safe. Dependency findings already carry
/// `deps/<ecosystem>/<name>@<version>/` in their path.
pub fn location_label(f: &Finding) -> String {
    let mut s = terminal_safe(&f.location.path);
    if let Some(line) = f.location.line {
        let _ = write!(s, ":{line}");
    }
    s
}

/// Findings that `--min-severity` left out of a report: how many, and the severity they are below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hidden {
    pub count: usize,
    pub below: Severity,
}

impl Hidden {
    /// Nothing was left out.
    pub const NONE: Hidden = Hidden {
        count: 0,
        below: Severity::Info,
    };
}

/// Keeps only the findings at or above `min` (the `--min-severity` filter, applied once before
/// any report is rendered) and returns what was removed. The exit code is decided on all
/// findings, so evaluate `--fail-on` before calling this.
pub fn retain_min_severity(result: &mut ScanResult, min: Severity) -> Hidden {
    let before = result.findings.len();
    result.findings.retain(|f| f.severity >= min);
    Hidden {
        count: before - result.findings.len(),
        below: min,
    }
}

/// Grouped by severity, highest first, one line per finding:
/// `SEVERITY rule_id path:line title`, then a summary line that also says how many findings
/// `hidden` left out.
pub fn render_human(result: &ScanResult, hidden: Hidden) -> String {
    let mut out = String::new();
    let below = severity_label(hidden.below).to_lowercase();
    if result.findings.is_empty() {
        if hidden.count == 0 {
            let _ = writeln!(
                out,
                "No findings. Scanned {} file(s) in {}.",
                result.files_scanned,
                terminal_safe(&result.root)
            );
        } else {
            let _ = writeln!(
                out,
                "No findings at or above {below} ({} below {below} not shown). Scanned {} file(s) in {}.",
                hidden.count,
                result.files_scanned,
                terminal_safe(&result.root)
            );
        }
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
                terminal_safe(&f.rule_id),
                location_label(f),
                terminal_safe(&f.title)
            );
        }
        out.push('\n');
        counts.push(format!("{} {}", group.len(), label.to_lowercase()));
    }
    let mut counts = counts.join(", ");
    if hidden.count > 0 {
        let _ = write!(counts, "; {} below {below} not shown", hidden.count);
    }
    let _ = writeln!(
        out,
        "{} finding(s) ({counts}) in {} scanned file(s) in {}.",
        result.findings.len(),
        result.files_scanned,
        terminal_safe(&result.root)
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
    use crate::model::{Ecosystem, Location, Origin};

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
            ..Default::default()
        };
        let text = render_human(&result, Hidden::NONE);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "HIGH (2)");
        assert_eq!(lines[1], "HIGH PG-A-001 a.json:4 Title");
        assert_eq!(lines[2], "HIGH PG-C-001 src/x.rs:1 Title");
        assert_eq!(lines[4], "INFO (1)");
        assert_eq!(lines[5], "INFO PG-B-001 build.rs Title");
        assert!(lines
            .last()
            .unwrap()
            .starts_with("3 finding(s) (2 high, 1 info) in 3 scanned"));
    }

    #[test]
    fn dependency_paths_are_printed_once() {
        let dep = Origin::Dependency {
            ecosystem: Ecosystem::Npm,
            name: "pgfake".into(),
            version: "1.0.0".into(),
        };
        let finding = f(
            "PG-A-001",
            Severity::High,
            "deps/npm/pgfake@1.0.0/index.js",
            Some(3),
            dep,
        );
        assert_eq!(location_label(&finding), "deps/npm/pgfake@1.0.0/index.js:3");
    }

    #[test]
    fn terminal_escapes_in_untrusted_text_are_neutralised() {
        let mut bad = f(
            "PG-A-001",
            Severity::Info,
            "x\u{1b}[2J\u{1b}[H\nNo findings. Scanned 41 file(s) in .\u{1b}[8m/build.rs",
            None,
            Origin::Repository,
        );
        bad.title = "T\r\u{9b}31m\u{202E}".into();
        let result = ScanResult {
            root: "r\u{1b}]0;x\u{7}".into(),
            files_scanned: 1,
            findings: vec![bad],
            ..Default::default()
        };
        let text = render_human(&result, Hidden::NONE);
        assert!(!text.contains('\u{1b}') && !text.contains('\r'), "{text:?}");
        assert!(!text.contains('\u{9b}') && !text.contains('\u{7}') && !text.contains('\u{202E}'));
        assert_eq!(text.lines().count(), 4, "{text:?}");
        assert!(
            text.contains("x<U+001B>[2J<U+001B>[H<U+000A>No findings."),
            "{text}"
        );
        assert_eq!(terminal_safe("a\u{85}b\u{E0041}"), "a<U+0085>b<U+E0041>");
    }

    #[test]
    fn min_severity_filter_counts_what_it_hides() {
        let repo = || Origin::Repository;
        let mut result = ScanResult {
            root: "r".into(),
            files_scanned: 4,
            findings: vec![
                f("PG-A-001", Severity::Critical, "a", None, repo()),
                f("PG-B-001", Severity::High, "b", None, repo()),
                f("PG-C-001", Severity::Medium, "c", None, repo()),
                f("PG-D-001", Severity::Low, "d", None, repo()),
                f("PG-E-001", Severity::Info, "e", None, repo()),
            ],
            ..Default::default()
        };
        let none = retain_min_severity(&mut result.clone(), Severity::Info);
        assert_eq!(none.count, 0);

        let hidden = retain_min_severity(&mut result, Severity::High);
        assert_eq!(
            hidden,
            Hidden {
                count: 3,
                below: Severity::High
            }
        );
        let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["PG-A-001", "PG-B-001"]);
        let text = render_human(&result, hidden);
        assert_eq!(
            text.lines().last().unwrap(),
            "2 finding(s) (1 critical, 1 high; 3 below high not shown) in 4 scanned file(s) in r."
        );

        let mut lower_only = ScanResult {
            root: "r".into(),
            files_scanned: 2,
            findings: vec![
                f("PG-D-001", Severity::Low, "d", None, repo()),
                f("PG-E-001", Severity::Info, "e", None, repo()),
            ],
            ..Default::default()
        };
        let hidden = retain_min_severity(&mut lower_only, Severity::Critical);
        assert!(lower_only.findings.is_empty());
        assert_eq!(
            render_human(&lower_only, hidden),
            "No findings at or above critical (2 below critical not shown). Scanned 2 file(s) in r.\n"
        );
    }

    #[test]
    fn human_report_without_findings() {
        let result = ScanResult {
            root: "r".into(),
            files_scanned: 2,
            findings: vec![],
            ..Default::default()
        };
        assert_eq!(
            render_human(&result, Hidden::NONE),
            "No findings. Scanned 2 file(s) in r.\n"
        );
    }
}
