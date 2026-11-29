//! SARIF 2.1.0 output: one run, `tool.driver.name = "prebuild-guard"`, the rule list in
//! `tool.driver.rules` and one result per finding.

use crate::model::{Finding, Severity};
use crate::rules::{all_rule_meta, RuleMeta};
use crate::scan::ScanResult;
use serde_json::{json, Value};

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

fn result_json(f: &Finding, rule_index: usize) -> Value {
    let mut physical = json!({
        "artifactLocation": { "uri": encode_uri(&f.location.path), "uriBaseId": "%SRCROOT%" },
    });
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
    json!({
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": sarif_level(f.severity),
        "message": { "text": f.message },
        "locations": [ { "physicalLocation": physical } ],
        "properties": {
            "severity": severity_name(f.severity),
            "title": f.title,
            "origin": f.origin,
        },
    })
}

/// SARIF 2.1.0 with one run.
pub fn render_sarif(result: &ScanResult) -> String {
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
            result_json(f, idx)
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

    #[test]
    fn levels() {
        assert_eq!(sarif_level(Severity::Critical), "error");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Info), "note");
    }
}
