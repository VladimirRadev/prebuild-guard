//! Regex rule packs (`rules/*.toml`) and the analyzer that applies them.
//!
//! A pack is a TOML file with `[[rule]]` entries:
//!
//! ```toml
//! [[rule]]
//! id = "PG-SHELL-001"
//! title = "Download piped into a shell"
//! severity = "high"                 # info | low | medium | high | critical
//! kinds = ["shell", "package_json"] # optional; FileKind names in snake_case
//! paths = ["**/Makefile"]           # optional globs, relative to the scan root
//! pattern = '(?i)\bcurl\b[^\n|]{0,300}\|\s*sh\b'
//! message = "Fetches remote code and runs it in a shell."
//! skip_comment_lines = false        # optional; true ignores matches on comment lines
//! ```
//!
//! A rule applies to a text file when the file's kind is listed in `kinds` OR its path matches
//! one of `paths`. When both are omitted, the rule applies to every text file. In path globs,
//! `*` stays inside one directory and `**` crosses directories. Each rule reports at most
//! [`MAX_FINDINGS_PER_RULE_PER_FILE`] matches per file.

pub mod text;

use crate::model::{Analyzer, FileKind, Finding, Location, ScanContext, ScannedFile, Severity};
use anyhow::Context;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DEFAULT_PACK: &str = include_str!("../../rules/default.toml");
const SOLANA_PACK: &str = include_str!("../../rules/solana.toml");

/// A regex rule reports at most this many matches in one file.
pub const MAX_FINDINGS_PER_RULE_PER_FILE: usize = 20;

/// Metadata of one rule, for `prebuild-guard rules` and the SARIF `tool.driver.rules` list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMeta {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
}

impl RuleMeta {
    pub fn new(id: &str, severity: Severity, title: &str, description: &str) -> Self {
        Self {
            id: id.to_string(),
            severity,
            title: title.to_string(),
            description: description.to_string(),
        }
    }
}

/// One `[[rule]]` entry as written in a TOML pack.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default)]
    pub kinds: Option<Vec<FileKind>>,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    pub pattern: String,
    pub message: String,
    /// Ignore matches on lines whose first non-space characters are `//`, `#`, `*` or `/*`.
    #[serde(default)]
    pub skip_comment_lines: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackFile {
    #[serde(default)]
    rule: Vec<RuleDef>,
}

/// A compiled rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub def: RuleDef,
    regex: Regex,
    paths: Option<GlobSet>,
}

impl Rule {
    /// Compile a rule definition.
    pub fn compile(def: RuleDef) -> anyhow::Result<Self> {
        anyhow::ensure!(!def.id.trim().is_empty(), "rule with an empty id");
        let regex = RegexBuilder::new(&def.pattern)
            .size_limit(64 << 20)
            .build()
            .with_context(|| format!("rule {}: invalid pattern", def.id))?;
        let paths = match &def.paths {
            None => None,
            Some(globs) => Some(
                build_globset(globs).with_context(|| format!("rule {}: invalid glob", def.id))?,
            ),
        };
        Ok(Self { def, regex, paths })
    }

    /// True when this rule targets `file` (see the module docs for the kinds/paths semantics).
    pub fn targets(&self, file: &ScannedFile<'_>) -> bool {
        if file.text.is_none() {
            return false;
        }
        if self.def.kinds.is_none() && self.paths.is_none() {
            return true;
        }
        let kind_hit = self
            .def
            .kinds
            .as_ref()
            .is_some_and(|kinds| kinds.contains(&file.kind));
        let path_hit = self
            .paths
            .as_ref()
            .is_some_and(|set| set.is_match(file.rel_path));
        kind_hit || path_hit
    }

    pub fn meta(&self) -> RuleMeta {
        RuleMeta::new(
            &self.def.id,
            self.def.severity,
            &self.def.title,
            &self.def.message,
        )
    }

    /// The findings of this rule in one file.
    pub fn findings(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        let Some(text) = file.text else {
            return Vec::new();
        };
        self.regex
            .find_iter(text)
            .filter(|m| !m.is_empty())
            .filter(|m| {
                !(self.def.skip_comment_lines && is_comment_line(text::line_at(text, m.start())))
            })
            .take(MAX_FINDINGS_PER_RULE_PER_FILE)
            .map(|m| {
                let (line, column) = text::line_col(text, m.start());
                Finding {
                    rule_id: self.def.id.clone(),
                    severity: self.def.severity,
                    title: self.def.title.clone(),
                    message: self.def.message.clone(),
                    location: Location {
                        path: file.rel_path.to_string(),
                        line: Some(line),
                        column: Some(column),
                    },
                    snippet: Some(text::snippet_at(text, m.start())),
                    origin: ctx.origin.clone(),
                }
            })
            .collect()
    }
}

/// A line whose first non-space characters are `//`, `#`, `*` or `/*`.
pub fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*")
}

/// Build a glob set in which `*` does not cross `/` and `**` does.
pub fn build_globset(globs: &[String]) -> anyhow::Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for g in globs {
        builder.add(
            GlobBuilder::new(g)
                .literal_separator(true)
                .build()
                .with_context(|| format!("glob {g:?}"))?,
        );
    }
    Ok(builder.build()?)
}

/// A set of compiled regex rules.
#[derive(Debug, Clone, Default)]
pub struct RulePack {
    pub rules: Vec<Rule>,
}

impl RulePack {
    /// `rules/default.toml` + `rules/solana.toml`, embedded at build time.
    pub fn builtin() -> Self {
        let mut pack = Self::from_toml_str(DEFAULT_PACK).expect("rules/default.toml is valid");
        pack.extend(Self::from_toml_str(SOLANA_PACK).expect("rules/solana.toml is valid"));
        pack
    }

    /// Parse and compile a TOML pack.
    pub fn from_toml_str(src: &str) -> anyhow::Result<Self> {
        let file: PackFile = toml::from_str(src).context("invalid rule pack")?;
        let rules = file
            .rule
            .into_iter()
            .map(Rule::compile)
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Self { rules })
    }

    /// Read, parse and compile a TOML pack file.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let src = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read rule pack {}", path.display()))?;
        Self::from_toml_str(&src).with_context(|| format!("rule pack {}", path.display()))
    }

    /// Append the rules of `other`.
    pub fn extend(&mut self, other: RulePack) {
        self.rules.extend(other.rules);
    }

    /// Metadata of every rule in the pack, in pack order.
    pub fn metas(&self) -> Vec<RuleMeta> {
        self.rules.iter().map(Rule::meta).collect()
    }
}

/// The rule metadata of every built-in source, in source order, duplicates included.
fn builtin_rule_meta_unchecked() -> Vec<RuleMeta> {
    let mut out = RulePack::builtin().metas();
    out.extend(crate::analyze::repo::rules());
    out.extend(crate::analyze::rust_build::rules());
    out.extend(crate::analyze::js::rules());
    out.extend(crate::deps::rules());
    out
}

/// Every built-in rule: the regex packs plus the structural analyzers' rules, sorted by id.
pub fn all_rule_meta() -> Vec<RuleMeta> {
    let mut out = builtin_rule_meta_unchecked();
    let mut seen = std::collections::HashSet::new();
    out.retain(|m| seen.insert(m.id.clone()));
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Applies every rule of a pack to the files it targets.
pub struct RegexAnalyzer {
    pack: RulePack,
}

impl RegexAnalyzer {
    pub fn new(pack: RulePack) -> Self {
        Self { pack }
    }
}

impl Analyzer for RegexAnalyzer {
    fn id(&self) -> &'static str {
        "regex_rules"
    }

    fn applies_to(&self, file: &ScannedFile<'_>, _ctx: &ScanContext) -> bool {
        file.text.is_some() && !self.pack.rules.is_empty()
    }

    fn analyze(&self, file: &ScannedFile<'_>, ctx: &ScanContext) -> Vec<Finding> {
        self.pack
            .rules
            .iter()
            .filter(|r| r.targets(file))
            .flat_map(|r| r.findings(file, ctx))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Origin;

    fn ctx() -> ScanContext {
        ScanContext {
            root: ".".into(),
            origin: Origin::Repository,
            proc_macro_dirs: Vec::new(),
            lifecycle_script_targets: Vec::new(),
            build_time_files: Vec::new(),
        }
    }

    fn file<'a>(rel_path: &'a str, kind: FileKind, text: &'a str) -> ScannedFile<'a> {
        ScannedFile {
            rel_path,
            kind,
            text: Some(text),
            bytes: text.as_bytes(),
        }
    }

    const PACK: &str = r#"
[[rule]]
id = "PG-TEST-001"
title = "t"
severity = "medium"
kinds = ["shell"]
paths = ["**/Makefile"]
pattern = 'XYZ'
message = "m"
"#;

    #[test]
    fn builtin_packs_parse_and_ids_are_well_formed() {
        let pack = RulePack::builtin();
        assert!(!pack.rules.is_empty());
        let id = Regex::new(r"^PG-[A-Z]+-\d{3}$").unwrap();
        for r in &pack.rules {
            assert!(id.is_match(&r.def.id), "bad id {}", r.def.id);
        }
    }

    #[test]
    fn kinds_and_paths_are_or_ed() {
        let pack = RulePack::from_toml_str(PACK).unwrap();
        let rule = &pack.rules[0];
        assert!(rule.targets(&file("a.sh", FileKind::Shell, "")));
        assert!(rule.targets(&file("Makefile", FileKind::Text, "")));
        assert!(rule.targets(&file("x/y/Makefile", FileKind::Text, "")));
        assert!(!rule.targets(&file("a.txt", FileKind::Text, "")));
    }

    #[test]
    fn rule_without_kinds_or_paths_targets_every_text_file() {
        let pack = RulePack::from_toml_str(
            "[[rule]]\nid='PG-TEST-002'\ntitle='t'\nseverity='low'\npattern='a'\nmessage='m'\n",
        )
        .unwrap();
        assert!(pack.rules[0].targets(&file("x.anything", FileKind::Text, "")));
        let bin = ScannedFile {
            rel_path: "b",
            kind: FileKind::Binary,
            text: None,
            bytes: b"a",
        };
        assert!(!pack.rules[0].targets(&bin));
    }

    #[test]
    fn analyzer_reports_line_column_and_snippet() {
        let pack = RulePack::from_toml_str(PACK).unwrap();
        let a = RegexAnalyzer::new(pack);
        let f = file("a.sh", FileKind::Shell, "one\n  two XYZ\n");
        let found = a.analyze(&f, &ctx());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].location.line, Some(2));
        assert_eq!(found[0].location.column, Some(7));
        assert_eq!(found[0].snippet.as_deref(), Some("two XYZ"));
        assert_eq!(found[0].severity, Severity::Medium);
    }

    #[test]
    fn skip_comment_lines_drops_matches_on_comment_lines() {
        let pack = RulePack::from_toml_str(
            "[[rule]]\nid='PG-TEST-003'\ntitle='t'\nseverity='low'\npattern='XYZ'\nmessage='m'\nskip_comment_lines=true\n",
        )
        .unwrap();
        let a = RegexAnalyzer::new(pack);
        let f = file(
            "a.rs",
            FileKind::RustSource,
            "// XYZ\n  # XYZ\n * XYZ\n/* XYZ */\nlet a = XYZ; // XYZ\n",
        );
        let found = a.analyze(&f, &ctx());
        let lines: Vec<_> = found.iter().map(|f| f.location.line).collect();
        assert_eq!(lines, vec![Some(5), Some(5)]);
        assert!(is_comment_line("   //x") && !is_comment_line("x // y"));
    }

    #[test]
    fn invalid_packs_are_errors() {
        assert!(RulePack::from_toml_str("[[rule]]\nid = 1\n").is_err());
        assert!(RulePack::from_toml_str(
            "[[rule]]\nid='X'\ntitle='t'\nseverity='bad'\npattern='a'\nmessage='m'\n"
        )
        .is_err());
        assert!(RulePack::from_toml_str(
            "[[rule]]\nid='X'\ntitle='t'\nseverity='low'\npattern='('\nmessage='m'\n"
        )
        .is_err());
        assert!(RulePack::from_toml_str(
            "[[rule]]\nid='X'\ntitle='t'\nseverity='low'\npattern='a'\nmessage='m'\nextra=1\n"
        )
        .is_err());
    }

    #[test]
    fn no_two_builtin_rules_share_an_id() {
        let mut seen = std::collections::HashMap::new();
        for m in builtin_rule_meta_unchecked() {
            if let Some(prev) = seen.insert(m.id.clone(), m.title.clone()) {
                panic!(
                    "rule id {} is used twice: {:?} and {:?}",
                    m.id, prev, m.title
                );
            }
        }
    }

    #[test]
    fn all_rule_meta_is_sorted_and_unique() {
        let metas = all_rule_meta();
        let ids: Vec<_> = metas.iter().map(|m| m.id.clone()).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids, sorted);
    }
}
