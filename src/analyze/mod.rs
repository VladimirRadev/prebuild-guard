//! Analyzer registry.

pub mod js;
pub mod repo;
pub mod rust_build;

use crate::model::Analyzer;
use crate::rules::RulePack;

/// Every analyzer: the regex rule analyzer over `pack`, the repository structure analyzers,
/// the Rust build analyzer and the JavaScript analyzer.
pub fn all_analyzers(pack: RulePack) -> Vec<Box<dyn Analyzer>> {
    let mut out: Vec<Box<dyn Analyzer>> = vec![Box::new(crate::rules::RegexAnalyzer::new(pack))];
    out.extend(repo::analyzers());
    out.push(Box::new(rust_build::RustBuildAnalyzer));
    out.push(Box::new(js::JsAnalyzer));
    out
}
