//! Analyzer registry.

pub mod js;
pub mod repo;
pub mod rust_build;

use crate::model::Analyzer;
use crate::rules::RulePack;
use crate::scan::context::Manifests;

/// Every analyzer: the regex rule analyzer over `pack`, the repository structure analyzers,
/// the Rust build analyzer and the JavaScript analyzer.
pub fn all_analyzers(pack: RulePack) -> Vec<Box<dyn Analyzer>> {
    scan_analyzers(pack, &Manifests::default())
}

/// [`all_analyzers`] for one scan: the structure analyzers also get the facts read from the
/// scanned folder's manifests (for example the files that IDE tasks run).
pub fn scan_analyzers(pack: RulePack, manifests: &Manifests) -> Vec<Box<dyn Analyzer>> {
    let mut out: Vec<Box<dyn Analyzer>> = vec![Box::new(crate::rules::RegexAnalyzer::new(pack))];
    out.extend(repo::analyzers_for(manifests));
    out.push(Box::new(rust_build::RustBuildAnalyzer));
    out.push(Box::new(js::JsAnalyzer));
    out
}
