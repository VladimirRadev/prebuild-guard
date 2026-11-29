//! prebuild-guard: a static scanner that runs before `cargo build` / `npm install` on an untrusted
//! repository and flags code that steals keys or plants malware. It never executes, builds,
//! installs or evaluates anything it scans.

pub mod analyze;
pub mod deps;
pub mod model;
pub mod report;
pub mod rules;
pub mod scan;
