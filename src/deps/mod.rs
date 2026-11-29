//! Dependency source scanning (`--deps`).
//!
//! Reads the repository's `Cargo.lock` and `package-lock.json` (or `npm-shrinkwrap.json`, which
//! npm installs from when it exists), downloads each registry package
//! (crates.io, registry.npmjs.org), verifies it against the lock file checksum, extracts it
//! safely into a cache and scans the extracted files with the same analyzers as the repository.
//! Nothing is built, installed or executed.

pub mod extract;
pub mod fetch;
pub mod integrity;
pub mod lockfile;

pub use fetch::{Fetcher, HttpFetcher};

use crate::model::{Ecosystem, Finding, Location, Origin, Severity};
use crate::rules::RuleMeta;
use crate::scan::{LockEntry, ScanOptions, ScanResult};
use extract::{extract_tar_gz, ExtractError, Limits, Strip};
use integrity::Integrity;
use lockfile::{parse_cargo_lock, parse_package_lock, LockError, LockedPackage, PackageSource};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;

pub struct DepsOptions {
    pub cache_dir: PathBuf,
    pub offline: bool,
    pub max_packages: usize,
    pub concurrency: usize,
}

impl Default for DepsOptions {
    fn default() -> Self {
        let home = home_dir().unwrap_or_else(std::env::temp_dir);
        Self {
            cache_dir: home.join(".cache").join("prebuild-guard").join("deps"),
            offline: false,
            max_packages: 2000,
            concurrency: 8,
        }
    }
}

const RULES: &[(&str, Severity, &str, &str)] = &[
    (
        "PG-DEP-001",
        Severity::Medium,
        "Dependency from a non-registry source, not fetched",
        "A Cargo.lock, package-lock.json or npm-shrinkwrap.json entry comes from git, a local file, plain HTTP or a \
         host other than crates.io / registry.npmjs.org. Its code is not downloaded or scanned; \
         review that source by hand before building.",
    ),
    (
        "PG-DEP-002",
        Severity::Low,
        "Dependency not scanned",
        "A registry dependency could not be checked: the download failed, the lock file has no \
         usable checksum (or only sha1), the name or version is invalid, the lock file format is \
         unsupported (yarn.lock, pnpm-lock.yaml, bun.lock, or a lock file below the root), or the \
         package is beyond the max_packages cap. The message gives the reason.",
    ),
    (
        "PG-DEP-003",
        Severity::Medium,
        "Dependency declares an install script",
        "package-lock.json marks this package with hasInstallScript: npm runs its preinstall, \
         install or postinstall script during `npm install`. Review the script or install with \
         --ignore-scripts.",
    ),
    (
        "PG-DEP-004",
        Severity::High,
        "Suspicious archive entry",
        "The dependency archive contains an entry that a normal package never needs: an absolute \
         path, a `..` component, a symbolic or hard link, a device node, a FIFO, a duplicate \
         path, or data that cannot be read as tar.gz. The entry was not extracted.",
    ),
    (
        "PG-DEP-005",
        Severity::High,
        "Checksum mismatch",
        "The downloaded archive does not match the checksum in the lock file. The package was \
         not extracted or scanned. The registry, a proxy or the lock file has been tampered with.",
    ),
    (
        "PG-DEP-006",
        Severity::Medium,
        "Dependency archive too large, not scanned",
        "The archive is larger than 50 MB uncompressed or has more than 20,000 entries. It was \
         not scanned.",
    ),
    (
        "PG-DEP-007",
        Severity::Info,
        "Dependencies not scanned (offline, not cached)",
        "With --offline only the local cache and ~/.cargo/registry/src are used. The listed \
         packages are in neither, so they were not scanned.",
    ),
];

/// Metadata of the rules this module reports (for `prebuild-guard rules` and SARIF).
pub fn rules() -> Vec<RuleMeta> {
    RULES
        .iter()
        .map(|(id, severity, title, description)| RuleMeta {
            id: id.to_string(),
            severity: *severity,
            title: title.to_string(),
            description: description.to_string(),
        })
        .collect()
}

/// Scans the dependencies named in `<root>/Cargo.lock` and `<root>/package-lock.json`, over the
/// network unless `deps_opts.offline` is set.
pub fn scan_dependencies(
    root: &Path,
    scan_opts: &ScanOptions,
    deps_opts: &DepsOptions,
) -> anyhow::Result<ScanResult> {
    let fetcher = HttpFetcher::new();
    let registry_src = cargo_home().map(|h| h.join("registry").join("src"));
    scan_dependencies_with(
        root,
        scan_opts,
        deps_opts,
        &fetcher,
        registry_src.as_deref(),
    )
}

/// `scan_dependencies` with an explicit fetcher and Cargo registry source directory
/// (`$CARGO_HOME/registry/src`, read only, used in offline mode). Tests pass fakes here.
pub fn scan_dependencies_with(
    root: &Path,
    scan_opts: &ScanOptions,
    deps_opts: &DepsOptions,
    fetcher: &dyn Fetcher,
    cargo_registry_src: Option<&Path>,
) -> anyhow::Result<ScanResult> {
    let mut findings = unsupported_lock_files(root, scan_opts)?;
    let mut jobs: Vec<Job> = Vec::new();
    let mut seen = HashSet::new();

    // npm installs from npm-shrinkwrap.json when it exists and ignores package-lock.json.
    let npm_lock = if fs::symlink_metadata(root.join(NPM_SHRINKWRAP)).is_ok() {
        NPM_SHRINKWRAP
    } else {
        NPM_LOCK
    };
    for (lock_name, ecosystem) in [(CARGO_LOCK, Ecosystem::Cargo), (npm_lock, Ecosystem::Npm)] {
        let cap = scan_opts.max_manifest_bytes.max(scan_opts.max_file_bytes);
        let text = match read_lock_file(&root.join(lock_name), lock_name, cap)? {
            LockText::Absent => continue,
            LockText::Refused(reason) => {
                findings.push(finding(
                    "PG-DEP-002",
                    reason,
                    lock_name,
                    None,
                    Origin::Repository,
                ));
                continue;
            }
            LockText::Text(text) => text,
        };
        let parsed = match ecosystem {
            Ecosystem::Cargo => parse_cargo_lock(&text),
            Ecosystem::Npm => parse_package_lock(&text),
        };
        let packages = match parsed {
            Ok(p) => p,
            Err(LockError::Unsupported(reason)) => {
                findings.push(finding(
                    "PG-DEP-002",
                    reason,
                    lock_name,
                    None,
                    Origin::Repository,
                ));
                continue;
            }
            Err(LockError::Parse(msg)) => anyhow::bail!(msg),
        };
        for pkg in packages {
            plan_package(pkg, lock_name, &mut findings, &mut jobs, &mut seen);
        }
    }

    if jobs.len() > deps_opts.max_packages {
        let skipped = jobs.split_off(deps_opts.max_packages);
        let first = &skipped[0];
        findings.push(finding(
            "PG-DEP-002",
            format!(
                "not scanned: {} packages beyond the max_packages cap of {} ({})",
                skipped.len(),
                deps_opts.max_packages,
                name_list(
                    skipped
                        .iter()
                        .map(|j| (j.name.as_str(), j.version.as_str()))
                )
            ),
            first.lock_name,
            None,
            Origin::Repository,
        ));
    }

    let ctx = Ctx {
        fetcher,
        cache_dir: &deps_opts.cache_dir,
        offline: deps_opts.offline,
        cargo_registry_src,
        scan_opts: dependency_scan_options(scan_opts),
    };
    let lock_entries: Vec<LockEntry> = jobs
        .iter()
        .map(|j| LockEntry {
            ecosystem: j.ecosystem,
            name: j.name.clone(),
            version: j.version.clone(),
            lock_file: j.lock_name.to_string(),
            line: j.line,
        })
        .collect();
    let outcomes = run_jobs(&jobs, &ctx, deps_opts.concurrency);

    let mut files_scanned = 0;
    let mut missing: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for (job, outcome) in jobs.iter().zip(outcomes) {
        let outcome = outcome?;
        files_scanned += outcome.files_scanned;
        findings.extend(outcome.findings);
        if outcome.missing_offline {
            missing
                .entry(job.lock_name)
                .or_default()
                .push((job.name.as_str(), job.version.as_str()));
        }
    }
    for (lock_name, pkgs) in missing {
        findings.push(finding(
            "PG-DEP-007",
            format!(
                "{} packages not scanned (offline, not cached): {}",
                pkgs.len(),
                name_list(pkgs.iter().copied())
            ),
            lock_name,
            None,
            Origin::Repository,
        ));
    }

    Ok(ScanResult {
        root: root.display().to_string(),
        files_scanned,
        findings,
        lock_entries,
    })
}

const CARGO_LOCK: &str = "Cargo.lock";
const NPM_LOCK: &str = "package-lock.json";
const NPM_SHRINKWRAP: &str = "npm-shrinkwrap.json";

/// Lock files this scanner does not read: yarn, pnpm and bun lock files anywhere, and Cargo /
/// npm lock files below the root (their packages are not fetched).
const UNSUPPORTED_LOCKS: [&str; 4] = ["yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];

/// PG-DEP-002 for every lock file that is not read: the formats in [`UNSUPPORTED_LOCKS`]
/// anywhere, and Cargo.lock / package-lock.json / npm-shrinkwrap.json below the root. The walk
/// uses the repository scan's rules (excludes, node_modules and build folders skipped).
fn unsupported_lock_files(root: &Path, scan_opts: &ScanOptions) -> anyhow::Result<Vec<Finding>> {
    let exclude = crate::scan::exclude_globset(root, scan_opts)?;
    let walked = crate::scan::walk::walk(
        root,
        &crate::scan::walk::WalkOptions {
            include_node_modules: scan_opts.include_node_modules,
            skip_build_dirs: true,
            exclude: &exclude,
        },
    );
    let mut out = Vec::new();
    for e in walked.entries {
        if e.kind != crate::scan::walk::EntryKind::File {
            continue;
        }
        let (dir, name) = crate::scan::context::split(&e.rel);
        let nested = !dir.is_empty() && [CARGO_LOCK, NPM_LOCK, NPM_SHRINKWRAP].contains(&name);
        if !nested && !UNSUPPORTED_LOCKS.contains(&name) {
            continue;
        }
        let why = if nested {
            "only Cargo.lock, package-lock.json and npm-shrinkwrap.json at the scan root are read"
        } else {
            "only Cargo.lock, package-lock.json and npm-shrinkwrap.json are read"
        };
        out.push(finding(
            "PG-DEP-002",
            format!(
                "not scanned: lock file format not supported; dependencies listed there were not scanned ({why})"
            ),
            &e.rel,
            None,
            Origin::Repository,
        ));
    }
    Ok(out)
}

/// One registry package to fetch (or find in the cache), verify, extract and scan.
struct Job {
    ecosystem: Ecosystem,
    name: String,
    version: String,
    url: String,
    integrity: Integrity,
    lock_name: &'static str,
    line: Option<u32>,
}

impl Job {
    fn origin(&self) -> Origin {
        Origin::Dependency {
            ecosystem: self.ecosystem,
            name: self.name.clone(),
            version: self.version.clone(),
        }
    }

    /// `deps/<ecosystem>/<name>@<version>/`, the prefix of every path inside the package.
    fn prefix(&self) -> String {
        format!(
            "deps/{}/{}@{}/",
            ecosystem_dir(self.ecosystem),
            self.name,
            self.version
        )
    }

    fn lock_finding(&self, id: &str, message: String) -> Finding {
        finding(id, message, self.lock_name, self.line, self.origin())
    }
}

#[derive(Default)]
struct JobOutcome {
    findings: Vec<Finding>,
    files_scanned: u64,
    missing_offline: bool,
}

struct Ctx<'a> {
    fetcher: &'a dyn Fetcher,
    cache_dir: &'a Path,
    offline: bool,
    cargo_registry_src: Option<&'a Path>,
    scan_opts: ScanOptions,
}

/// Turns one lock file entry into findings (PG-DEP-001/002/003) and, for registry packages, a job.
fn plan_package(
    pkg: LockedPackage,
    lock_name: &'static str,
    findings: &mut Vec<Finding>,
    jobs: &mut Vec<Job>,
    seen: &mut HashSet<(Ecosystem, String, String, Vec<u8>)>,
) {
    // Names and versions of non-registry entries are not validated: make them printable.
    let origin = Origin::Dependency {
        ecosystem: pkg.ecosystem,
        name: lockfile::clean(&pkg.name, 214),
        version: lockfile::clean(&pkg.version, 128),
    };
    if pkg.has_install_script {
        findings.push(finding(
            "PG-DEP-003",
            format!(
                "dependency declares an install script: npm runs the preinstall, install or \
                 postinstall script of {}@{} during `npm install`",
                lockfile::clean(&pkg.name, 214),
                lockfile::clean(&pkg.version, 128)
            ),
            lock_name,
            pkg.line,
            origin.clone(),
        ));
    }
    match pkg.source {
        PackageSource::Local => {}
        PackageSource::External { description } => {
            findings.push(finding(
                "PG-DEP-001",
                description,
                lock_name,
                pkg.line,
                origin,
            ));
        }
        PackageSource::NotScannable { reason } => {
            findings.push(finding("PG-DEP-002", reason, lock_name, pkg.line, origin));
        }
        PackageSource::Registry { url, integrity } => {
            let key = (
                pkg.ecosystem,
                pkg.name.clone(),
                pkg.version.clone(),
                integrity.digest.clone(),
            );
            if seen.insert(key) {
                jobs.push(Job {
                    ecosystem: pkg.ecosystem,
                    name: pkg.name,
                    version: pkg.version,
                    url,
                    integrity,
                    lock_name,
                    line: pkg.line,
                });
            }
        }
    }
}

/// Runs every job on `concurrency` scoped threads; results keep the job order.
fn run_jobs(jobs: &[Job], ctx: &Ctx<'_>, concurrency: usize) -> Vec<anyhow::Result<JobOutcome>> {
    let slots: Vec<OnceLock<anyhow::Result<JobOutcome>>> =
        jobs.iter().map(|_| OnceLock::new()).collect();
    let next = AtomicUsize::new(0);
    let threads = concurrency.clamp(1, jobs.len().max(1));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(job) = jobs.get(i) else {
                    break;
                };
                let _ = slots[i].set(run_job(job, ctx));
            });
        }
    });
    slots
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .unwrap_or_else(|| Err(anyhow::anyhow!("dependency job did not run")))
        })
        .collect()
}

fn run_job(job: &Job, ctx: &Ctx<'_>) -> anyhow::Result<JobOutcome> {
    let eco_dir = ctx.cache_dir.join(ecosystem_dir(job.ecosystem));
    let key = format!(
        "{}-{}-{}",
        job.name.replace('/', "+"),
        job.version,
        job.integrity.hex_prefix(12)
    );
    let final_dir = eco_dir.join(&key);
    // The directory name holds only 12 hex characters of the digest; this record next to it
    // holds the full digest, so a planted directory or a prefix collision is never trusted.
    let record = eco_dir.join(format!("{key}.digest"));
    let expected_record = format!(
        "{} {}\n",
        job.integrity.alg.name(),
        hex::encode(&job.integrity.digest)
    );

    // A cache entry is trusted only after a verified, clean extraction wrote its record.
    let cached =
        final_dir.is_dir() && fs::read_to_string(&record).is_ok_and(|text| text == expected_record);
    if cached {
        return scan_package_dir(&final_dir, job, ctx, Vec::new());
    }
    if ctx.offline {
        if job.ecosystem == Ecosystem::Cargo {
            if let Some(dir) = registry_src_dir(ctx.cargo_registry_src, &job.name, &job.version) {
                return scan_package_dir(&dir, job, ctx, Vec::new());
            }
        }
        return Ok(JobOutcome {
            missing_offline: true,
            ..JobOutcome::default()
        });
    }

    let bytes = match ctx.fetcher.get(&job.url) {
        Ok(b) => b,
        Err(e) => {
            return Ok(only(job.lock_finding(
                "PG-DEP-002",
                format!("not scanned: download failed: {e:#}"),
            )))
        }
    };
    if !job.integrity.matches(&bytes) {
        let actual = job.integrity.compute(&bytes);
        return Ok(only(job.lock_finding(
            "PG-DEP-005",
            format!(
                "checksum mismatch: {} expects {} but the archive from {} has {}; the package \
                 is not scanned",
                job.lock_name,
                job.integrity.render(&job.integrity.digest),
                lockfile::url_host(&job.url),
                job.integrity.render(&actual)
            ),
        )));
    }

    fs::create_dir_all(&eco_dir)?;
    let tmp = new_temp_dir(&eco_dir, &key)?;
    let strip = match job.ecosystem {
        Ecosystem::Cargo => Strip::Exact(format!("{}-{}", job.name, job.version)),
        Ecosystem::Npm => Strip::FirstComponent,
    };
    let extracted = extract_tar_gz(&bytes, &tmp, &strip, &Limits::default());
    let report = match extracted {
        Ok(report) => report,
        Err(err) => {
            let _ = fs::remove_dir_all(&tmp);
            return match err {
                ExtractError::TooLarge(msg) => Ok(only(
                    job.lock_finding("PG-DEP-006", format!("{msg}; the package is not scanned")),
                )),
                ExtractError::Invalid(msg) => Ok(only(
                    job.lock_finding("PG-DEP-004", format!("{msg}; the package is not scanned")),
                )),
                ExtractError::Io(msg) => Err(anyhow::anyhow!(msg)),
            };
        }
    };
    let rejected: Vec<Finding> = report
        .rejected
        .iter()
        .map(|r| {
            finding(
                "PG-DEP-004",
                format!("archive entry `{}` skipped: {}", r.path, r.reason),
                &format!("{}{}", job.prefix(), r.path),
                None,
                job.origin(),
            )
        })
        .collect();

    // Not cached when entries were skipped (a later run must report them again) or when the
    // cache slot is taken by a directory without a matching record.
    if !rejected.is_empty() || final_dir.exists() || fs::rename(&tmp, &final_dir).is_err() {
        let out = scan_package_dir(&tmp, job, ctx, rejected);
        let _ = fs::remove_dir_all(&tmp);
        return out;
    }
    // Without the record the entry is only re-downloaded next time, so a failure is ignored.
    let _ = write_atomically(&eco_dir, &record, &expected_record);
    scan_package_dir(&final_dir, job, ctx, Vec::new())
}

/// Writes `text` to a temporary file in `dir`, then renames it onto `path`.
fn write_atomically(dir: &Path, path: &Path, text: &str) -> std::io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".tmp-record-{}-{n}", std::process::id()));
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Scans an extracted package and rebases every finding onto `deps/<eco>/<name>@<version>/`.
fn scan_package_dir(
    dir: &Path,
    job: &Job,
    ctx: &Ctx<'_>,
    mut findings: Vec<Finding>,
) -> anyhow::Result<JobOutcome> {
    let origin = job.origin();
    let result = crate::scan::scan_path(dir, origin.clone(), &ctx.scan_opts)?;
    let prefix = job.prefix();
    findings.extend(result.findings.into_iter().map(|mut f| {
        f.location.path = format!("{prefix}{}", f.location.path.trim_start_matches('/'));
        f.origin = origin.clone();
        f
    }));
    Ok(JobOutcome {
        findings,
        files_scanned: result.files_scanned,
        missing_offline: false,
    })
}

/// The options for a dependency scan. The user's excludes are relative to the repository, and a
/// package's own `.prebuildguardignore` is untrusted, so neither applies. Bundled npm
/// dependencies live in the tarball's node_modules, so it is included.
#[allow(clippy::needless_update)] // fields added to ScanOptions later keep their defaults
fn dependency_scan_options(user: &ScanOptions) -> ScanOptions {
    ScanOptions {
        extra_rule_files: user.extra_rule_files.clone(),
        exclude: Vec::new(),
        include_node_modules: true,
        max_file_bytes: user.max_file_bytes,
        max_manifest_bytes: user.max_manifest_bytes,
        respect_ignore_file: false,
        ..ScanOptions::default()
    }
}

enum LockText {
    Absent,
    /// Present but not read; the reason becomes a PG-DEP-002 message.
    Refused(String),
    Text(String),
}

/// Reads a lock file without following a symbolic link: an untrusted repository could point it
/// at a secret, and parse errors would echo the content. A file above `cap` bytes is refused.
fn read_lock_file(path: &Path, lock_name: &str, cap: u64) -> anyhow::Result<LockText> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LockText::Absent),
        Err(e) => anyhow::bail!("reading {}: {e}", path.display()),
    };
    if meta.file_type().is_symlink() {
        return Ok(LockText::Refused(format!(
            "not scanned: {lock_name} is a symbolic link; it is not followed"
        )));
    }
    if !meta.is_file() {
        return Ok(LockText::Refused(format!(
            "not scanned: {lock_name} is not a regular file"
        )));
    }
    if meta.len() > cap {
        return Ok(LockText::Refused(format!(
            "not scanned: {lock_name} is larger than {cap} bytes"
        )));
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(fs::File::open(path)?, cap + 1),
        &mut bytes,
    )?;
    if bytes.len() as u64 > cap {
        return Ok(LockText::Refused(format!(
            "not scanned: {lock_name} is larger than {cap} bytes"
        )));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{lock_name} is not valid UTF-8"))?;
    Ok(LockText::Text(text))
}

/// `<registry/src>/<index.crates.io-*|github.com-*>/<name>-<version>/`, if it is a real directory.
fn registry_src_dir(src: Option<&Path>, name: &str, version: &str) -> Option<PathBuf> {
    let mut indexes: Vec<PathBuf> = fs::read_dir(src?)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.starts_with("index.crates.io-") || n.starts_with("github.com-")
        })
        .map(|e| e.path())
        .collect();
    indexes.sort();
    indexes.into_iter().find_map(|index| {
        let dir = index.join(format!("{name}-{version}"));
        let meta = fs::symlink_metadata(&dir).ok()?;
        meta.is_dir().then_some(dir)
    })
}

/// A fresh, empty directory next to the cache entries, so the final rename stays on one file system.
fn new_temp_dir(eco_dir: &Path, key: &str) -> anyhow::Result<PathBuf> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_err = None;
    for _ in 0..16 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = eco_dir.join(format!(".tmp-{key}-{}-{n}", std::process::id()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow::anyhow!(
        "creating a temporary directory in {}: {}",
        eco_dir.display(),
        last_err.map_or_else(|| "unknown error".to_string(), |e| e.to_string())
    ))
}

fn only(f: Finding) -> JobOutcome {
    JobOutcome {
        findings: vec![f],
        ..JobOutcome::default()
    }
}

fn finding(id: &str, message: String, path: &str, line: Option<u32>, origin: Origin) -> Finding {
    let (_, severity, title, _) = RULES
        .iter()
        .find(|(rule_id, ..)| *rule_id == id)
        .copied()
        .expect("PG-DEP rule id is listed in RULES");
    Finding {
        rule_id: id.to_string(),
        severity,
        title: title.to_string(),
        message,
        location: Location {
            path: path.to_string(),
            line,
            column: None,
        },
        snippet: None,
        origin,
    }
}

/// `a@1, b@2, …` with at most 50 names.
fn name_list<'a>(pkgs: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    const MAX: usize = 50;
    let all: Vec<String> = pkgs.map(|(n, v)| format!("{n}@{v}")).collect();
    let mut out = all.iter().take(MAX).cloned().collect::<Vec<_>>().join(", ");
    if all.len() > MAX {
        out.push_str(&format!(" and {} more", all.len() - MAX));
    }
    out
}

fn ecosystem_dir(e: Ecosystem) -> &'static str {
    match e {
        Ecosystem::Cargo => "cargo",
        Ecosystem::Npm => "npm",
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".cargo")))
}
