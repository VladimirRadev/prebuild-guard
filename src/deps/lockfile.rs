//! Lock file parsing: Cargo.lock (format versions 1 to 4) and package-lock.json
//! (lockfileVersion 2 and 3, the `packages` map). Parsing never touches the network.

use super::integrity::Integrity;
use crate::model::Ecosystem;
use serde::Deserialize;
use std::collections::HashMap;

const CRATES_IO_GIT_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE_INDEX: &str = "sparse+https://index.crates.io/";
const NPM_REGISTRY_PREFIX: &str = "https://registry.npmjs.org/";

/// Where a locked package comes from, and therefore what the dependency scan does with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    /// Download `url` (HTTPS, crates.io or registry.npmjs.org) and verify it against `integrity`.
    Registry { url: String, integrity: Integrity },
    /// Git, file, or another host: not downloaded (PG-DEP-001). `description` is the message.
    External { description: String },
    /// A registry package that cannot be verified (PG-DEP-002). `reason` is the message.
    NotScannable { reason: String },
    /// A path, workspace, link or bundled package: its files are covered by another scan.
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPackage {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    /// 1-based line of the package entry in the lock file, when it can be found.
    pub line: Option<u32>,
    pub source: PackageSource,
    /// package-lock.json `"hasInstallScript": true` (PG-DEP-003). Always false for Cargo.
    pub has_install_script: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// The file is not valid TOML / JSON or has the wrong shape. The scan fails closed.
    #[error("{0}")]
    Parse(String),
    /// A valid file in a format this scanner does not read (reported as PG-DEP-002).
    #[error("{0}")]
    Unsupported(String),
}

#[derive(Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
    #[serde(default)]
    metadata: Option<toml::Table>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
}

/// Parses Cargo.lock. Every `[[package]]` is returned; path packages are `Local`.
pub fn parse_cargo_lock(text: &str) -> Result<Vec<LockedPackage>, LockError> {
    // The message only, never the source snippet: the file comes from an untrusted repository.
    let file: CargoLockFile = toml::from_str(text).map_err(|e| {
        LockError::Parse(format!(
            "Cargo.lock is not a valid lock file: {}",
            e.message()
        ))
    })?;
    let lines = cargo_lock_lines(text);
    let metadata = file.metadata.unwrap_or_default();
    let mut out = Vec::with_capacity(file.package.len());
    for pkg in file.package {
        let line = lines.get(&(pkg.name.clone(), pkg.version.clone())).copied();
        let source = match pkg.source.as_deref() {
            None => PackageSource::Local,
            Some(src) => {
                // Format v1 keeps checksums in `[metadata]`.
                let v1_key = format!("checksum {} {} ({src})", pkg.name, pkg.version);
                let checksum = pkg.checksum.clone().or_else(|| {
                    metadata
                        .get(&v1_key)
                        .and_then(|v| v.as_str().map(String::from))
                });
                cargo_source(&pkg.name, &pkg.version, src, checksum.as_deref())
            }
        };
        out.push(LockedPackage {
            ecosystem: Ecosystem::Cargo,
            name: pkg.name,
            version: pkg.version,
            line,
            source,
            has_install_script: false,
        });
    }
    Ok(out)
}

fn cargo_source(name: &str, version: &str, src: &str, checksum: Option<&str>) -> PackageSource {
    if src == CRATES_IO_GIT_INDEX || src == CRATES_IO_SPARSE_INDEX {
        if !valid_crate_name(name) || !valid_version(version) {
            return PackageSource::NotScannable {
                reason: "not scanned: invalid crate name or version in Cargo.lock".to_string(),
            };
        }
        return match checksum {
            None => PackageSource::NotScannable {
                reason: "not scanned: no checksum in Cargo.lock".to_string(),
            },
            Some(sum) => match Integrity::from_sha256_hex(sum) {
                Some(integrity) => PackageSource::Registry {
                    url: format!("https://static.crates.io/crates/{name}/{name}-{version}.crate"),
                    integrity,
                },
                None => PackageSource::NotScannable {
                    reason: "not scanned: the Cargo.lock checksum is not 64 hex characters"
                        .to_string(),
                },
            },
        };
    }
    let description = if let Some(url) = src.strip_prefix("git+") {
        format!("git dependency from {}, not fetched", url_host(url))
    } else if let Some(url) = src
        .strip_prefix("registry+")
        .or_else(|| src.strip_prefix("sparse+"))
    {
        format!(
            "dependency from the registry at {}, not fetched",
            url_host(url)
        )
    } else {
        format!("dependency from source `{}`, not fetched", clean(src, 120))
    };
    PackageSource::External { description }
}

/// Maps (name, version) to the line of `name = "..."` in each `[[package]]`.
fn cargo_lock_lines(text: &str) -> HashMap<(String, String), u32> {
    let mut out = HashMap::new();
    let mut last_name: Option<(String, u32)> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let lineno = idx as u32 + 1;
        if let Some(v) = quoted_value(line, "name") {
            last_name = Some((v.to_string(), lineno));
        } else if let Some(v) = quoted_value(line, "version") {
            if let Some((name, at)) = last_name.take() {
                out.entry((name, v.to_string())).or_insert(at);
            }
        } else if line.starts_with('[') {
            last_name = None;
        }
    }
    out
}

fn quoted_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line
        .strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

/// Parses package-lock.json / npm-shrinkwrap.json with lockfileVersion 2 or 3.
/// Every entry of `packages` except the root (`""`) is returned.
pub fn parse_package_lock(text: &str) -> Result<Vec<LockedPackage>, LockError> {
    let doc: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| LockError::Parse(format!("package-lock.json is not valid JSON: {e}")))?;
    let version = doc.get("lockfileVersion").and_then(|v| v.as_u64());
    let Some(packages) = doc.get("packages").and_then(|v| v.as_object()) else {
        return Err(LockError::Unsupported(format!(
            "not scanned: package-lock.json lockfileVersion {} has no `packages` map; \
             regenerate it with npm 7 or newer (lockfileVersion 2 or 3)",
            version.map_or_else(|| "(missing)".to_string(), |v| v.to_string())
        )));
    };
    let lines = package_lock_lines(text);
    let mut out = Vec::new();
    for (key, entry) in packages {
        if key.is_empty() {
            continue;
        }
        let Some(entry) = entry.as_object() else {
            return Err(LockError::Parse(format!(
                "package-lock.json entry `{}` is not an object",
                clean(key, 120)
            )));
        };
        let str_field = |k: &str| entry.get(k).and_then(|v| v.as_str());
        let flag = |k: &str| entry.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
        let installed_name = installed_name(key);
        let name = str_field("name")
            .map(str::to_string)
            .or_else(|| installed_name.map(str::to_string))
            .unwrap_or_else(|| key.clone());
        let version = str_field("version").unwrap_or("").to_string();

        let source = if installed_name.is_none() || flag("link") {
            // A workspace or linked folder of the repository itself.
            PackageSource::Local
        } else if flag("inBundle") || flag("bundled") {
            // Shipped inside the parent's tarball, which is scanned with its node_modules.
            PackageSource::Local
        } else if !valid_npm_name(&name) || !valid_version(&version) {
            PackageSource::NotScannable {
                reason: "not scanned: invalid package name or version in package-lock.json"
                    .to_string(),
            }
        } else {
            npm_source(str_field("resolved"), str_field("integrity"))
        };
        out.push(LockedPackage {
            ecosystem: Ecosystem::Npm,
            name,
            version,
            line: lines.get(key.as_str()).copied(),
            source,
            has_install_script: flag("hasInstallScript"),
        });
    }
    Ok(out)
}

/// `node_modules/a/node_modules/@s/b` -> `@s/b`. None for keys outside any node_modules.
fn installed_name(key: &str) -> Option<&str> {
    const NM: &str = "node_modules/";
    let at = key.rfind(NM)?;
    if at != 0 && !key[..at].ends_with('/') {
        return None;
    }
    let name = &key[at + NM.len()..];
    (!name.is_empty()).then_some(name)
}

fn npm_source(resolved: Option<&str>, integrity: Option<&str>) -> PackageSource {
    let Some(resolved) = resolved else {
        return PackageSource::NotScannable {
            reason: "not scanned: no `resolved` URL in package-lock.json".to_string(),
        };
    };
    if resolved.starts_with(NPM_REGISTRY_PREFIX) {
        return match integrity.map(Integrity::parse_sri) {
            None => PackageSource::NotScannable {
                reason: "not scanned: no `integrity` value in package-lock.json".to_string(),
            },
            Some(Err(reason)) => PackageSource::NotScannable { reason },
            Some(Ok(integrity)) => PackageSource::Registry {
                url: resolved.to_string(),
                integrity,
            },
        };
    }
    let description = if let Some(rest) = resolved
        .strip_prefix("git+")
        .or_else(|| resolved.strip_prefix("git://"))
    {
        format!("git dependency from {}, not fetched", url_host(rest))
    } else if let Some(rest) = ["github:", "gitlab:", "bitbucket:", "gist:"]
        .iter()
        .find_map(|p| resolved.strip_prefix(p).map(|r| (p, r)))
    {
        format!(
            "git dependency from {} ({}), not fetched",
            rest.0.trim_end_matches(':'),
            clean(rest.1, 120)
        )
    } else if let Some(path) = resolved.strip_prefix("file:") {
        format!("local file dependency `{}`, not fetched", clean(path, 120))
    } else if let Some(rest) = resolved.strip_prefix("http://") {
        format!(
            "dependency from http://{} (not HTTPS), not fetched",
            url_host(rest)
        )
    } else if let Some(rest) = resolved.strip_prefix("https://") {
        format!("dependency from {}, not fetched", url_host(rest))
    } else {
        format!(
            "dependency from source `{}`, not fetched",
            clean(resolved, 120)
        )
    };
    PackageSource::External { description }
}

/// Maps each `"<key>": {` line of package-lock.json to its line number (first occurrence).
fn package_lock_lines(text: &str) -> HashMap<&str, u32> {
    let mut out = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let Some(rest) = raw.trim_start().strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        let (key, after) = rest.split_at(end);
        let opens_object = after[1..]
            .trim_start()
            .strip_prefix(':')
            .is_some_and(|v| v.trim_start().starts_with('{'));
        if opens_object {
            out.entry(key).or_insert(idx as u32 + 1);
        }
    }
    out
}

/// The host of `scheme://[user@]host[:port]/...` (the scheme is optional). For display only.
pub(crate) fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        host_port.split_inclusive(']').next().unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if host.is_empty() {
        "an unknown host".to_string()
    } else {
        clean(host, 100)
    }
}

/// Single line, printable, at most `max` characters: lock file text is untrusted.
pub(crate) fn clean(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(max)
        .collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

/// crates.io names: ASCII letters, digits, `-` and `_`, at most 64 characters.
pub(crate) fn valid_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// npm names: an optional `@scope/` and a name; letters, digits, `-._~`; no leading dot.
pub(crate) fn valid_npm_name(name: &str) -> bool {
    fn part(p: &str) -> bool {
        !p.is_empty()
            && !p.starts_with('.')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    }
    if name.len() > 214 {
        return false;
    }
    match name.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, rest)) => part(scope) && part(rest),
            None => false,
        },
        None => part(name),
    }
}

/// SemVer-shaped: letters, digits, `.`, `+`, `-`; no leading dot; at most 128 characters.
pub(crate) fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && !version.starts_with('.')
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}
