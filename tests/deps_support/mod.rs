//! Shared helpers for the `deps_*` tests: synthetic tar.gz archives, a fake fetcher, hashes.
//! Every archive built here is synthetic and inert; nothing is ever executed.
#![allow(dead_code)]

use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use prebuild_guard::deps::Fetcher;
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// One raw tar entry. The name is written byte for byte into the header, so a test can build
/// entries that the `tar` builder would refuse (`..`, absolute paths).
pub struct RawEntry {
    pub name: Vec<u8>,
    pub kind: tar::EntryType,
    pub data: Vec<u8>,
    pub mode: u32,
    pub link: Option<Vec<u8>>,
}

impl RawEntry {
    pub fn file(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind: tar::EntryType::Regular,
            data: data.to_vec(),
            mode: 0o644,
            link: None,
        }
    }

    pub fn dir(name: &str) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind: tar::EntryType::Directory,
            data: Vec::new(),
            mode: 0o755,
            link: None,
        }
    }

    pub fn symlink(name: &str, target: &str) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind: tar::EntryType::Symlink,
            data: Vec::new(),
            mode: 0o777,
            link: Some(target.as_bytes().to_vec()),
        }
    }

    pub fn hardlink(name: &str, target: &str) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind: tar::EntryType::Link,
            data: Vec::new(),
            mode: 0o644,
            link: Some(target.as_bytes().to_vec()),
        }
    }

    pub fn special(name: &str, kind: tar::EntryType) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            kind,
            data: Vec::new(),
            mode: 0o644,
            link: None,
        }
    }

    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }
}

fn header_for(entry: &RawEntry, size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    {
        let old = header.as_old_mut();
        assert!(
            entry.name.len() < old.name.len(),
            "test entry name too long"
        );
        old.name[..entry.name.len()].copy_from_slice(&entry.name);
        if let Some(link) = &entry.link {
            assert!(link.len() < old.linkname.len(), "test link name too long");
            old.linkname[..link.len()].copy_from_slice(link);
        }
    }
    header.set_entry_type(entry.kind);
    header.set_size(size);
    header.set_mode(entry.mode);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    header
}

/// A gzip-compressed tar archive holding `entries` exactly as given.
pub fn targz(entries: &[RawEntry]) -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = tar::Builder::new(gz);
    for entry in entries {
        let header = header_for(entry, entry.data.len() as u64);
        builder.append(&header, entry.data.as_slice()).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

/// A tar.gz with one regular file of `size` zero bytes, streamed so the test never holds it raw.
pub fn targz_big_file(name: &str, size: u64) -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = tar::Builder::new(gz);
    let entry = RawEntry::file(name, b"");
    let header = header_for(&entry, size);
    builder
        .append(&header, std::io::Read::take(std::io::repeat(0), size))
        .unwrap();
    builder.into_inner().unwrap().finish().unwrap()
}

/// A `.crate`-shaped archive: every file sits under `<name>-<version>/`.
pub fn crate_archive(name: &str, version: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let entries: Vec<RawEntry> = files
        .iter()
        .map(|(path, data)| RawEntry::file(&format!("{name}-{version}/{path}"), data))
        .collect();
    targz(&entries)
}

/// An npm-shaped tarball: every file sits under `package/`.
pub fn npm_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let entries: Vec<RawEntry> = files
        .iter()
        .map(|(path, data)| RawEntry::file(&format!("package/{path}"), data))
        .collect();
    targz(&entries)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn sri_sha512(data: &[u8]) -> String {
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(data))
    )
}

pub fn crate_url(name: &str, version: &str) -> String {
    format!("https://static.crates.io/crates/{name}/{name}-{version}.crate")
}

/// Serves fixed bytes per URL and records every request. Unknown URLs fail like a 404.
#[derive(Default)]
pub struct FakeFetcher {
    files: HashMap<String, Vec<u8>>,
    calls: Mutex<Vec<String>>,
}

impl FakeFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn serve(mut self, url: &str, body: Vec<u8>) -> Self {
        self.files.insert(url.to_string(), body);
        self
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Fetcher for FakeFetcher {
    fn get(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        self.calls.lock().unwrap().push(url.to_string());
        self.files
            .get(url)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("404 Not Found: {url}"))
    }
}

/// A fresh repository directory plus a separate cache directory, both deleted on drop.
pub struct Workspace {
    _tmp: tempfile::TempDir,
    pub repo: PathBuf,
    pub cache: PathBuf,
}

impl Workspace {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(&repo).unwrap();
        Self {
            _tmp: tmp,
            repo,
            cache,
        }
    }

    pub fn write(&self, rel: &str, text: &str) {
        let path = self.repo.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// A scratch directory next to the repository and the cache.
    pub fn scratch(&self, name: &str) -> PathBuf {
        let path = self.repo.parent().unwrap().join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}

/// A Cargo.lock with the repository's own package plus the given crates.io packages.
pub fn cargo_lock(packages: &[(&str, &str, &str)]) -> String {
    let mut out = String::from(
        "# This file is automatically @generated by Cargo.\nversion = 4\n\n\
         [[package]]\nname = \"pgfake-root\"\nversion = \"0.0.0\"\n",
    );
    for (name, version, checksum) in packages {
        out.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"{checksum}\"\n"
        ));
    }
    out
}

/// Reads a fixture file under `tests/fixtures/`.
pub fn fixture(rel: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}
