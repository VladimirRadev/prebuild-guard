//! Safe extraction of a .crate or npm .tgz archive (both are tar.gz) into an empty directory.
//!
//! Only regular files and directories are written. Absolute paths, `..` components, symbolic
//! links, hard links, device nodes and FIFOs are skipped and reported. So are path components
//! that Windows would read as a drive or an alternate data stream (any `:`), Windows device
//! names (`CON`, `NUL`, `COM1`, ...) and components ending in a dot or a space. These checks are
//! made on the path text, so they refuse the same entries on every platform. Files are written
//! without any exec bit. The archive's own metadata (owner, mode, mtime) is never applied.

use std::cell::Cell;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Per-package caps. Exceeding either refuses the whole package.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Sum of all file sizes, uncompressed.
    pub max_bytes: u64,
    /// Every tar entry counts, including directories and skipped entries.
    pub max_entries: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 50 * 1024 * 1024,
            max_entries: 20_000,
        }
    }
}

/// How the leading directory of every entry is removed.
#[derive(Debug, Clone)]
pub enum Strip {
    /// npm: drop the first component, whatever it is (normally `package/`), like `npm` does.
    FirstComponent,
    /// crates: the first component must be exactly this (`<name>-<version>`), like cargo checks.
    Exact(String),
}

/// One entry that was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    /// The entry path as stored in the archive (printable, single line).
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Extracted {
    pub files: u64,
    pub bytes: u64,
    pub rejected: Vec<Rejected>,
}

#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
    /// Over `Limits`; nothing of the package should be scanned.
    #[error("{0}")]
    TooLarge(String),
    /// Not a readable tar.gz stream.
    #[error("{0}")]
    Invalid(String),
    /// The destination cannot be used.
    #[error("{0}")]
    Io(String),
}

/// Reads at most `cap` bytes from the decompressed stream, then fails and sets `hit`. It bounds
/// the work spent on headers and on the data of skipped entries, which the byte cap does not see.
struct CappedReader<R> {
    inner: R,
    left: u64,
    hit: Rc<Cell<bool>>,
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            self.hit.set(true);
            return Err(io::Error::other(
                "decompressed archive exceeds the size cap",
            ));
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Extracts `data` (tar.gz) into `dest`, which must be an existing, empty directory.
pub fn extract_tar_gz(
    data: &[u8],
    dest: &Path,
    strip: &Strip,
    limits: &Limits,
) -> Result<Extracted, ExtractError> {
    if !dest.is_dir() {
        return Err(ExtractError::Io(format!(
            "extraction target {} is not a directory",
            dest.display()
        )));
    }
    let hit = Rc::new(Cell::new(false));
    // Room for the files plus, per entry, a header, a long-name or PAX block and padding.
    let stream_cap = limits
        .max_bytes
        .saturating_add(limits.max_entries.saturating_add(1).saturating_mul(4 * 512))
        .saturating_add(1024 * 1024);
    let reader = CappedReader {
        inner: flate2::read::MultiGzDecoder::new(data),
        left: stream_cap,
        hit: Rc::clone(&hit),
    };
    let too_large = || {
        ExtractError::TooLarge(format!(
            "archive is larger than {} MB uncompressed",
            limits.max_bytes / (1024 * 1024)
        ))
    };
    let stream_error = |e: io::Error| {
        if hit.get() {
            too_large()
        } else {
            ExtractError::Invalid(format!("archive could not be read as tar.gz: {e}"))
        }
    };

    let mut archive = tar::Archive::new(reader);
    let mut report = Extracted::default();
    let mut entries_seen: u64 = 0;
    for entry in archive.entries().map_err(stream_error)? {
        let mut entry = entry.map_err(stream_error)?;
        entries_seen += 1;
        if entries_seen > limits.max_entries {
            return Err(ExtractError::TooLarge(format!(
                "archive has more than {} entries",
                limits.max_entries
            )));
        }
        let raw = entry.path_bytes().into_owned();
        let shown = printable(&raw);
        let kind = entry.header().entry_type();

        use tar::EntryType as T;
        let reject_kind = match kind {
            T::Regular | T::Continuous | T::Directory => None,
            T::XGlobalHeader | T::XHeader | T::GNULongName | T::GNULongLink => continue,
            T::Symlink => Some(format!(
                "symbolic link to `{}`",
                entry
                    .link_name_bytes()
                    .map(|l| printable(&l))
                    .unwrap_or_default()
            )),
            T::Link => Some(format!(
                "hard link to `{}`",
                entry
                    .link_name_bytes()
                    .map(|l| printable(&l))
                    .unwrap_or_default()
            )),
            T::Char => Some("character device node".to_string()),
            T::Block => Some("block device node".to_string()),
            T::Fifo => Some("FIFO (named pipe)".to_string()),
            T::GNUSparse => Some("GNU sparse file".to_string()),
            other => Some(format!("unsupported entry type {}", other.as_byte())),
        };
        if let Some(reason) = reject_kind {
            report.rejected.push(Rejected {
                path: shown,
                reason,
            });
            continue;
        }
        let rel = match safe_relative_path(&raw, strip) {
            Ok(Some(rel)) => rel,
            Ok(None) => continue, // the stripped top directory itself
            Err(reason) => {
                report.rejected.push(Rejected {
                    path: shown,
                    reason,
                });
                continue;
            }
        };
        let target = dest.join(&rel);
        if !contained(dest, &target) {
            report.rejected.push(Rejected {
                path: shown,
                reason: "path resolves outside the extraction directory".to_string(),
            });
            continue;
        }
        if kind == T::Directory {
            if let Err(e) = fs::create_dir_all(&target) {
                report.rejected.push(Rejected {
                    path: shown,
                    reason: format!("directory could not be created: {e}"),
                });
            }
            continue;
        }

        let size = entry.header().size().map_err(stream_error)?;
        if report.bytes.saturating_add(size) > limits.max_bytes {
            return Err(too_large());
        }
        if target.exists() {
            report.rejected.push(Rejected {
                path: shown.clone(),
                reason: "duplicate entry; the later copy is kept, as cargo and npm do".to_string(),
            });
        }
        let mut file = match open_plain_file(&target) {
            Ok(f) => f,
            Err(e) => {
                report.rejected.push(Rejected {
                    path: shown,
                    reason: format!("file could not be written: {e}"),
                });
                continue;
            }
        };
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buf).map_err(stream_error)?;
            if n == 0 {
                break;
            }
            report.bytes += n as u64;
            if report.bytes > limits.max_bytes {
                return Err(too_large());
            }
            file.write_all(&buf[..n])
                .map_err(|e| ExtractError::Io(format!("writing {}: {e}", target.display())))?;
        }
        report.files += 1;
    }
    Ok(report)
}

/// Creates (or truncates) a regular file with mode 0644 on Unix: never an exec bit.
fn open_plain_file(path: &Path) -> io::Result<fs::File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    Ok(file)
}

/// The entry path relative to the package root, or the reason it is refused.
/// `Ok(None)` means nothing is left after stripping the leading directory.
fn safe_relative_path(raw: &[u8], strip: &Strip) -> Result<Option<PathBuf>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "path is not valid UTF-8".to_string())?;
    if text.contains('\0') {
        return Err("path contains a NUL byte".to_string());
    }
    let bytes = text.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if text.starts_with('/') || text.starts_with('\\') || drive {
        return Err("absolute path".to_string());
    }
    // Backslash is a separator on Windows, so it is treated as one everywhere.
    let parts: Vec<&str> = text
        .split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return Err("path contains a `..` component".to_string());
    }
    for part in &parts {
        if let Some(reason) = windows_unsafe_component(part) {
            return Err(reason);
        }
    }
    let Some((first, rest)) = parts.split_first() else {
        return Ok(None);
    };
    if let Strip::Exact(prefix) = strip {
        if first != prefix {
            return Err(format!("entry outside the `{prefix}/` directory"));
        }
    }
    if rest.is_empty() {
        return Ok(None);
    }
    Ok(Some(rest.iter().collect()))
}

/// Why Windows would not treat `part` as a plain file or folder name, if it would not: a `:`
/// (drive `C:` or alternate data stream `a:b`), a device name with or without an extension,
/// or a trailing dot or space (Windows drops it, so two entries could name one file).
fn windows_unsafe_component(part: &str) -> Option<String> {
    if part.contains(':') {
        return Some("path component contains `:` (a Windows drive or data stream)".to_string());
    }
    if part.ends_with('.') || part.ends_with(' ') {
        return Some("path component ends with a dot or a space".to_string());
    }
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    let device = matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|p| {
        upper.strip_prefix(p).is_some_and(|n| {
            matches!(n, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
                || matches!(n, "\u{b9}" | "\u{b2}" | "\u{b3}")
        })
    });
    if device {
        return Some(format!("path component `{part}` is a Windows device name"));
    }
    None
}

/// True when `target` is `dest` followed by one or more plain components: no root, drive prefix,
/// `..` or `.`. `Path::join` replaces the base when the joined path has a prefix or root.
fn contained(dest: &Path, target: &Path) -> bool {
    use std::path::Component;
    match target.strip_prefix(dest) {
        Ok(rest) => {
            rest.components().next().is_some()
                && rest.components().all(|c| matches!(c, Component::Normal(_)))
        }
        Err(_) => false,
    }
}

/// Lossy, single-line and at most 200 characters, for messages.
fn printable(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(200)
        .collect();
    if text.chars().count() > 200 {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_windows_components_are_refused_by_text() {
        for raw in [
            "package/C:build.rs",
            "package/C:/x",
            "package/sub/C:x",
            "package/C:../x",
            "package/NUL",
            "package/nul.tar.gz",
            "package/COM\u{b9}",
            "package/x.",
            "package/x ",
            "package/CON .txt",
        ] {
            assert!(
                safe_relative_path(raw.as_bytes(), &Strip::FirstComponent).is_err(),
                "{raw:?} accepted"
            );
        }
        assert!(safe_relative_path(
            "name-1.0.0/C:/x".as_bytes(),
            &Strip::Exact("name-1.0.0".into())
        )
        .is_err());
        for raw in [
            "package/console.js",
            "package/com0",
            "package/lpt10",
            "package/.x",
        ] {
            assert!(
                safe_relative_path(raw.as_bytes(), &Strip::FirstComponent).is_ok(),
                "{raw:?} refused"
            );
        }
    }

    #[test]
    fn joined_target_must_stay_below_dest() {
        let dest = Path::new("/cache/x");
        assert!(contained(dest, &dest.join("a/b.rs")));
        assert!(!contained(dest, Path::new("/elsewhere/b.rs")));
        assert!(!contained(dest, &dest.join("a/../../b")));
        assert!(!contained(dest, dest));
    }
}
