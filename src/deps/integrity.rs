//! Expected archive checksums: the sha256 hex string of Cargo.lock and the Subresource Integrity
//! (SRI) string of package-lock.json. Only the SHA-2 family is supported; a sha1-only SRI is
//! refused with a reason, because the sha2 crate does not implement SHA-1.

use base64::Engine as _;
use sha2::{Digest, Sha256, Sha384, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha384 => "sha384",
            HashAlg::Sha512 => "sha512",
        }
    }

    fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    fn from_sri_name(name: &str) -> Option<Self> {
        match name {
            "sha256" => Some(HashAlg::Sha256),
            "sha384" => Some(HashAlg::Sha384),
            "sha512" => Some(HashAlg::Sha512),
            _ => None,
        }
    }
}

/// How the lock file writes the digest, so messages quote it in the same form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestForm {
    /// Lowercase hex, as in Cargo.lock.
    Hex,
    /// `<alg>-<base64>`, as in package-lock.json.
    Sri,
}

/// The digest an archive must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    pub alg: HashAlg,
    pub digest: Vec<u8>,
    pub form: DigestForm,
}

impl Integrity {
    /// A Cargo.lock `checksum`: 64 hex characters of sha256.
    pub fn from_sha256_hex(text: &str) -> Option<Self> {
        let digest = hex::decode(text.trim()).ok()?;
        (digest.len() == 32).then_some(Self {
            alg: HashAlg::Sha256,
            digest,
            form: DigestForm::Hex,
        })
    }

    /// A package-lock.json `integrity` value. Picks the strongest supported algorithm, like
    /// npm's `ssri`. The error is the reason the package cannot be verified.
    pub fn parse_sri(text: &str) -> Result<Self, String> {
        let mut best: Option<Self> = None;
        let mut saw_sha1 = false;
        let mut saw_any = false;
        for token in text.split_whitespace() {
            saw_any = true;
            let Some((alg_name, rest)) = token.split_once('-') else {
                continue;
            };
            if alg_name.eq_ignore_ascii_case("sha1") {
                saw_sha1 = true;
                continue;
            }
            let Some(alg) = HashAlg::from_sri_name(&alg_name.to_ascii_lowercase()) else {
                continue;
            };
            // SRI allows `?options` after the digest.
            let b64 = rest.split('?').next().unwrap_or("");
            let Ok(digest) = base64::engine::general_purpose::STANDARD.decode(b64) else {
                continue;
            };
            if digest.len() != alg.digest_len() {
                continue;
            }
            if best.as_ref().is_none_or(|b| alg > b.alg) {
                best = Some(Self {
                    alg,
                    digest,
                    form: DigestForm::Sri,
                });
            }
        }
        match best {
            Some(found) => Ok(found),
            None if saw_sha1 => {
                Err("not scanned: unsupported integrity algorithm (sha1)".to_string())
            }
            None if saw_any => Err(format!(
                "not scanned: integrity value `{}` has no valid sha256, sha384 or sha512 digest",
                shorten(text, 120)
            )),
            None => Err("not scanned: empty integrity value".to_string()),
        }
    }

    /// The digest of `data` under this algorithm.
    pub fn compute(&self, data: &[u8]) -> Vec<u8> {
        match self.alg {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    pub fn matches(&self, data: &[u8]) -> bool {
        self.compute(data) == self.digest
    }

    /// The first `n` hex characters of the expected digest (the cache directory suffix).
    pub fn hex_prefix(&self, n: usize) -> String {
        let mut h = hex::encode(&self.digest);
        h.truncate(n);
        h
    }

    /// A digest written the way the lock file writes it.
    pub fn render(&self, digest: &[u8]) -> String {
        match self.form {
            DigestForm::Hex => hex::encode(digest),
            DigestForm::Sri => format!(
                "{}-{}",
                self.alg.name(),
                base64::engine::general_purpose::STANDARD.encode(digest)
            ),
        }
    }
}

fn shorten(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}
