//! Checksum handling: Cargo.lock sha256 hex and npm Subresource Integrity strings.

mod deps_support;

use deps_support::{sha256_hex, sri_sha512};
use prebuild_guard::deps::integrity::{HashAlg, Integrity};

#[test]
fn sha256_hex_round_trip() {
    let data = b"pgfake crate bytes";
    let integrity = Integrity::from_sha256_hex(&sha256_hex(data)).unwrap();
    assert_eq!(integrity.alg, HashAlg::Sha256);
    assert!(integrity.matches(data));
    assert!(!integrity.matches(b"other bytes"));
    assert_eq!(integrity.hex_prefix(12), sha256_hex(data)[..12]);
    assert_eq!(integrity.render(&integrity.digest), sha256_hex(data));
}

#[test]
fn sha256_hex_rejects_bad_input() {
    assert!(Integrity::from_sha256_hex("abc").is_none());
    assert!(Integrity::from_sha256_hex(&"zz".repeat(32)).is_none());
}

#[test]
fn sri_sha512_matches_and_renders_in_sri_form() {
    let data = b"pgfake tarball bytes";
    let sri = sri_sha512(data);
    let integrity = Integrity::parse_sri(&sri).unwrap();
    assert_eq!(integrity.alg, HashAlg::Sha512);
    assert!(integrity.matches(data));
    assert!(!integrity.matches(b"tampered"));
    assert_eq!(integrity.render(&integrity.digest), sri);
}

#[test]
fn sri_picks_the_strongest_supported_algorithm() {
    let data = b"pgfake";
    let sri = format!("sha1-IiIiIiIiIiIiIiIiIiIiIiIiIiI= {}?opt", sri_sha512(data));
    let integrity = Integrity::parse_sri(&sri).unwrap();
    assert_eq!(integrity.alg, HashAlg::Sha512);
    assert!(integrity.matches(data));
}

#[test]
fn sri_with_only_sha1_or_garbage_is_refused_with_a_reason() {
    assert_eq!(
        Integrity::parse_sri("sha1-IiIiIiIiIiIiIiIiIiIiIiIiIiI=").unwrap_err(),
        "not scanned: unsupported integrity algorithm (sha1)"
    );
    assert!(Integrity::parse_sri("").is_err());
    assert!(Integrity::parse_sri("sha512-not*base64").is_err());
    // A sha512 digest must be 64 bytes long.
    assert!(Integrity::parse_sri("sha512-AAAA").is_err());
}
