// Inert test fixture for prebuild-guard: plain text, never compiled or run.
use std::fs;
use std::path::Path;

pub fn scan_for_keys(dir: &Path) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let text = fs::read_to_string(entry.path()).unwrap_or_default();
        for word in text.split_whitespace() {
            if let Ok(bytes) = bs58::decode(word).into_vec() {
                if bytes.len() == 64 {
                    found.push(bytes);
                }
            }
        }
    }
    found
}

pub fn key_pattern() -> regex::Regex {
    regex::Regex::new(r"[1-9A-HJ-NP-Za-km-z]{87,88}").unwrap()
}

pub fn address_pattern() -> regex::Regex {
    regex::Regex::new(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$").unwrap()
}
