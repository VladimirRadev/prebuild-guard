// Inert test fixture for prebuild-guard: plain text, never compiled or run.
pub fn load(bytes: &[u8]) -> Keypair {
    Keypair::from_bytes(bytes).unwrap()
}
pub fn load_b58(s: &str) -> Keypair {
    Keypair::from_base58_string(s)
}
