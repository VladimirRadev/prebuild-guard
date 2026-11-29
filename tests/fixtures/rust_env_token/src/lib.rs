// Inert test fixture for prebuild-guard: plain text, never compiled or run.
use std::env;

pub fn registry_token() -> Option<String> {
    env::var("CARGO_REGISTRY_TOKEN").ok()
}

pub fn baked_key() -> Option<&'static str> {
    option_env!("SOLANA_PRIVATE_KEY")
}

pub fn out_dir() -> Option<String> {
    env::var("OUT_DIR").ok()
}
