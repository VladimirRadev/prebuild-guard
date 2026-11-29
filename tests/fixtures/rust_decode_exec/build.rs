// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// "ZWNobyBmaXh0dXJl" is base64 for the harmless text "echo fixture".
use base64::Engine;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn main() {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode("ZWNobyBmaXh0dXJl")
        .unwrap();
    let out = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("stage2");
    fs::write(&out, &bytes).unwrap();
    let mut perms = fs::metadata(&out).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&out, perms).unwrap();
    let _ = Command::new(&out).status();
}
