// Inert test fixture for prebuild-guard: plain text, never compiled or run.
use std::process::Command;

fn main() {
    let _ = Command::new("sh")
        .arg("-c")
        .arg("echo prebuild-guard-fixture")
        .status();
}
