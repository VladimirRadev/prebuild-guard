// Inert test fixture for prebuild-guard: plain text, never compiled or run.
use std::process::Command;

fn main() {
    let _ = Command::new("git").arg("status").status();
}
