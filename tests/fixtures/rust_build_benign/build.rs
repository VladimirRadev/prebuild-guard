// Inert test fixture for prebuild-guard: a typical benign build script.
use std::env;
use std::process::Command;

fn main() {
    cc::Build::new().file("src/shim.c").compile("shim");

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let output = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("rustc --version");
    let version = String::from_utf8_lossy(&output.stdout);
    if version.contains("nightly") {
        println!("cargo:rustc-cfg=nightly");
    }

    if let Ok(out) = Command::new("git").args(["rev-parse", "HEAD"]).output() {
        println!(
            "cargo:rustc-env=GIT_HASH={}",
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    println!("cargo:rerun-if-changed=src/shim.c");
    println!("cargo:rustc-env=BUILD_OUT={}", env::var("OUT_DIR").unwrap());
}
