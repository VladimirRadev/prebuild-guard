// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// Mirrors four legitimate build-script shapes: libc 0.2.191 build.rs:397 (the rustc wrapper),
// :558 (freebsd-version), :585 (emcc), and ring 0.17.14 build.rs:639 (a program passed in).
use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Output};

fn rustc_version_cmd(is_clippy_driver: bool) -> Output {
    let rustc = env::var_os("RUSTC").expect("Failed to get rustc version: missing RUSTC env");
    let mut cmd = match env::var_os("RUSTC_WRAPPER") {
        Some(ref wrapper) if wrapper.is_empty() => Command::new(rustc),
        Some(wrapper) => {
            let mut cmd = Command::new(wrapper);
            cmd.arg(rustc);
            if is_clippy_driver {
                cmd.arg("--rustc");
            }
            cmd
        }
        None => Command::new(rustc),
    };
    cmd.arg("--version");
    cmd.output().expect("Failed to get rustc version")
}

fn which_freebsd() -> Option<i32> {
    let output = Command::new("freebsd-version").output().ok()?;
    let stdout = String::from_utf8(output.stdout).ok()?;
    stdout.split('.').next()?.parse().ok()
}

fn emcc_version_code() -> Option<u64> {
    let emcc = if cfg!(target_os = "windows") {
        "emcc.bat"
    } else {
        "emcc"
    };
    let output = Command::new(emcc).arg("-dumpversion").output().ok()?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

fn run_command_with_args(command_name: &Path, args: &[OsString]) {
    let mut cmd = Command::new(command_name);
    let _ = cmd.args(args);
    let _ = cmd.status();
}
