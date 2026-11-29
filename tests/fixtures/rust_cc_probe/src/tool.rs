// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// Mirrors the shape of cc 1.12.0 src/tool.rs:310: an embedded C source is written to a probe
// file by a helper, and the compiler runs with that file as an argument. Nothing is executed
// from the embedded bytes.
use std::path::Path;
use std::process::Command;

fn detect_family_inner(path: &Path, out_dir: Option<&Path>) -> Result<String, Error> {
    let tmp = probe_source_file(
        out_dir,
        "detect_compiler_family.c",
        include_bytes!("detect_compiler_family.c"),
    )?;
    let mut cmd = Command::new(path);
    cmd.arg("-E").arg(tmp.path());
    let out = cmd.output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn compile_probe(cc: &Path, out_dir: &Path) {
    let src = out_dir.join("probe.c");
    std::fs::write(&src, include_bytes!("probe.c")).unwrap();
    let _ = Command::new(cc).arg("-c").arg(&src).status();
}
