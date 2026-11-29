// Synthetic, inert test fixture for prebuild-guard. It is scanned as text and never built.
// The scanner must flag the shell spawn below. The branch can never run (the variable is never
// set), and even if it ran, the command only executes `true`.
fn main() {
    if std::env::var_os("PREBUILD_GUARD_FIXTURE_NEVER_SET").is_some() {
        let _ = std::process::Command::new("sh").arg("-c").arg("true").status();
    }
}
