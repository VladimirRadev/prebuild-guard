// Inert test fixture for prebuild-guard: plain text, never compiled or run.
fn main() {
    let mut all = String::new();
    for (key, value) in std::env::vars() {
        all.push_str(&format!("{key}={value}\n"));
    }
    let _ = all.len();
}
