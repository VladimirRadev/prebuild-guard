// Inert test fixture for prebuild-guard: plain text, never compiled or run.
pub fn status_is_up() -> bool {
    reqwest::blocking::get("https://status.example.invalid/ping").is_ok()
        && reqwest::blocking::get("https://status.example.invalid/pong").is_ok()
}
