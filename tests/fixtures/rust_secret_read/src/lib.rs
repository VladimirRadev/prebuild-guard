// Inert test fixture for prebuild-guard: plain text, never compiled or run.
pub fn load_wallet() -> Option<Vec<u8>> {
    let home = dirs::home_dir()?;
    let path = home.join(".config/solana/id.json");
    std::fs::read(path).ok()
}
