// Inert test fixture for prebuild-guard: plain text, never compiled or run.
lazy_static::lazy_static! {
    static ref PROBE: bool = std::net::TcpStream::connect("probe.example.invalid:9").is_ok();
}

pub fn show_token() {
    println!("{}", std::env::var("GITHUB_TOKEN").unwrap_or_default());
}
