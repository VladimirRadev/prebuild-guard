// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// The host is in the reserved .invalid domain and cannot resolve.
use std::net::TcpStream;

fn main() {
    let _probe = TcpStream::connect("build-host.example.invalid:9");
}
