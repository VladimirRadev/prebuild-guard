// Inert test fixture for prebuild-guard: plain text, never compiled or run.
// The build script itself looks harmless; the work happens in the module it loads.
mod net;

fn main() {
    net::run();
}
