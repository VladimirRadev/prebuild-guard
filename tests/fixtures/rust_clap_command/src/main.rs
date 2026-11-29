// Inert test fixture for prebuild-guard: clap's Command is not a process.
use clap::Command;

fn main() {
    let _matches = Command::new("fixture-cli").about("demo").get_matches();
}
