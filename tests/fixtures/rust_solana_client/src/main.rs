//! Inert test fixture for prebuild-guard: a benign Solana client.
//! Prints the public key of a keypair file whose path is passed on the command line,
//! for example `~/.config/solana/id.json`.
use solana_sdk::signature::{read_keypair_file, Keypair, Signer};
use std::path::PathBuf;

#[derive(clap::Parser)]
struct Args {
    /// Path to the keypair file.
    #[arg(long)]
    keypair: PathBuf,
}

fn main() {
    let args = <Args as clap::Parser>::parse();
    let keypair: Keypair = read_keypair_file(&args.keypair).expect("cannot read keypair");
    println!("{}", keypair.pubkey());

    let raw = std::fs::read_to_string(&args.keypair).expect("read");
    let bytes: Vec<u8> = serde_json::from_str(&raw).expect("json");
    let again = Keypair::from_bytes(&bytes).expect("keypair");
    let client = solana_client::rpc_client::RpcClient::new("https://api.devnet.solana.com".to_string());
    let _ = client.get_balance(&again.pubkey());
}
