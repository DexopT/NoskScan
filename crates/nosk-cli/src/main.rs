//! The `nosk` binary entry point.

#[tokio::main]
async fn main() {
    if let Err(error) = nosk_cli::run().await {
        eprintln!("nosk: {error:#}");
        std::process::exit(1);
    }
}
