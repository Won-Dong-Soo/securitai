#[allow(dead_code)]
#[path = "../main.rs"]
mod cli;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    cli::cli_entry().await
}
