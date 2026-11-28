//! Runnable `05-nested-overlay` example.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());
    match confluence_examples::nested_overlay::run_nested_overlay(rt).await {
        Ok((st, dg)) => {
            println!(
                "05-nested-overlay OK: stream='{}' datagram='{}'",
                String::from_utf8_lossy(&st),
                String::from_utf8_lossy(&dg)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("05-nested-overlay failed: {err}");
            ExitCode::FAILURE
        }
    }
}
