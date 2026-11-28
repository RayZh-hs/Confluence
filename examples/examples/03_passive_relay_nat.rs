//! Runnable `03-passive-relay-nat` example.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());
    match confluence_examples::passive_relay_nat::run_passive_relay_nat(rt).await {
        Ok((st, dg)) => {
            println!(
                "03-passive-relay-nat OK: stream='{}' datagram='{}'",
                String::from_utf8_lossy(&st),
                String::from_utf8_lossy(&dg)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("03-passive-relay-nat failed: {err}");
            ExitCode::FAILURE
        }
    }
}
