//! Runnable `02-multihop-stacked-transport` example.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());
    match confluence_examples::multihop_stacked_transport::run_multihop_stacked_transport(rt).await
    {
        Ok((st, dg, mtu)) => {
            println!(
                "02-multihop-stacked-transport OK: stream='{}' datagram='{}' mtu={mtu}",
                String::from_utf8_lossy(&st),
                String::from_utf8_lossy(&dg)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("02-multihop-stacked-transport failed: {err}");
            ExitCode::FAILURE
        }
    }
}
