//! Runnable `01-direct-no-host` example (direct `Node` + `ScopeInstance` without `std-host`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());
    match confluence_examples::direct_no_host::run_direct_no_host(rt).await {
        Ok((tcp, udp)) => {
            println!(
                "01-direct-no-host OK: tcp='{}' udp='{}'",
                String::from_utf8_lossy(&tcp),
                String::from_utf8_lossy(&udp)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("01-direct-no-host failed: {err}");
            ExitCode::FAILURE
        }
    }
}
