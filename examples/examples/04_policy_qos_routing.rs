//! Runnable `04-policy-qos-routing` example.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let rt = confluence_std_tokio::tokio_runtime(tokio::runtime::Handle::current());
    match confluence_examples::policy_qos_routing::run_policy_qos_routing(rt).await {
        Ok(out) => {
            println!(
                "04-policy-qos-routing OK: stream='{}'",
                String::from_utf8_lossy(&out)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("04-policy-qos-routing failed: {err}");
            ExitCode::FAILURE
        }
    }
}
