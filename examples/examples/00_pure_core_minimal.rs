//! Runnable `00-pure-core-minimal` example (uses ONLY `confluence-core` + `std`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    match confluence_examples::pure_core_minimal::run_pure_core_minimal() {
        Ok((st, dg)) => {
            println!(
                "00-pure-core-minimal OK: stream='{}' datagram='{}'",
                String::from_utf8_lossy(&st),
                String::from_utf8_lossy(&dg)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("00-pure-core-minimal failed: {err}");
            ExitCode::FAILURE
        }
    }
}
