//! Zero-privilege `confluence-keygen` CLI using pure `std::env::args`.
//!
//! Generates X25519 `ScopeKeypair`s, optionally writing a `0600` hex secret file (refusing to
//! clobber existing files unless `--force` is passed) and printing the 64-hex `PublicKey` and
//! 16-hex `ScopeKid`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use confluence_std_host::keygen::{generate_scope_keypair_file, inspect_scope_keypair_file};

enum CliAction {
    Help,
    Generate {
        out: Option<PathBuf>,
        force: bool,
        print_secret: bool,
    },
    Inspect {
        path: PathBuf,
    },
}

fn parse_args<I>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let _bin = iter.next();

    let mut out: Option<PathBuf> = None;
    let mut force = false;
    let mut print_secret = false;
    let mut inspect_path: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(CliAction::Help),
            "--force" | "-f" => force = true,
            "--print-secret" => print_secret = true,
            "--out" | "-o" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing path after --out".to_string())?;
                out = Some(PathBuf::from(val));
            }
            "--inspect" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing path after --inspect".to_string())?;
                inspect_path = Some(PathBuf::from(val));
            }
            "scope" => {}
            "inspect" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing path after inspect".to_string())?;
                inspect_path = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unrecognized argument: {other}"));
            }
        }
    }

    if let Some(path) = inspect_path {
        if out.is_some() || force || print_secret {
            return Err(
                "--inspect cannot be combined with --out, --force, or --print-secret".to_string(),
            );
        }
        return Ok(CliAction::Inspect { path });
    }

    Ok(CliAction::Generate {
        out,
        force,
        print_secret,
    })
}

fn print_usage() {
    println!(
        "Usage:\n  confluence-keygen [scope] [--out <secret_path>] [--force] [--print-secret]\n  confluence-keygen inspect <secret_path>\n"
    );
}

fn main() -> ExitCode {
    match parse_args(env::args()) {
        Ok(CliAction::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(CliAction::Generate {
            out,
            force,
            print_secret,
        }) => match generate_scope_keypair_file(out.as_deref(), force) {
            Ok((kp, summary)) => {
                println!("public_key={}", summary.public_key_hex());
                println!("scope_kid={}", summary.scope_kid_hex());
                if print_secret && out.is_none() {
                    println!("secret_hex={}", kp.to_secret_hex().as_str());
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error ({}): {err}", err.static_code());
                ExitCode::FAILURE
            }
        },
        Ok(CliAction::Inspect { path }) => match inspect_scope_keypair_file(&path) {
            Ok(summary) => {
                println!("public_key={}", summary.public_key_hex());
                println!("scope_kid={}", summary.scope_kid_hex());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error ({}): {err}", err.static_code());
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
