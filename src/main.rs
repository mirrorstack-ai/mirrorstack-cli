//! Entry point. Argument parsing and top-level command dispatch live in
//! `commands::Cli`.

use std::process::ExitCode;

use clap::Parser;

mod api;
mod auth;
mod browser;
mod commands;
mod credentials;
mod env_file;
mod http;
mod scheme;

fn main() -> ExitCode {
    env_file::load();

    let cli = commands::Cli::parse();
    match env_file::require_https().and_then(|()| cli.run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
