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
            eprintln!("{}", error_line(&err));
            ExitCode::FAILURE
        }
    }
}

fn error_line(err: &anyhow::Error) -> String {
    format!("error: {}", http::printable(&format!("{err:#}")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_error_line_has_no_control_characters() {
        let err = anyhow::anyhow!("upload failed: \u{1b}[2Jgone\r").context("deploy");
        assert_eq!(
            super::error_line(&err),
            "error: deploy: upload failed: [2Jgone"
        );
    }
}
