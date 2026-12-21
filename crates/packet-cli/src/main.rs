//! packetscope CLI 入口（命令清单见 docs/architecture.md §11）。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod args;
mod commands;
mod format;
#[cfg(feature = "libpcap")]
mod live_output;
mod protocols;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    packet_core::telemetry::init();
    let cli = match args::Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let code = if e.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
            let _ = e.print();
            return code;
        }
    };
    match commands::run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
