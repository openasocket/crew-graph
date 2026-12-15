// SPDX-License-Identifier: AGPL-3.0-only

use std::process;

use crew_graph::query::{
    args_request_json, execute_request, format_error_json, help_text, parse_cli_args, CliAction,
    CliError,
};

fn emit_error_and_exit(err: &CliError, json_mode: bool) -> ! {
    let exit_code = match err {
        CliError::Usage(_) => 2,
        CliError::Graph(_) => 1,
    };
    if json_mode {
        println!("{}", format_error_json(err));
    } else {
        eprintln!("crew-graph: {err}");
    }
    process::exit(exit_code);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json_mode = args_request_json(&args);
    match parse_cli_args(&args) {
        Ok(CliAction::Help) => {
            print!("{}", help_text());
        }
        Ok(CliAction::Version) => {
            println!("crew-graph {}", env!("CARGO_PKG_VERSION"));
        }
        Ok(CliAction::Run(req)) => match execute_request(&req) {
            Ok(output) => {
                if req.null_delim {
                    print!("{output}");
                } else if req.paths_only && output.is_empty() {
                    // Emit zero bytes when no files match so `xargs` pipelines receive no empty line.
                } else {
                    println!("{output}");
                }
            }
            Err(err) => {
                emit_error_and_exit(&err, req.json || json_mode);
            }
        },
        Err(err) => {
            emit_error_and_exit(&err, json_mode);
        }
    }
}
