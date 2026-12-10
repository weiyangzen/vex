//! Stdio entry point for `vuro-lsp-lite`.

use std::io;
use std::process::ExitCode;

use vuro_lsp_lite::LspServer;

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut server = LspServer::new();
    match server.run_stdio(stdin.lock(), stdout.lock()) {
        Ok(0) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
