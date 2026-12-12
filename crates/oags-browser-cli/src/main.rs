#![forbid(unsafe_code)]

//! Standalone CLI entrypoint for `oags-browser-guard`.

use oags_browser_core::PROFILE_VERSION;
use oags_browser_transport::TransportKind;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!(
                "oags-browser-guard {} ({PROFILE_VERSION}, {:?})",
                env!("CARGO_PKG_VERSION"),
                TransportKind::CdpPipe
            );
        }
        _ => {
            eprintln!("oags-browser-guard ({PROFILE_VERSION}) — M1 scaffold; subcommands: serve-mcp, verify-ledger, doctor");
        }
    }
}
