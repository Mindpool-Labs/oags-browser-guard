#![forbid(unsafe_code)]
use clap::{Args, Parser, Subcommand};
use oags_browser_cli::{
    egress_proxy, mcp,
    operator::{self, Keys},
    supervisor, Result,
};
use oags_browser_core::{receipt::VerificationOptions, wire::DigestSha256};
use oags_browser_transport::{cdp_pipe::CdpPipe, BrowserTransport};
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Args)]
struct Binary {
    #[arg(long)]
    chromium_bin: PathBuf,
    #[arg(long)]
    chromium_sha256: Option<String>,
}
#[derive(Subcommand)]
enum Command {
    ServeMcp {
        #[command(flatten)]
        binary: Binary,
        #[command(flatten)]
        keys: Keys,
        #[arg(
            long,
            required_unless_present = "readonly_policy",
            conflicts_with = "readonly_policy"
        )]
        operator_sock: Option<PathBuf>,
        #[arg(long)]
        readonly_policy: Option<PathBuf>,
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        screenshot_dir: Option<PathBuf>,
    },
    VerifyLedger {
        #[command(flatten)]
        keys: Keys,
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        expected_ledger_id: Option<String>,
        #[arg(long)]
        expected_min_seq: Option<u64>,
        #[arg(long)]
        expected_head_digest: Option<String>,
        #[arg(long)]
        allow_unanchored_readonly: bool,
        #[arg(long)]
        require_attestation: bool,
    },
    Doctor {
        #[command(flatten)]
        binary: Binary,
    },
}
async fn run(command: Command) -> Result<()> {
    match command {
        Command::Doctor { binary: b } => {
            let (port, password, proxy) = egress_proxy::start(Default::default()).await?;
            let result = supervisor::probe(
                &b.chromium_bin,
                b.chromium_sha256.as_deref(),
                port,
                password,
            )
            .await;
            proxy.abort();
            let mut report = json!({"ok":result.is_ok(),"digest_scope":"launcher_executable"});
            if let Ok(measured) = &result {
                report
                    .as_object_mut()
                    .unwrap()
                    .extend(measured.as_object().unwrap().clone());
            }
            println!("{report}");
            result?;
        }
        Command::VerifyLedger {
            keys,
            ledger,
            expected_ledger_id,
            expected_min_seq,
            expected_head_digest,
            allow_unanchored_readonly,
            require_attestation,
        } => {
            let digest = expected_head_digest
                .map(DigestSha256::try_from)
                .transpose()?;
            let report = operator::verify(
                &ledger,
                &keys,
                &VerificationOptions {
                    require_anchored: !allow_unanchored_readonly,
                    expected_ledger_id: expected_ledger_id.as_deref(),
                    expected_min_seq,
                    expected_head_digest: digest.as_ref(),
                    require_attestation,
                    attestation: None,
                },
            )?;
            println!(
                "{}",
                json!({"trust_mode":format!("{:?}",report.trust_mode),"head_digest":report.head_digest,"receipt_seq":report.seq,"uncertain":report.uncertain_tool_calls,"attested":report.attested})
            );
        }
        Command::ServeMcp {
            binary: b,
            keys,
            operator_sock,
            readonly_policy,
            ledger,
            screenshot_dir,
        } => {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
            let (session, policy) = operator::session(
                operator_sock.as_deref(),
                readonly_policy.as_deref(),
                &keys,
                &ledger,
                screenshot_dir,
            )?;
            let (port, password, proxy) = egress_proxy::start(policy).await?;
            let (child, reader, writer) =
                supervisor::launch(&b.chromium_bin, b.chromium_sha256.as_deref(), port)?;
            let mut browser = CdpPipe::start(
                reader,
                writer,
                session,
                supervisor::config(port, child.profile_path(), password),
            )
            .await
            .map_err(|_| "START")?;
            let termination = browser.terminated();
            let result = tokio::select! {_=termination=>Err("TRANSPORT".into()),r=mcp::serve(&mut browser)=>r,_=tokio::signal::ctrl_c()=>Ok(()),_=term.recv()=>Ok(()),_=hup.recv()=>Ok(())};
            let closed = browser.shutdown().await;
            drop(child);
            proxy.abort();
            result?;
            closed.map_err(|_| "SHUTDOWN")?;
        }
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    if supervisor::startup().is_err() {
        return std::process::ExitCode::FAILURE;
    }
    let command = Cli::parse().command;
    let reason = match command {
        Command::VerifyLedger { .. } => "INVALID_LEDGER",
        Command::Doctor { .. } => "CHECK_FAILED",
        _ => "SESSION_FAILED",
    };
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let result = rt.block_on(run(command));
    // A blocking stdin read must not delay cleanup after a pipe failure.
    rt.shutdown_background();
    if result.is_err() {
        eprintln!("{reason}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
