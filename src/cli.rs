use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::{report::Format, scanner::Algorithm, severity::Severity};

#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    /// Read settings from this TOML file.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args)]
pub struct BaselineInput {
    /// Baseline file to read or write.
    #[arg(long)]
    pub baseline: PathBuf,
    /// File containing the HMAC key (mode 0600).
    #[arg(long)]
    pub key: Option<PathBuf>,
}

#[derive(Args)]
pub struct SigningInput {
    /// Baseline file to sign or verify.
    #[arg(long)]
    pub baseline: PathBuf,
    /// File containing the HMAC key (mode 0600).
    #[arg(long)]
    pub key: PathBuf,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan files and create a baseline.
    Init {
        #[command(flatten)]
        input: BaselineInput,
        /// File or directory to monitor (repeatable).
        #[arg(long)]
        path: Vec<PathBuf>,
        /// Glob to exclude from the scan (repeatable).
        #[arg(long)]
        ignore: Vec<String>,
        /// File content hash algorithm (default: sha256).
        #[arg(long)]
        algo: Option<Algorithm>,
    },
    /// Check monitored paths against a verified baseline.
    Check {
        #[command(flatten)]
        input: BaselineInput,
        /// Report output format.
        #[arg(long, default_value = "text")]
        format: Format,
        /// Save the report to this file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Lowest severity to include in the report.
        #[arg(long, default_value = "low")]
        severity_min: Severity,
        /// Send report events to the local syslog service.
        #[arg(long)]
        syslog: bool,
        /// Request an LLM summary of event counts using the configured endpoint.
        #[arg(long)]
        ai_summary: bool,
    },
    /// Review changes and replace the baseline.
    Update {
        #[command(flatten)]
        input: BaselineInput,
        /// Accept the displayed changes without prompting.
        #[arg(long)]
        yes: bool,
        /// Number of prior snapshots to keep.
        #[arg(long)]
        history_count: Option<usize>,
    },
    /// Show old and new hash, size, mode, and modification time.
    Diff {
        #[command(flatten)]
        input: BaselineInput,
        /// Limit comparison to this path.
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Verify a single path against the baseline.
    VerifyFile {
        #[command(flatten)]
        input: BaselineInput,
        /// File or symlink to verify.
        #[arg(long)]
        file: PathBuf,
    },
    /// Watch the baseline paths and report debounced filesystem changes.
    Watch {
        #[command(flatten)]
        input: BaselineInput,
        /// Report output format for each batch.
        #[arg(long, default_value = "text")]
        format: Format,
        /// Lowest severity to include in the report.
        #[arg(long, default_value = "low")]
        severity_min: Severity,
        /// Send events to the local syslog service.
        #[arg(long)]
        syslog: bool,
        /// Debounce interval in milliseconds.
        #[arg(long, default_value_t = 350, value_parser = clap::value_parser!(u64).range(1..=60_000))]
        debounce_ms: u64,
    },
    /// Sign the verified baseline with HMAC-SHA256.
    BaselineSign(SigningInput),
    /// Verify the baseline checksum and HMAC-SHA256 signature.
    BaselineVerify(SigningInput),
}
