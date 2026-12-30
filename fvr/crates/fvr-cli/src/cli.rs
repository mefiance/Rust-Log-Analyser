use std::path::PathBuf;

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum FailThreshold {
    #[default]
    Error,
    #[value(alias = "warn")]
    Warning,
    #[value(alias = "none")]
    Never,
}

/// Fast pre-commit YAML and Dockerfile verifier with safe auto-fixes.
#[derive(Debug, Parser)]
#[command(
    name = "fvr",
    version,
    about = "Fast Cargo-style config file verifier for YAML and Dockerfiles (hygiene, syntax, logic, and safe --fix)",
    after_help = "Examples:\n  fvr\n  fvr compose.yml Dockerfile\n  fvr --fix --dry-run\n  fvr --fix\n  fvr --fail-on warning --format json"
)]
pub struct Cli {
    /// Apply safe automatic fixes in place (use with --dry-run to preview).
    #[arg(long)]
    pub fix: bool,

    /// Preview fixes without modifying files on disk.
    #[arg(long)]
    pub dry_run: bool,

    /// Output format (text or json).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Exit non-zero when issues reach SEVERITY (error, warning, never).
    #[arg(long, value_enum, default_value_t = FailThreshold::Error, value_name = "SEVERITY")]
    pub fail_on: FailThreshold,

    /// Number of worker threads (defaults to all CPU cores).
    #[arg(short, long, value_name = "N")]
    pub threads: Option<usize>,

    /// Disable ANSI color output.
    #[arg(long)]
    pub no_color: bool,

    /// Files or directories to verify (defaults to current directory).
    pub paths: Vec<PathBuf>,
}
