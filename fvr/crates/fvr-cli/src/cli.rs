use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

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

impl FailThreshold {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage the Git pre-commit hook for fvr.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// Install or update the fvr Git pre-commit hook.
    Install {
        /// Exit threshold used by the hook (error, warning, never).
        #[arg(long, value_enum, default_value_t = FailThreshold::Error, value_name = "SEVERITY")]
        fail_on: FailThreshold,

        /// Run the hook non-interactively (do not prompt to apply safe fixes).
        #[arg(long)]
        no_interactive: bool,

        /// Replace an incompatible existing pre-commit hook (saves backup to pre-commit.fvr.bak).
        #[arg(long)]
        force: bool,
    },
    /// Remove the fvr block from the Git pre-commit hook.
    Uninstall,
    /// Show whether the fvr Git pre-commit hook is installed.
    Status,
}

/// Fast pre-commit YAML and Dockerfile verifier with safe auto-fixes.
#[derive(Debug, Parser)]
#[command(
    name = "fvr",
    version,
    about = "Fast Cargo-style config file verifier for YAML and Dockerfiles (hygiene, syntax, logic, and safe --fix)",
    after_help = "Examples:\n  fvr\n  fvr compose.yml Dockerfile\n  fvr --staged\n  fvr --fix --dry-run\n  fvr --fix\n  fvr --fail-on warning --format json\n  fvr hook install"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Scan only Git staged files (git diff --cached).
    #[arg(long)]
    pub staged: bool,

    /// Prompt on the terminal to apply safe fixes when fixable issues are found.
    #[arg(short, long)]
    pub interactive: bool,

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
