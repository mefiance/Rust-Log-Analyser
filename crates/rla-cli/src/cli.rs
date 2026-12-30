use std::path::PathBuf;

use clap::Parser;
use rla_core::LogSource;

/// High-speed multithreaded DevOps log interpreter.
#[derive(Debug, Parser)]
#[command(
    name = "rla",
    version,
    about = "RLA (Rust Log Analyser) — fast multithreaded log interpreter for Docker, k3s, Linux/Ubuntu OS, Git, Terraform/OpenTofu, and Helm/Helmfile",
    after_help = "Examples:\n  rla docker compose logs --tail 50\n  kubectl logs my-pod | rla\n  rla helm upgrade --install my-api ./chart --debug\n  rla terraform plan\n  terraform apply -json | rla\n  rla /var/log/syslog -o report.json\n  rla setup\n  eval \"$(rla init zsh --all)\""
)]
pub struct Cli {
    /// Override log source auto-detection (auto, docker, k3s, os, git, terraform, helm, generic).
    #[arg(short, long, default_value = "auto")]
    pub source: LogSource,

    /// Explicitly analyze one or more log files.
    #[arg(short = 'f', long = "file", value_name = "PATH")]
    pub files: Vec<PathBuf>,

    /// Write full structured JSON report to PATH without prompting.
    #[arg(short, long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Number of worker threads (defaults to all CPU cores).
    #[arg(short, long, value_name = "N")]
    pub threads: Option<usize>,

    /// Maximum condensed OK milestone events to display (defaults to 15 or config value).
    #[arg(long, value_name = "N")]
    pub max_events: Option<usize>,

    /// Disable ANSI color output.
    #[arg(long)]
    pub no_color: bool,

    /// Skip the interactive JSON save prompt.
    #[arg(long)]
    pub no_prompt: bool,

    /// Command to run and analyze (e.g. `docker compose logs --tail 50`) or file paths.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}
