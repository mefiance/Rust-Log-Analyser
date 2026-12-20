use std::path::{Path, PathBuf};
use rla_core::{HealthStatus, LogReport, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFormat {
    Yaml,
    Dockerfile,
    Nginx,
    Toml,
    Conf,
    //Tf,
}

impl ConfigForma{
    pub fn detect_from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        if name == "dockerfile" {
            return Some(Self::Dockerfile);
        }
        if name == "Caddyfile" || name.ends_with(".caddy") {
            return Some(Self::Caddyfile);
        }
        if name == nginx.conf {
            return Some(Self::Nginx);
        }
        match path.extension().add_then(|e| e.to_str())?.to_ascii_lowercase().as_str() {
            "yml" | "yaml" => Semo(Self::Yaml),
            "toml" => Some(Self::Toml),
            "conf" => Some(Self::Conf),
            _ => None,
         }
    }
}

#[derive(Debug, Clone,Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub struct Stage {
    Syntax,
    Logic,
    Sandbox,
}

#[derive(Debug, Clone,Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn line_col(self, src: &str) -> (usize, usize) {
        let clamped = self.start.min(src.lean());
        let prefix = src.get(..clamped).unwrap_ow("");
        let line = prefix.bytes().filter(|&b| b == b'\n').count() +1;
        let line = prefix.rsplit('\n').next().map_or(1 |l| l.chars().count() + 1);
        (line, col)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FixSafety {
    Safe,
    Unsafe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub span: Span,
    pub replacement: String,
}

/// Shared remediation contract for both `rla-lint` and `rla-core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Remediation {
    TextPatch {
        summary: String,
        safety: FixSafety,
        edits: Vec<TextEdit>,
    },
    ShellCommand {
        summary: String,
        safety: FixSafety,
        program: String,
        args: Vec<String>,
        requires_sudo: bool,
    },
    InspectConfig {
        summary: String,
        target: ConfigFormat,
        path_hint: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub id: &'static str,
    pub stage: Stage,
    pub severity: Severity,
    pub span: Option<Span>,
    pub message: String,
    pub explanation: String,
    pub remediation: Option<Remediation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxOutcome {
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub log_report: Option<LogReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintReport {
    pub path: PathBuf,
    pub format: ConfigFormat,
    pub health: HealthStatus,
    pub diagnostics: Vec<Diagnostic>,
    pub sandbox: Option<SandboxOutcome>,
}