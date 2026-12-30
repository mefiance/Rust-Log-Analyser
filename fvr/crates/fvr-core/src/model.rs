use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Broken,
}

impl HealthStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "OK",
            Self::Degraded => "DEGRADED",
            Self::Broken => "BROKEN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFormat {
    Yaml,
    Dockerfile,
}

impl ConfigFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Dockerfile => "dockerfile",
        }
    }

    pub fn detect_from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile")
        {
            return Some(Self::Dockerfile);
        }
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "yml" | "yaml" => Some(Self::Yaml),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Hygiene,
    Syntax,
    Logic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn line_col(self, src: &str) -> (usize, usize) {
        let mut clamped = self.start.min(src.len());
        while clamped > 0 && !src.is_char_boundary(clamped) {
            clamped -= 1;
        }
        let prefix = &src[..clamped];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = prefix
            .rsplit('\n')
            .next()
            .map_or(1, |tail| tail.chars().count() + 1);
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Remediation {
    TextPatch {
        summary: String,
        safety: FixSafety,
        edits: Vec<TextEdit>,
    },
    Advice {
        summary: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub id: String,
    pub stage: Stage,
    pub severity: Severity,
    pub span: Option<Span>,
    pub message: String,
    pub explanation: String,
    pub remediation: Option<Remediation>,
}

impl Diagnostic {
    pub fn has_safe_patch(&self) -> bool {
        matches!(
            &self.remediation,
            Some(Remediation::TextPatch {
                safety: FixSafety::Safe,
                edits,
                ..
            }) if !edits.is_empty()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub schema_version: u32,
    pub path: PathBuf,
    pub format: ConfigFormat,
    pub health: HealthStatus,
    pub diagnostics: Vec<Diagnostic>,
    pub fixes_applied: usize,
    pub safe_fixes_available: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub schema_version: u32,
    pub files_scanned: usize,
    pub files_healthy: usize,
    pub files_degraded: usize,
    pub files_broken: usize,
    pub total_errors: usize,
    pub total_warnings: usize,
    pub total_fixes_applied: usize,
    pub total_safe_fixes_available: usize,
    pub elapsed_ms: f64,
    pub reports: Vec<LintReport>,
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ConfigFormat, Span};

    #[test]
    fn detects_supported_formats_case_insensitively() {
        assert_eq!(
            ConfigFormat::detect_from_path(Path::new("Dockerfile")),
            Some(ConfigFormat::Dockerfile)
        );
        assert_eq!(
            ConfigFormat::detect_from_path(Path::new("docker/Dockerfile.prod")),
            Some(ConfigFormat::Dockerfile)
        );
        assert_eq!(
            ConfigFormat::detect_from_path(Path::new("app.dockerfile")),
            Some(ConfigFormat::Dockerfile)
        );
        assert_eq!(
            ConfigFormat::detect_from_path(Path::new("compose.yml")),
            Some(ConfigFormat::Yaml)
        );
        assert_eq!(
            ConfigFormat::detect_from_path(Path::new(".github/workflows/CI.YAML")),
            Some(ConfigFormat::Yaml)
        );
        assert_eq!(
            ConfigFormat::detect_from_path(Path::new("Cargo.toml")),
            None
        );
        assert_eq!(ConfigFormat::detect_from_path(Path::new("main.rs")), None);
    }

    #[test]
    fn computes_utf8_safe_line_and_column() {
        let src = "héllo\nworld\n";
        assert_eq!(Span { start: 0, end: 1 }.line_col(src), (1, 1));
        assert_eq!(Span { start: 2, end: 3 }.line_col(src), (1, 2));
        assert_eq!(Span { start: 7, end: 8 }.line_col(src), (2, 1));
        assert_eq!(Span { start: 99, end: 99 }.line_col(src), (3, 1));
    }
}
