use std::path::Path;
use rla_core::{HealthStatus, Severity};
use crate::model::{ConfigFormat, Diagnostic, FixSafety, LintReport, Remediation, SandboxOutcome, Span, Stage, TextEdit};

pub struct LintOptions {
    pub run_sandbox: bool,
    pub timeout_secs: u64,
}

pub trait ConfigAnalyzer {
    fn format(&self) -> ConfigFormat;
    fn check_syntax(&self, src: &str, out: &mut Vec<Diagnostic>);
    fn check_logic(&self, src: &str, out: &mut Vec<Diagnostic>);

    fn verify_sandbox(&self, _path: &Path, _src: &str, _timeout_secs: u64) -> anyhow::Result<Option<SandboxOutcome>> {
        Ok(None)
    }
}

pub fn analyze_file(
    path: &Path,
    analyzer: &dyn ConfigAnalyzer,
    opts: &LintOptions,
) -> anyhow::Result<LintReport> {
    let src = std::fs::read_to_string(path)?;
    let mut diagnostics = Vec::new();

    // Stage 1a: Format-agnostic file hygiene
    check_common_hygiene(&src, &mut diagnostics);

    // Stage 1b: Format grammar & syntax
    analyzer.check_syntax(&src, &mut diagnostics);

    let fatal_syntax = diagnostics
        .iter()
        .any(|d| d.stage == Stage::Syntax && d.severity >= Severity::Error);

    // Stage 2: Semantic / performance / security logic
    if !fatal_syntax {
        analyzer.check_logic(&src, &mut diagnostics);
    }

    // Stage 3: Opt-in ephemeral runtime verification
    let sandbox = if !fatal_syntax && opts.run_sandbox {
        analyzer.verify_sandbox(path, &src, opts.timeout_secs)?
    } else {
        None
    };

    let has_err = diagnostics.iter().any(|d| d.severity >= Severity::Error)
        || sandbox.as_ref().is_some_and(|s| !s.passed);
    let has_warn = diagnostics.iter().any(|d| d.severity == Severity::Warning);
    let health = if has_err {
        HealthStatus::Broken
    } else if has_warn {
        HealthStatus::Degraded
    } else {
        HealthStatus::Healthy
    };

    Ok(LintReport {
        path: path.to_path_buf(),
        format: analyzer.format(),
        health,
        diagnostics,
        sandbox,
    })
}

pub fn check_common_hygiene(src: &str, out: &mut Vec<Diagnostic>) {
    if !src.is_empty() && !src.ends_with('\n') {
        out.push(Diagnostic {
            id: "hygiene_missing_eof_newline",
            stage: Stage::Syntax,
            severity: Severity::Warning,
            span: Some(Span { start: src.len(), end: src.len() }),
            message: "Missing trailing newline at end of file".into(),
            explanation: "POSIX tools, diffs, and heredoc parsers expect files to end with `\\n`.".into(),
            remediation: Some(Remediation::TextPatch {
                summary: "Append trailing newline".into(),
                safety: FixSafety::Safe,
                edits: vec![TextEdit {
                    span: Span { start: src.len(), end: src.len() },
                    replacement: "\n".into(),
                }],
            }),
        });
    }

    if let Some(pos) = src.find("\r\n") {
        out.push(Diagnostic {
            id: "hygiene_crlf_line_endings",
            stage: Stage::Syntax,
            severity: Severity::Error,
            span: Some(Span { start: pos, end: pos + 2 }),
            message: "Windows CRLF (`\\r\\n`) line endings detected".into(),
            explanation: "Linux container scripts and config parsers often break on trailing `\\r`.".into(),
            remediation: None, // Replace all `\r\n` -> `\n` as a TextPatch in your implementation
        });
    }
}