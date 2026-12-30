mod analyzer;
mod dockerfile;
mod hygiene;
mod model;
mod patch;
mod yaml;

pub use analyzer::{
    ConfigAnalyzer, ScanOptions, analyze_file, analyze_str, collect_supported_files, scan_paths,
};
pub use model::{
    ConfigFormat, Diagnostic, FixSafety, HealthStatus, LintReport, Remediation, SCHEMA_VERSION,
    ScanSummary, Severity, Span, Stage, TextEdit,
};
pub use patch::{PatchError, apply_safe_fixes, apply_text_edits};
