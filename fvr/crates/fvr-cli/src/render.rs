use std::fs;
use std::io::{self, Write};

use fvr_core::{Diagnostic, FixSafety, Remediation, ScanSummary, Severity};

struct Palette {
    bold: &'static str,
    dim: &'static str,
    reset: &'static str,
    red: &'static str,
    yellow: &'static str,
    green: &'static str,
    cyan: &'static str,
}

impl Palette {
    fn new(use_color: bool) -> Self {
        if use_color {
            Self {
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                reset: "\x1b[0m",
                red: "\x1b[31m",
                yellow: "\x1b[33m",
                green: "\x1b[32m",
                cyan: "\x1b[36m",
            }
        } else {
            Self {
                bold: "",
                dim: "",
                reset: "",
                red: "",
                yellow: "",
                green: "",
                cyan: "",
            }
        }
    }
}

pub fn render_summary(
    summary: &ScanSummary,
    use_color: bool,
    dry_run: bool,
    writer: &mut impl Write,
) -> io::Result<()> {
    let color = use_color && std::env::var_os("NO_COLOR").is_none();
    let p = Palette::new(color);

    for report in &summary.reports {
        if report.diagnostics.is_empty() {
            continue;
        }
        let source = fs::read_to_string(&report.path).ok();
        for diag in &report.diagnostics {
            render_diagnostic(
                diag,
                &report.path.display().to_string(),
                source.as_deref(),
                &p,
                writer,
            )?;
        }
    }

    let status_label = if summary.total_errors > 0 {
        format!("{}{}failed{}", p.red, p.bold, p.reset)
    } else if summary.total_warnings > 0 {
        format!("{}{}warnings{}", p.yellow, p.bold, p.reset)
    } else {
        format!("{}{}ok{}", p.green, p.bold, p.reset)
    };

    writeln!(
        writer,
        "{}fvr{} {status_label}: checked {} file(s) in {:.2} ms — {} error(s), {} warning(s)",
        p.bold,
        p.reset,
        summary.files_scanned,
        summary.elapsed_ms,
        summary.total_errors,
        summary.total_warnings
    )?;

    if summary.total_fixes_applied > 0 {
        writeln!(
            writer,
            "  {}fixed:{} applied {} safe fix(es)",
            p.green, p.reset, summary.total_fixes_applied
        )?;
    } else if summary.total_safe_fixes_available > 0 {
        let hint = if dry_run {
            "run `fvr --fix` (without `--dry-run`) to apply"
        } else {
            "run `fvr --fix` to apply automatically"
        };
        writeln!(
            writer,
            "  {}note:{} {} safe fix(es) available ({hint})",
            p.cyan, p.reset, summary.total_safe_fixes_available
        )?;
    }

    Ok(())
}

fn render_diagnostic(
    diag: &Diagnostic,
    path: &str,
    source: Option<&str>,
    p: &Palette,
    writer: &mut impl Write,
) -> io::Result<()> {
    let sev_color = match diag.severity {
        Severity::Critical | Severity::Error => p.red,
        Severity::Warning => p.yellow,
        Severity::Info => p.cyan,
    };

    writeln!(
        writer,
        "{sev_color}{}{}[{}]:{} {}{}{}",
        p.bold,
        diag.severity.label(),
        diag.id,
        p.reset,
        p.bold,
        diag.message,
        p.reset
    )?;

    if let (Some(span), Some(src)) = (diag.span, source) {
        let (line_no, col_no) = span.line_col(src);
        let gutter = line_no.to_string().len();

        writeln!(
            writer,
            "{}  -->{} {path}:{line_no}:{col_no}",
            p.cyan, p.reset
        )?;
        writeln!(
            writer,
            "{}{:>width$} |{}",
            p.dim,
            "",
            p.reset,
            width = gutter
        )?;
        if diag.id == "hygiene_hardcoded_secret" {
            writeln!(
                writer,
                "{}{line_no:>width$} |{} <redacted secret line>",
                p.dim,
                p.reset,
                width = gutter
            )?;
        } else {
            let line_str = src.lines().nth(line_no.saturating_sub(1)).unwrap_or("");
            writeln!(
                writer,
                "{}{line_no:>width$} |{} {line_str}",
                p.dim,
                p.reset,
                width = gutter
            )?;

            let span_len = span.end.saturating_sub(span.start).max(1);
            let max_caret = line_str
                .chars()
                .count()
                .saturating_sub(col_no.saturating_sub(1))
                .max(1);
            let carets = "^".repeat(span_len.min(max_caret).min(40));
            let pad = " ".repeat(col_no.saturating_sub(1));
            writeln!(
                writer,
                "{}{:>width$} |{} {pad}{sev_color}{carets}{}",
                p.dim,
                "",
                p.reset,
                p.reset,
                width = gutter
            )?;
        }
    } else {
        writeln!(writer, "{}  -->{} {path}", p.cyan, p.reset)?;
    }

    writeln!(writer, "  {}= note:{} {}", p.dim, p.reset, diag.explanation)?;

    match &diag.remediation {
        Some(Remediation::TextPatch {
            summary,
            safety: FixSafety::Safe,
            ..
        }) => {
            writeln!(writer, "  {}= fix (safe):{} {summary}", p.green, p.reset)?;
        }
        Some(Remediation::TextPatch { summary, .. }) | Some(Remediation::Advice { summary }) => {
            writeln!(writer, "  {}= help:{} {summary}", p.cyan, p.reset)?;
        }
        None => {}
    }

    writeln!(writer)?;
    Ok(())
}
