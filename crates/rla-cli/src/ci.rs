use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use rla_core::{HealthStatus, LogReport, Severity};

use crate::cli::FailThreshold;
use crate::render_markdown::render_markdown_report;

pub const GITHUB_STEP_SUMMARY_LIMIT: usize = 1_048_576;
pub const DEFAULT_SUMMARY_CAP: usize = 900 * 1024;
const SUMMARY_SAFETY_MARGIN: usize = 4096;
const MIN_SUMMARY_BUDGET: usize = 256;

pub const EXIT_OK: u8 = 0;
pub const EXIT_RUNTIME_ERROR: u8 = 1;
pub const EXIT_USAGE_ERROR: u8 = 2;
pub const EXIT_GATE_ERROR: u8 = 3;
pub const EXIT_GATE_WARNING: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvaluation {
    pub threshold: FailThreshold,
    pub highest_severity: Option<Severity>,
    pub passed: bool,
    pub exit_code: u8,
}

pub fn effective_threshold(ci: bool, fail_on: Option<FailThreshold>) -> FailThreshold {
    if let Some(threshold) = fail_on {
        return threshold;
    }
    if ci {
        FailThreshold::Error
    } else {
        FailThreshold::Never
    }
}

pub fn highest_report_severity(report: &LogReport) -> Option<Severity> {
    let mut highest: Option<Severity> = None;

    for sev in report
        .findings
        .iter()
        .map(|f| f.severity)
        .chain(report.unknown_errors.iter().map(|u| u.severity))
    {
        highest = Some(highest.map_or(sev, |cur| cur.max(sev)));
    }

    if report.stats.error_lines > 0 || report.health == HealthStatus::Broken {
        highest = Some(highest.map_or(Severity::Error, |cur| cur.max(Severity::Error)));
    } else if report.stats.warning_lines > 0 || report.health == HealthStatus::Degraded {
        highest = Some(highest.map_or(Severity::Warning, |cur| cur.max(Severity::Warning)));
    }

    highest
}

pub fn evaluate_gate(report: &LogReport, threshold: FailThreshold) -> GateEvaluation {
    let highest_severity = highest_report_severity(report);
    let (passed, exit_code) = match threshold {
        FailThreshold::Never => (true, EXIT_OK),
        FailThreshold::Critical => {
            if highest_severity >= Some(Severity::Critical) {
                (false, EXIT_GATE_ERROR)
            } else {
                (true, EXIT_OK)
            }
        }
        FailThreshold::Error => {
            if highest_severity >= Some(Severity::Error) {
                (false, EXIT_GATE_ERROR)
            } else {
                (true, EXIT_OK)
            }
        }
        FailThreshold::Warning => {
            if highest_severity >= Some(Severity::Error) {
                (false, EXIT_GATE_ERROR)
            } else if highest_severity >= Some(Severity::Warning) {
                (false, EXIT_GATE_WARNING)
            } else {
                (true, EXIT_OK)
            }
        }
    };

    GateEvaluation {
        threshold,
        highest_severity,
        passed,
        exit_code,
    }
}

pub fn write_step_summary(
    report: &LogReport,
    gate: Option<&GateEvaluation>,
    summary_out: Option<&Path>,
    ci: bool,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(path) = summary_out {
        ensure_parent_dir(path)?;
        let markdown = render_markdown_report(report, gate, DEFAULT_SUMMARY_CAP);
        fs::write(path, markdown)
            .with_context(|| format!("failed to write summary file `{}`", path.display()))?;
        return Ok(Some(path.to_path_buf()));
    }

    if ci
        && let Some(env_path) = std::env::var_os("GITHUB_STEP_SUMMARY")
        && !env_path.is_empty()
    {
        let path = PathBuf::from(env_path);
        return append_summary_file(&path, report, gate, GITHUB_STEP_SUMMARY_LIMIT);
    }

    Ok(None)
}

fn append_summary_file(
    path: &Path,
    report: &LogReport,
    gate: Option<&GateEvaluation>,
    limit: usize,
) -> anyhow::Result<Option<PathBuf>> {
    let existing_len = match fs::metadata(path) {
        Ok(meta) => usize::try_from(meta.len()).unwrap_or(usize::MAX),
        Err(err) if err.kind() == io::ErrorKind::NotFound => 0,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to stat summary file `{}`", path.display()));
        }
    };

    let budget = limit
        .saturating_sub(existing_len.saturating_add(SUMMARY_SAFETY_MARGIN))
        .min(DEFAULT_SUMMARY_CAP);
    if budget < MIN_SUMMARY_BUDGET {
        let _ = writeln!(
            io::stderr(),
            "rla warning: step summary file is near the 1 MiB limit; skipping append"
        );
        return Ok(None);
    }

    ensure_parent_dir(path)?;
    let markdown = render_markdown_report(report, gate, budget);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open summary file `{}`", path.display()))?;
    if existing_len > 0 {
        file.write_all(b"\n")
            .with_context(|| format!("failed to append separator to `{}`", path.display()))?;
    }
    file.write_all(markdown.as_bytes())
        .with_context(|| format!("failed to append summary to `{}`", path.display()))?;
    file.flush()
        .with_context(|| format!("failed to flush summary file `{}`", path.display()))?;
    Ok(Some(path.to_path_buf()))
}

fn ensure_parent_dir(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create summary directory `{}`", parent.display())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rla_core::{AnalyzeOptions, LogSource, analyze_bytes};

    use super::{
        EXIT_GATE_ERROR, EXIT_GATE_WARNING, EXIT_OK, GITHUB_STEP_SUMMARY_LIMIT,
        append_summary_file, effective_threshold, evaluate_gate, write_step_summary,
    };
    use crate::cli::FailThreshold;

    fn unique_temp_dir(name: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rla-ci-{name}-{stamp}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn resolves_effective_threshold() {
        assert_eq!(effective_threshold(false, None), FailThreshold::Never);
        assert_eq!(effective_threshold(true, None), FailThreshold::Error);
        assert_eq!(
            effective_threshold(true, Some(FailThreshold::Never)),
            FailThreshold::Never
        );
        assert_eq!(
            effective_threshold(false, Some(FailThreshold::Warning)),
            FailThreshold::Warning
        );
    }

    #[test]
    fn evaluates_gate_across_severities_and_thresholds() {
        let healthy = analyze_bytes(
            b"api-1 | 2026-12-12T06:00:00Z INFO server listening on 0.0.0.0:8080\n",
            &AnalyzeOptions::default(),
        );
        assert_eq!(
            evaluate_gate(&healthy, FailThreshold::Warning).exit_code,
            EXIT_OK
        );

        let warn_only = analyze_bytes(
            b"api-1 | 2026-12-12T06:00:00Z WARN retrying connection\n",
            &AnalyzeOptions::default(),
        );
        assert_eq!(
            evaluate_gate(&warn_only, FailThreshold::Error).exit_code,
            EXIT_OK
        );
        let warn_gate = evaluate_gate(&warn_only, FailThreshold::Warning);
        assert!(!warn_gate.passed);
        assert_eq!(warn_gate.exit_code, EXIT_GATE_WARNING);

        let broken = analyze_bytes(
            b"api-1 | 2026-12-12T06:00:00Z ERROR bind: address already in use\n",
            &AnalyzeOptions::default(),
        );
        let err_gate = evaluate_gate(&broken, FailThreshold::Error);
        assert!(!err_gate.passed);
        assert_eq!(err_gate.exit_code, EXIT_GATE_ERROR);
        assert_eq!(
            evaluate_gate(&broken, FailThreshold::Warning).exit_code,
            EXIT_GATE_ERROR
        );
        assert_eq!(
            evaluate_gate(&broken, FailThreshold::Never).exit_code,
            EXIT_OK
        );

        let critical = analyze_bytes(
            b"Dec 12 06:00:01 ubuntu kernel: Out of memory: Kill process 123 (java)\n",
            &AnalyzeOptions::default(),
        );
        let crit_gate = evaluate_gate(&critical, FailThreshold::Critical);
        assert!(!crit_gate.passed);
        assert_eq!(crit_gate.exit_code, EXIT_GATE_ERROR);
    }

    #[test]
    fn terraform_detailed_exitcode_2_with_clean_plan_passes_error_gate() {
        let tf_plan = b"Terraform v1.9.8\nPlan: 1 to add, 0 to change, 0 to destroy.\n";
        let report = analyze_bytes(
            tf_plan,
            &AnalyzeOptions {
                source: LogSource::Terraform,
                exit_code: Some(2),
                ..AnalyzeOptions::default()
            },
        );
        let gate = evaluate_gate(&report, FailThreshold::Error);
        assert!(gate.passed);
        assert_eq!(gate.exit_code, EXIT_OK);
    }

    #[test]
    fn writes_summary_out_and_appends_safely_with_limit() {
        let dir = unique_temp_dir("summary");
        let report = analyze_bytes(
            b"api-1 | 2026-12-12T06:00:00Z ERROR bind: address already in use\n",
            &AnalyzeOptions::default(),
        );
        let gate = evaluate_gate(&report, FailThreshold::Error);

        let explicit = dir.join("nested").join("summary.md");
        let written =
            write_step_summary(&report, Some(&gate), Some(&explicit), false).expect("write out");
        assert_eq!(written.as_deref(), Some(explicit.as_path()));
        let first = fs::read_to_string(&explicit).expect("read summary");
        assert!(first.contains("RLA Report"));
        assert!(first.contains("FAILED (exit 3)"));

        let written_again =
            write_step_summary(&report, Some(&gate), Some(&explicit), false).expect("overwrite");
        assert_eq!(written_again.as_deref(), Some(explicit.as_path()));
        let second = fs::read_to_string(&explicit).expect("read overwritten summary");
        assert_eq!(second.matches("### RLA Report").count(), 1);

        let append_path = dir.join("step.md");
        fs::write(&append_path, "Previous step output\n").expect("seed summary");
        let appended = append_summary_file(
            &append_path,
            &report,
            Some(&gate),
            GITHUB_STEP_SUMMARY_LIMIT,
        )
        .expect("append summary");
        assert_eq!(appended.as_deref(), Some(append_path.as_path()));
        let combined = fs::read_to_string(&append_path).expect("read appended summary");
        assert!(combined.starts_with("Previous step output\n\n### RLA Report"));

        let near_limit = dir.join("full.md");
        let oversized = vec![b'x'; GITHUB_STEP_SUMMARY_LIMIT - 2048];
        fs::write(&near_limit, &oversized).expect("seed near-full summary");
        let skipped =
            append_summary_file(&near_limit, &report, Some(&gate), GITHUB_STEP_SUMMARY_LIMIT)
                .expect("skip cleanly");
        assert!(skipped.is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
