use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Context;
use rayon::prelude::*;

use crate::dockerfile::DockerfileAnalyzer;
use crate::hygiene::check_common_hygiene;
use crate::model::{
    ConfigFormat, Diagnostic, HealthStatus, LintReport, SCHEMA_VERSION, ScanSummary, Severity,
};
use crate::patch::apply_safe_fixes;
use crate::yaml::YamlAnalyzer;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "vendor",
    ".terraform",
];

pub trait ConfigAnalyzer {
    fn format(&self) -> ConfigFormat;
    fn check_syntax(&self, src: &str, out: &mut Vec<Diagnostic>);
    fn check_logic(&self, src: &str, out: &mut Vec<Diagnostic>);
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub threads: Option<usize>,
    pub fix: bool,
    pub dry_run: bool,
}

pub fn analyze_str(path: &Path, format: ConfigFormat, src: &str) -> LintReport {
    let mut diagnostics = Vec::new();
    check_common_hygiene(src, &mut diagnostics);

    match format {
        ConfigFormat::Dockerfile => {
            let analyzer = DockerfileAnalyzer;
            analyzer.check_syntax(src, &mut diagnostics);
            analyzer.check_logic(src, &mut diagnostics);
        }
        ConfigFormat::Yaml => {
            let analyzer = YamlAnalyzer::for_path(path);
            analyzer.check_syntax(src, &mut diagnostics);
            analyzer.check_logic(src, &mut diagnostics);
        }
    }

    build_report(path.to_path_buf(), format, diagnostics, 0)
}

pub fn analyze_file(path: &Path, opts: &ScanOptions) -> anyhow::Result<LintReport> {
    let format = ConfigFormat::detect_from_path(path)
        .with_context(|| format!("unsupported config file `{}`", path.display()))?;
    let src =
        fs::read_to_string(path).with_context(|| format!("failed to read `{}`", path.display()))?;

    let initial = analyze_str(path, format, &src);
    if !opts.fix || initial.safe_fixes_available == 0 {
        return Ok(initial);
    }

    let (patched, applied) = apply_safe_fixes(&src, &initial.diagnostics);
    if applied == 0 || opts.dry_run {
        return Ok(initial);
    }

    fs::write(path, &patched)
        .with_context(|| format!("failed to write fixed file `{}`", path.display()))?;
    let rechecked = analyze_str(path, format, &patched);
    Ok(build_report(
        path.to_path_buf(),
        format,
        rechecked.diagnostics,
        applied,
    ))
}

pub fn collect_supported_files(paths: &[PathBuf]) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_file() {
            if ConfigFormat::detect_from_path(path).is_some() {
                files.push(path.clone());
            }
        } else if path.is_dir() {
            walk_dir(path, &mut files)?;
        } else if !path.exists() {
            anyhow::bail!("path does not exist: `{}`", path.display());
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory `{}`", dir.display()))?;
    for entry in entries {
        let entry =
            entry.with_context(|| format!("failed to read entry in `{}`", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            let skip = name.to_str().is_some_and(|s| SKIP_DIRS.contains(&s));
            if !skip {
                walk_dir(&path, out)?;
            }
        } else if ConfigFormat::detect_from_path(&path).is_some() {
            out.push(path);
        }
    }
    Ok(())
}

pub fn scan_paths(paths: &[PathBuf], opts: &ScanOptions) -> anyhow::Result<ScanSummary> {
    let started = Instant::now();
    let files = collect_supported_files(paths)?;

    let results: Vec<anyhow::Result<LintReport>> = if let Some(threads) = opts.threads
        && threads > 0
    {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .context("failed to initialize Rayon thread pool")?;
        pool.install(|| files.par_iter().map(|p| analyze_file(p, opts)).collect())
    } else {
        files.par_iter().map(|p| analyze_file(p, opts)).collect()
    };

    let mut reports = Vec::with_capacity(results.len());
    for res in results {
        reports.push(res?);
    }

    let mut files_healthy = 0usize;
    let mut files_degraded = 0usize;
    let mut files_broken = 0usize;
    let mut total_errors = 0usize;
    let mut total_warnings = 0usize;
    let mut total_fixes_applied = 0usize;
    let mut total_safe_fixes_available = 0usize;

    for report in &reports {
        match report.health {
            HealthStatus::Healthy => files_healthy += 1,
            HealthStatus::Degraded => files_degraded += 1,
            HealthStatus::Broken => files_broken += 1,
        }
        for diag in &report.diagnostics {
            if diag.severity >= Severity::Error {
                total_errors += 1;
            } else if diag.severity == Severity::Warning {
                total_warnings += 1;
            }
        }
        total_fixes_applied += report.fixes_applied;
        total_safe_fixes_available += report.safe_fixes_available;
    }

    Ok(ScanSummary {
        schema_version: SCHEMA_VERSION,
        files_scanned: reports.len(),
        files_healthy,
        files_degraded,
        files_broken,
        total_errors,
        total_warnings,
        total_fixes_applied,
        total_safe_fixes_available,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        reports,
    })
}

fn build_report(
    path: PathBuf,
    format: ConfigFormat,
    diagnostics: Vec<Diagnostic>,
    fixes_applied: usize,
) -> LintReport {
    let has_err = diagnostics.iter().any(|d| d.severity >= Severity::Error);
    let has_warn = diagnostics.iter().any(|d| d.severity == Severity::Warning);
    let health = if has_err {
        HealthStatus::Broken
    } else if has_warn {
        HealthStatus::Degraded
    } else {
        HealthStatus::Healthy
    };
    let safe_fixes_available = diagnostics.iter().filter(|d| d.has_safe_patch()).count();

    LintReport {
        schema_version: SCHEMA_VERSION,
        path,
        format,
        health,
        diagnostics,
        fixes_applied,
        safe_fixes_available,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{ScanOptions, scan_paths};

    #[test]
    fn scans_directory_in_parallel_and_applies_safe_fixes() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("fvr-core-scan-{stamp}"));
        let ignored = dir.join("node_modules");
        fs::create_dir_all(&ignored).expect("create dirs");
        fs::write(ignored.join("skip.yml"), "a: 1\r\n").expect("write ignored");

        let df = dir.join("Dockerfile");
        fs::write(&df, "from alpine:3.20\r\ncoppy . /app\r\nUSER nobody").expect("write df");

        let yml = dir.join("compose.yml");
        fs::write(&yml, "services:\n  api:\n\timage: nginx:1.27\n").expect("write yml");

        let summary =
            scan_paths(std::slice::from_ref(&dir), &ScanOptions::default()).expect("scan");
        assert_eq!(summary.files_scanned, 2);
        assert!(summary.total_errors >= 2);
        assert!(summary.total_safe_fixes_available >= 4);

        let fixed = scan_paths(
            std::slice::from_ref(&dir),
            &ScanOptions {
                fix: true,
                dry_run: false,
                threads: Some(2),
            },
        )
        .expect("fix scan");
        assert_eq!(fixed.total_errors, 0);
        assert!(fixed.total_fixes_applied >= 4);

        let df_after = fs::read_to_string(&df).expect("read df");
        assert_eq!(df_after, "FROM alpine:3.20\nCOPY . /app\nUSER nobody\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
