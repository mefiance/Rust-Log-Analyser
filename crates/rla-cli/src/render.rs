use std::io::{self, Write};

use rla_core::{HealthStatus, LogReport, Severity};

/// Enables ANSI virtual terminal escape processing on Windows 10/11 consoles.
///
/// Always returns `true` on non-Windows targets.
pub fn enable_ansi_support() -> bool {
    #[cfg(not(windows))]
    {
        true
    }
    #[cfg(windows)]
    {
        const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
        const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetStdHandle(n_std_handle: u32) -> *mut std::ffi::c_void;
            fn GetConsoleMode(h_console_handle: *mut std::ffi::c_void, lp_mode: *mut u32) -> i32;
            fn SetConsoleMode(h_console_handle: *mut std::ffi::c_void, dw_mode: u32) -> i32;
        }

        // SAFETY: Standard Win32 kernel32 console API calls with valid handle checks and a
        // properly aligned stack-allocated `u32` out-pointer for `GetConsoleMode`.
        unsafe {
            let handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if handle.is_null() || handle as isize == -1 {
                return false;
            }
            let mut mode = 0u32;
            if GetConsoleMode(handle, &mut mode) == 0 {
                return std::env::var_os("WT_SESSION").is_some()
                    || std::env::var_os("TERM").is_some();
            }
            if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
                return true;
            }
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
        }
    }
}

/// Renders a concise, human-readable summary of `report` to `writer`.
pub fn render_report(
    report: &LogReport,
    use_color: bool,
    writer: &mut impl Write,
) -> io::Result<()> {
    let color = use_color && std::env::var_os("NO_COLOR").is_none();

    let (bold, dim, reset, red, yellow, green, cyan) = if color {
        (
            "\x1b[1m", "\x1b[2m", "\x1b[0m", "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[36m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let health_color = match report.health {
        HealthStatus::Healthy => green,
        HealthStatus::Degraded => yellow,
        HealthStatus::Broken => red,
    };

    writeln!(
        writer,
        "{bold}rla{reset} [{cyan}{}{reset}] status: {health_color}{bold}{}{reset}",
        report.source,
        report.health.label()
    )?;

    if let Some(cmd) = &report.command {
        match report.exit_code {
            Some(code) => writeln!(writer, "  {dim}command:{reset} {cmd} (exit {code})")?,
            None => writeln!(writer, "  {dim}command:{reset} {cmd}")?,
        }
    }

    writeln!(
        writer,
        "  {dim}processed:{reset} {} lines ({} errors, {} warnings, {} ok) in {:.2} ms ({:.1} MB/s, {} thread{})",
        report.stats.non_empty_lines,
        report.stats.error_lines,
        report.stats.warning_lines,
        report.stats.info_lines,
        report.stats.elapsed_ms,
        report.stats.throughput_mb_s,
        report.stats.threads_used,
        if report.stats.threads_used == 1 {
            ""
        } else {
            "s"
        }
    )?;

    if let Some(tf) = &report.terraform {
        render_terraform_analytics(tf, writer, bold, dim, reset, red, yellow, green, cyan)?;
    }

    if !report.findings.is_empty() {
        writeln!(writer)?;
        writeln!(writer, "{bold}Detected Issues & Common Fixes:{reset}")?;
        for finding in &report.findings {
            let sev_color = severity_color(finding.severity, red, yellow, cyan);
            let comps = if finding.components.is_empty() {
                String::new()
            } else {
                format!(" [{}]", finding.components.join(", "))
            };
            writeln!(
                writer,
                "  {sev_color}[{}]{reset} {bold}{}{reset} (x{}){comps}",
                finding.severity.label(),
                finding.title,
                finding.count
            )?;
            writeln!(writer, "    {dim}Cause:{reset} {}", finding.explanation)?;
            writeln!(writer, "    {green}Fix:{reset}   {}", finding.common_fix)?;
            writeln!(writer, "    {dim}Log:{reset}   {}", finding.sample_line)?;
        }
    }

    if !report.unknown_errors.is_empty() {
        writeln!(writer)?;
        writeln!(writer, "{bold}Other Errors / Warnings:{reset}")?;
        let display_cap = 10usize;
        for group in report.unknown_errors.iter().take(display_cap) {
            let sev_color = severity_color(group.severity, red, yellow, cyan);
            let comps = if group.components.is_empty() {
                String::new()
            } else {
                format!(" [{}]", group.components.join(", "))
            };
            writeln!(
                writer,
                "  {sev_color}[{}]{reset} (x{}){comps} {}",
                group.severity.label(),
                group.count,
                group.sample_line
            )?;
        }
        if report.unknown_errors.len() > display_cap {
            writeln!(
                writer,
                "  {dim}... and {} more grouped errors/warnings (export JSON for full list){reset}",
                report.unknown_errors.len() - display_cap
            )?;
        }
    }

    writeln!(writer)?;
    if report.findings.is_empty() && report.unknown_errors.is_empty() {
        writeln!(
            writer,
            "{green}{bold}Summary:{reset} Logs look healthy. Key events:"
        )?;
    } else {
        writeln!(writer, "{bold}Main Events (condensed):{reset}")?;
    }

    if report.main_events.is_empty() {
        writeln!(
            writer,
            "  {dim}No milestone events extracted ({} routine lines collapsed).{reset}",
            report.stats.collapsed_noise_lines
        )?;
    } else {
        for event in &report.main_events {
            let comp = event
                .component
                .as_deref()
                .map(|c| format!(" [{c}]"))
                .unwrap_or_default();
            let sample = event
                .sample_line
                .as_deref()
                .map(|s| format!(" — {dim}{s}{reset}"))
                .unwrap_or_default();
            writeln!(
                writer,
                "  - [{}] {}{} (x{}){sample}",
                event.category, event.summary, comp, event.count
            )?;
        }
        if report.stats.collapsed_noise_lines > 0 {
            writeln!(
                writer,
                "  {dim}({} routine/noise lines collapsed){reset}",
                report.stats.collapsed_noise_lines
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_terraform_analytics(
    tf: &rla_core::TerraformAnalytics,
    writer: &mut impl Write,
    bold: &str,
    dim: &str,
    reset: &str,
    red: &str,
    yellow: &str,
    green: &str,
    cyan: &str,
) -> io::Result<()> {
    writeln!(writer)?;
    writeln!(writer, "{bold}Terraform Analytics:{reset}")?;

    if tf.operation.is_some() || tf.version.is_some() {
        let op = tf.operation.as_deref().unwrap_or("unknown");
        match &tf.version {
            Some(ver) => writeln!(writer, "  {dim}operation:{reset} {cyan}{op}{reset} ({ver})")?,
            None => writeln!(writer, "  {dim}operation:{reset} {cyan}{op}{reset}")?,
        }
    }

    let c = &tf.changes;
    if tf.no_changes && !tf.has_plan_changes() {
        writeln!(writer, "  {dim}planned:{reset}   {green}no changes{reset}")?;
    } else if tf.has_plan_changes() {
        let mut extras = Vec::new();
        if c.to_replace > 0 {
            extras.push(format!("{yellow}+/-{} replace{reset}", c.to_replace));
        }
        if c.to_import > 0 {
            extras.push(format!("{cyan}+{} import{reset}", c.to_import));
        }
        let extra_suffix = if extras.is_empty() {
            String::new()
        } else {
            format!(", {}", extras.join(", "))
        };
        writeln!(
            writer,
            "  {dim}planned:{reset}   {green}+{} add{reset}, {yellow}~{} change{reset}, {red}-{} destroy{reset}{extra_suffix}",
            c.to_add, c.to_change, c.to_destroy
        )?;
    }

    if c.added > 0 || c.changed > 0 || c.destroyed > 0 || c.imported > 0 {
        let import_suffix = if c.imported > 0 {
            format!(", {cyan}+{} imported{reset}", c.imported)
        } else {
            String::new()
        };
        writeln!(
            writer,
            "  {dim}applied:{reset}   {green}+{} added{reset}, {yellow}~{} changed{reset}, {red}-{} destroyed{reset}{import_suffix}",
            c.added, c.changed, c.destroyed
        )?;
    }

    if tf.drift_detected {
        writeln!(
            writer,
            "  {dim}drift:{reset}     {yellow}objects changed outside Terraform{reset}"
        )?;
    }

    if let Some(lock_id) = &tf.state_lock_id {
        writeln!(
            writer,
            "  {dim}lock id:{reset}   {red}{lock_id}{reset} (unlock: `terraform force-unlock {lock_id}`)"
        )?;
    }

    if !tf.provider_breakdown.is_empty() {
        let formatted: Vec<String> = tf
            .provider_breakdown
            .iter()
            .map(|p| format!("{} ({})", p.provider, p.resource_count))
            .collect();
        writeln!(writer, "  {dim}providers:{reset} {}", formatted.join(", "))?;
    }

    if !tf.destructive_resources.is_empty() {
        writeln!(writer, "  {dim}destructive actions:{reset}")?;
        let display_cap = 10usize;
        for item in tf.destructive_resources.iter().take(display_cap) {
            if item.action == "replace" {
                writeln!(writer, "    {yellow}[REPLACE]{reset} {}", item.address)?;
            } else {
                writeln!(writer, "    {red}[DESTROY]{reset} {}", item.address)?;
            }
        }
        if tf.destructive_resources.len() > display_cap {
            writeln!(
                writer,
                "    {dim}... and {} more destructive resource(s){reset}",
                tf.destructive_resources.len() - display_cap
            )?;
        }
    }

    if !tf.errored_resources.is_empty() {
        writeln!(writer, "  {dim}errored resources:{reset}")?;
        let display_cap = 10usize;
        for addr in tf.errored_resources.iter().take(display_cap) {
            writeln!(writer, "    {red}{addr}{reset}")?;
        }
        if tf.errored_resources.len() > display_cap {
            writeln!(
                writer,
                "    {dim}... and {} more errored resource(s){reset}",
                tf.errored_resources.len() - display_cap
            )?;
        }
    }

    if !tf.slowest_resources.is_empty() {
        writeln!(writer, "  {dim}slowest operations:{reset}")?;
        for timing in tf.slowest_resources.iter().take(5) {
            writeln!(
                writer,
                "    {} ({}) - {}",
                timing.address,
                timing.action,
                format_duration_secs(timing.duration_secs)
            )?;
        }
    }

    Ok(())
}

fn format_duration_secs(secs: u64) -> String {
    if secs >= 3600 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h}h{m}m{s}s")
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        format!("{m}m{s}s")
    } else {
        format!("{secs}s")
    }
}

fn severity_color<'a>(sev: Severity, red: &'a str, yellow: &'a str, cyan: &'a str) -> &'a str {
    match sev {
        Severity::Critical | Severity::Error => red,
        Severity::Warning => yellow,
        Severity::Info | Severity::Debug => cyan,
    }
}

#[cfg(test)]
mod tests {
    use rla_core::{AnalyzeOptions, analyze_bytes};

    use super::{format_duration_secs, render_report};

    #[test]
    fn renders_terraform_analytics_with_ascii_markers() {
        let logs = "\
Terraform v1.9.8\n\
Note: Objects have changed outside of Terraform\n\
  # aws_instance.web must be replaced\n\
  # google_storage_bucket.old will be destroyed\n\
Plan: 1 to add, 0 to change, 2 to destroy.\n\
aws_instance.web: Creation complete after 1m15s [id=i-123]\n\
│ Error: Error acquiring the state lock\n\
│   ID:        a1b2c3d4-e5f6-7890-abcd-ef1234567890\n";

        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        let mut buf = Vec::new();
        render_report(&report, false, &mut buf).expect("render report");
        let output = String::from_utf8(buf).expect("utf8 output");

        assert!(output.contains("Terraform Analytics:"));
        assert!(output.contains("+1 add, ~0 change, -2 destroy, +/-1 replace"));
        assert!(output.contains("[REPLACE] aws_instance.web"));
        assert!(output.contains("[DESTROY] google_storage_bucket.old"));
        assert!(output.contains("terraform force-unlock a1b2c3d4-e5f6-7890-abcd-ef1234567890"));
        assert!(output.contains("objects changed outside Terraform"));
        assert!(output.contains("1m15s"));
        assert_eq!(format_duration_secs(3661), "1h1m1s");
    }

    #[test]
    fn omits_terraform_section_for_non_terraform_reports() {
        let logs = "api-1  | 2026-12-12T06:00:00Z INFO server listening on 0.0.0.0:8080\n";
        let report = analyze_bytes(logs.as_bytes(), &AnalyzeOptions::default());
        let mut buf = Vec::new();
        render_report(&report, false, &mut buf).expect("render report");
        let output = String::from_utf8(buf).expect("utf8 output");

        assert!(!output.contains("Terraform Analytics:"));
    }
}
