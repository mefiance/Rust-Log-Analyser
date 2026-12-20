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

fn severity_color<'a>(sev: Severity, red: &'a str, yellow: &'a str, cyan: &'a str) -> &'a str {
    match sev {
        Severity::Critical | Severity::Error => red,
        Severity::Warning => yellow,
        Severity::Info | Severity::Debug => cyan,
    }
}
