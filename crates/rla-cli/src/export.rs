use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use rla_core::LogReport;

/// Writes `report` as pretty-printed JSON to `path`, creating parent directories if needed.
pub fn write_json_report(report: &LogReport, path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory `{}`", parent.display()))?;
    }
    let file =
        File::create(path).with_context(|| format!("failed to create `{}`", path.display()))?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, report)
        .with_context(|| format!("failed to serialize JSON to `{}`", path.display()))?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Offers to save `report` to a user-chosen JSON path when running in an interactive terminal.
pub fn maybe_prompt_json_export(report: &LogReport, no_prompt: bool) -> anyhow::Result<()> {
    if no_prompt || !io::stdout().is_terminal() {
        return Ok(());
    }

    let mut input = String::new();
    let read_ok = if io::stdin().is_terminal() {
        prompt_and_read(&mut BufReader::new(io::stdin().lock()), &mut input)?
    } else {
        read_from_controlling_tty(&mut input)?
    };

    if !read_ok {
        return Ok(());
    }

    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let resolved = expand_home_prefix(trimmed);
    write_json_report(report, &resolved)?;
    println!("Saved JSON report to {}", resolved.display());
    Ok(())
}

fn prompt_and_read<R: BufRead>(reader: &mut R, out: &mut String) -> io::Result<bool> {
    print!("\nSave structured logs to JSON? Enter file path (or press Enter to skip): ");
    io::stdout().flush()?;
    let bytes_read = reader.read_line(out)?;
    Ok(bytes_read > 0)
}

#[cfg(unix)]
fn read_from_controlling_tty(out: &mut String) -> io::Result<bool> {
    let Ok(tty) = File::open("/dev/tty") else {
        return Ok(false);
    };
    let mut reader = BufReader::new(tty);
    prompt_and_read(&mut reader, out)
}

#[cfg(not(unix))]
fn read_from_controlling_tty(_out: &mut String) -> io::Result<bool> {
    Ok(false)
}

fn expand_home_prefix(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}
