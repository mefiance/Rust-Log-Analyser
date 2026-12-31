mod cli;
mod git_hook;
mod render;

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use fvr_core::{SCHEMA_VERSION, ScanOptions, ScanSummary, scan_paths};

use cli::{Cli, Command, FailThreshold, HookAction, OutputFormat};

const EXIT_OK: u8 = 0;
const EXIT_RUNTIME_ERROR: u8 = 1;
const EXIT_GATE_ERROR: u8 = 3;
const EXIT_GATE_WARNING: u8 = 4;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) if is_broken_pipe(&err) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "fvr error: {err:#}");
            ExitCode::from(EXIT_RUNTIME_ERROR)
        }
    }
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_err| io_err.kind() == io::ErrorKind::BrokenPipe)
    })
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir()?;

    if let Some(Command::Hook { action }) = cli.command {
        match action {
            HookAction::Install {
                fail_on,
                no_interactive,
                force,
            } => git_hook::install_hook(&cwd, fail_on, !no_interactive, force)?,
            HookAction::Uninstall => git_hook::uninstall_hook(&cwd)?,
            HookAction::Status => git_hook::print_hook_status(&cwd)?,
        }
        return Ok(ExitCode::from(EXIT_OK));
    }

    let use_color = !cli.no_color && io::stdout().is_terminal();

    let (staged_repo_root, targets) = if cli.staged {
        let (repo_root, staged_files) = git_hook::staged_config_files(&cwd)?;
        if staged_files.is_empty() {
            let empty_summary = ScanSummary {
                schema_version: SCHEMA_VERSION,
                files_scanned: 0,
                files_healthy: 0,
                files_degraded: 0,
                files_broken: 0,
                total_errors: 0,
                total_warnings: 0,
                total_fixes_applied: 0,
                total_safe_fixes_available: 0,
                elapsed_ms: 0.0,
                reports: Vec::new(),
            };
            write_output(cli.format, &empty_summary, use_color, cli.dry_run, true)?;
            return Ok(ExitCode::from(EXIT_OK));
        }
        (Some(repo_root), staged_files)
    } else if cli.paths.is_empty() {
        (None, vec![PathBuf::from(".")])
    } else {
        (None, cli.paths)
    };

    let opts = ScanOptions {
        threads: cli.threads,
        fix: cli.fix,
        dry_run: cli.dry_run,
    };
    let mut summary = scan_paths(&targets, &opts)?;
    write_output(cli.format, &summary, use_color, cli.dry_run, false)?;

    let mut partial_stage_block = false;
    if !cli.fix
        && cli.interactive
        && cli.format == OutputFormat::Text
        && summary.total_safe_fixes_available > 0
        && prompt_apply_fixes(summary.total_safe_fixes_available)?
    {
        let fixable_paths: Vec<PathBuf> = summary
            .reports
            .iter()
            .filter(|r| r.safe_fixes_available > 0)
            .map(|r| r.path.clone())
            .collect();

        let mut restage_paths = Vec::new();
        let mut skipped_unstaged = Vec::new();
        if let Some(repo_root) = &staged_repo_root {
            for path in &fixable_paths {
                if git_hook::has_unstaged_changes(repo_root, path)? {
                    skipped_unstaged.push(path.clone());
                } else {
                    restage_paths.push(path.clone());
                }
            }
        }

        summary = scan_paths(
            &targets,
            &ScanOptions {
                threads: cli.threads,
                fix: true,
                dry_run: false,
            },
        )?;

        if let Some(repo_root) = &staged_repo_root {
            git_hook::stage_files(repo_root, &restage_paths)?;
            for path in &skipped_unstaged {
                let _ = writeln!(
                    io::stdout(),
                    "fvr note: skipped auto-staging {} because it has unstaged changes; review and run `git add`",
                    path.display()
                );
            }
            if !skipped_unstaged.is_empty() {
                partial_stage_block = true;
            }
        }

        write_output(cli.format, &summary, use_color, false, false)?;
    }

    if partial_stage_block {
        return Ok(ExitCode::from(EXIT_GATE_ERROR));
    }

    let exit_code = match cli.fail_on {
        FailThreshold::Never => EXIT_OK,
        FailThreshold::Error => {
            if summary.total_errors > 0 {
                EXIT_GATE_ERROR
            } else {
                EXIT_OK
            }
        }
        FailThreshold::Warning => {
            if summary.total_errors > 0 {
                EXIT_GATE_ERROR
            } else if summary.total_warnings > 0 {
                EXIT_GATE_WARNING
            } else {
                EXIT_OK
            }
        }
    };

    Ok(ExitCode::from(exit_code))
}

fn write_output(
    format: OutputFormat,
    summary: &ScanSummary,
    use_color: bool,
    dry_run: bool,
    empty_staged: bool,
) -> io::Result<()> {
    let res: io::Result<()> = {
        let stdout = io::stdout();
        let mut writer = BufWriter::new(stdout.lock());
        match format {
            OutputFormat::Text if empty_staged => {
                writeln!(writer, "fvr ok: no staged config files to check")
            }
            OutputFormat::Text => render::render_summary(summary, use_color, dry_run, &mut writer),
            OutputFormat::Json => serde_json::to_writer_pretty(&mut writer, summary)
                .map_err(io::Error::from)
                .and_then(|()| writer.write_all(b"\n")),
        }
        .and_then(|()| writer.flush())
    };
    match res {
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

fn prompt_apply_fixes(fix_count: usize) -> io::Result<bool> {
    let mut input = String::new();
    let read_ok = if io::stdin().is_terminal() {
        prompt_and_read(
            &mut BufReader::new(io::stdin().lock()),
            fix_count,
            &mut input,
        )?
    } else {
        read_from_controlling_tty(fix_count, &mut input)?
    };
    if !read_ok {
        return Ok(false);
    }
    let answer = input.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

fn prompt_and_read<R: BufRead>(
    reader: &mut R,
    fix_count: usize,
    out: &mut String,
) -> io::Result<bool> {
    let mut stderr = io::stderr();
    write!(stderr, "Apply {fix_count} safe fix(es) now? [y/N]: ")?;
    stderr.flush()?;
    let bytes = reader.read_line(out)?;
    Ok(bytes > 0)
}

#[cfg(unix)]
fn read_from_controlling_tty(fix_count: usize, out: &mut String) -> io::Result<bool> {
    let Ok(tty) = File::open("/dev/tty") else {
        return Ok(false);
    };
    let mut reader = BufReader::new(tty);
    prompt_and_read(&mut reader, fix_count, out)
}

#[cfg(windows)]
fn read_from_controlling_tty(fix_count: usize, out: &mut String) -> io::Result<bool> {
    let Ok(tty) = File::open("CONIN$") else {
        return Ok(false);
    };
    let mut reader = BufReader::new(tty);
    prompt_and_read(&mut reader, fix_count, out)
}

#[cfg(not(any(unix, windows)))]
fn read_from_controlling_tty(_fix_count: usize, _out: &mut String) -> io::Result<bool> {
    Ok(false)
}
