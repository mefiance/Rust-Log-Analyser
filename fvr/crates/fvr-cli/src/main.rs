mod cli;
mod render;

use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use fvr_core::{ScanOptions, scan_paths};

use cli::{Cli, FailThreshold, OutputFormat};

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
    let targets = if cli.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        cli.paths
    };

    let opts = ScanOptions {
        threads: cli.threads,
        fix: cli.fix,
        dry_run: cli.dry_run,
    };
    let summary = scan_paths(&targets, &opts)?;

    let use_color = !cli.no_color && io::stdout().is_terminal();
    let render_res: io::Result<()> = {
        let stdout = io::stdout();
        let mut writer = BufWriter::new(stdout.lock());
        match cli.format {
            OutputFormat::Text => {
                render::render_summary(&summary, use_color, cli.dry_run, &mut writer)
            }
            OutputFormat::Json => serde_json::to_writer_pretty(&mut writer, &summary)
                .map_err(io::Error::from)
                .and_then(|()| writer.write_all(b"\n")),
        }
        .and_then(|()| writer.flush())
    };
    if let Err(err) = render_res
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(err.into());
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
