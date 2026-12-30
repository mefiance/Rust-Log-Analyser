mod cli;
mod config;
mod export;
mod render;
mod render_helm;
mod render_terraform;
mod runner;
mod shell_init;

use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::Parser;
use rla_core::{
    AnalyzeOptions, LogSource, MappedInput, analyze_bytes, detect_from_command, detect_from_path,
};

use cli::Cli;
use config::RlaConfig;

enum InputSource {
    SingleMapped {
        mapped: MappedInput,
        path_hint: Option<LogSource>,
    },
    Bytes {
        bytes: Vec<u8>,
        command: Option<String>,
        exit_code: Option<i32>,
        command_hint: Option<LogSource>,
        path_hint: Option<LogSource>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("rla error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    let cfg = RlaConfig::load();

    if cli.files.is_empty()
        && let Some(first) = cli.args.first()
    {
        match first.as_str() {
            "init" => return shell_init::run_init(&cli.args[1..], &cfg),
            "setup" => return shell_init::run_setup(&cli.args[1..]),
            "config" => return shell_init::run_config(&cfg),
            _ => {}
        }
    }

    let threads = cli.threads.or(cfg.threads);
    let max_events = cli.max_events.or(cfg.max_events).unwrap_or(15);
    let no_color = cli.no_color || cfg.no_color;
    let no_prompt = cli.no_prompt || cfg.no_prompt;

    let Some(input) = resolve_input(&cli)? else {
        eprintln!("Usage:");
        eprintln!("  rla docker compose logs --tail 50");
        eprintln!("  kubectl logs my-pod | rla");
        eprintln!("  rla /var/log/syslog -o report.json");
        eprintln!("  rla setup                          # opt-in shell automation");
        return Ok(ExitCode::from(2));
    };

    let report = match &input {
        InputSource::SingleMapped { mapped, path_hint } => analyze_bytes(
            mapped.as_bytes(),
            &AnalyzeOptions {
                source: cli.source,
                threads,
                max_events,
                command: None,
                exit_code: None,
                command_hint: None,
                path_hint: *path_hint,
            },
        ),
        InputSource::Bytes {
            bytes,
            command,
            exit_code,
            command_hint,
            path_hint,
        } => analyze_bytes(
            bytes.as_slice(),
            &AnalyzeOptions {
                source: cli.source,
                threads,
                max_events,
                command: command.clone(),
                exit_code: *exit_code,
                command_hint: *command_hint,
                path_hint: *path_hint,
            },
        ),
    };

    let use_color = !no_color && io::stdout().is_terminal() && render::enable_ansi_support();
    {
        let stdout = io::stdout();
        let mut writer = BufWriter::new(stdout.lock());
        render::render_report(&report, use_color, &mut writer)?;
        writer.flush()?;
    }

    if let Some(out_path) = &cli.out {
        export::write_json_report(&report, out_path)?;
        println!("Saved JSON report to {}", out_path.display());
    } else {
        export::maybe_prompt_json_export(&report, no_prompt)?;
    }

    Ok(ExitCode::SUCCESS)
}

fn resolve_input(cli: &Cli) -> anyhow::Result<Option<InputSource>> {
    if !cli.files.is_empty() {
        return read_files(&cli.files).map(Some);
    }

    if !cli.args.is_empty() {
        let all_existing_files = cli.args.iter().all(|arg| Path::new(arg).is_file());
        if all_existing_files {
            let paths: Vec<PathBuf> = cli.args.iter().map(PathBuf::from).collect();
            return read_files(&paths).map(Some);
        }

        let program = &cli.args[0];
        let cmd_args = &cli.args[1..];
        let cmd_display = cli.args.join(" ");
        let output = runner::run_command(program, cmd_args)?;
        let command_hint = detect_from_command(&cli.args);

        return Ok(Some(InputSource::Bytes {
            bytes: output.bytes,
            command: Some(cmd_display),
            exit_code: output.exit_code,
            command_hint,
            path_hint: None,
        }));
    }

    if !io::stdin().is_terminal() {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .read_to_end(&mut bytes)
            .context("failed to read piped stdin")?;
        return Ok(Some(InputSource::Bytes {
            bytes,
            command: None,
            exit_code: None,
            command_hint: None,
            path_hint: None,
        }));
    }

    Ok(None)
}

fn read_files(paths: &[PathBuf]) -> anyhow::Result<InputSource> {
    if paths.len() == 1 {
        let path = &paths[0];
        let mapped = MappedInput::open_file(path)
            .with_context(|| format!("failed to open `{}`", path.display()))?;
        return Ok(InputSource::SingleMapped {
            mapped,
            path_hint: detect_from_path(path),
        });
    }

    let mut combined = Vec::new();
    let mut path_hint = None;
    for path in paths {
        if path_hint.is_none() {
            path_hint = detect_from_path(path);
        }
        let mapped = MappedInput::open_file(path)
            .with_context(|| format!("failed to open `{}`", path.display()))?;
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(mapped.as_bytes());
    }

    Ok(InputSource::Bytes {
        bytes: combined,
        command: None,
        exit_code: None,
        command_hint: None,
        path_hint,
    })
}
