use std::io::Read;
use std::process::{Command, Stdio};

use anyhow::Context;

/// Combined output and exit status captured from a wrapped DevOps command.
pub struct CommandOutput {
    pub bytes: Vec<u8>,
    pub exit_code: Option<i32>,
}

/// Runs `program` with `args`, draining stdout and stderr concurrently to avoid pipe deadlocks.
pub fn run_command(program: &str, args: &[String]) -> anyhow::Result<CommandOutput> {
    let mut child =
        spawn_command(program, args).with_context(|| format!("failed to execute `{program}`"))?;

    let mut stdout = child
        .stdout
        .take()
        .context("child stdout pipe was not captured")?;
    let mut stderr = child
        .stderr
        .take()
        .context("child stderr pipe was not captured")?;

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stdout.read_to_end(&mut buf)?;
            Ok(buf)
        });
        let err_handle = scope.spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stderr.read_to_end(&mut buf)?;
            Ok(buf)
        });

        let out = out_handle
            .join()
            .map_err(|_| anyhow::anyhow!("stdout reader thread panicked"))?;
        let err = err_handle
            .join()
            .map_err(|_| anyhow::anyhow!("stderr reader thread panicked"))?;
        Ok::<_, anyhow::Error>((out?, err?))
    })?;

    let status = child
        .wait()
        .with_context(|| format!("failed waiting on `{program}`"))?;

    let mut bytes = stdout_res;
    if !stderr_res.is_empty() {
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(&stderr_res);
    }

    Ok(CommandOutput {
        bytes,
        exit_code: status.code(),
    })
}

fn spawn_command(program: &str, args: &[String]) -> std::io::Result<std::process::Child> {
    let initial = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    #[cfg(windows)]
    {
        if let Err(ref err) = initial
            && err.kind() == std::io::ErrorKind::NotFound
            && let Some(resolved) = resolve_windows_shim(program)
        {
            return Command::new(resolved)
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
        }
    }

    initial
}

#[cfg(windows)]
fn resolve_windows_shim(program: &str) -> Option<std::path::PathBuf> {
    use std::path::Path;

    let prog_path = Path::new(program);
    if prog_path.components().count() > 1 || prog_path.extension().is_some() {
        return None;
    }

    let path_var = std::env::var_os("PATH")?;
    let exts: Vec<String> = std::env::var_os("PATHEXT")
        .and_then(|v| v.into_string().ok())
        .map(|s| {
            s.split(';')
                .filter(|e| !e.is_empty())
                .map(|e| e.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_else(|| vec![".exe".into(), ".cmd".into(), ".bat".into(), ".com".into()]);

    for dir in std::env::split_paths(&path_var) {
        for ext in &exts {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
