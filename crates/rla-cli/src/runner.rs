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
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to execute `{program}`"))?;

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
