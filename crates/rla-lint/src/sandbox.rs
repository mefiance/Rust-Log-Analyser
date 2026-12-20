use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rla_core::{AnalyzeOptions, LogSource, analyze_bytes};
use crate::model::SandboxOutcome;

struct SandboxGuard {
    container_name: String,
    image_tag: String,
    temp_dir: PathBuf,
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("docker")
            .args(["rmi", "-f", &self.image_tag])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

pub fn verify_dockerfile(dockerfile_path: &Path, timeout_secs: u64) -> anyhow::Result<SandboxOutcome> {
    let started = Instant::now();
    let run_id = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let temp_dir = std::env::temp_dir().join(format!("rla-sandbox-{run_id}"));
    std::fs::create_dir_all(&temp_dir)?;

    let guard = SandboxGuard {
        container_name: format!("rla-test-{run_id}"),
        image_tag: format!("rla-sandbox:{run_id}"),
        temp_dir: temp_dir.clone(),
    };

    let build_ctx = dockerfile_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let build = Command::new("docker")
        .args(["build", "--label", "rla.ephemeral=true", "-t", &guard.image_tag, "-f"])
        .arg(dockerfile_path)
        .arg(build_ctx)
        .output()
        .context("failed to invoke `docker build`")?;

    let mut combined_logs = [build.stdout, build.stderr].concat();
    if !build.status.success() {
        let report = analyze_bytes(&combined_logs, &AnalyzeOptions {
            source: LogSource::Docker,
            command: Some("docker build".into()),
            exit_code: build.status.code(),
            ..Default::default()
        });
        return Ok(SandboxOutcome {
            passed: false,
            exit_code: build.status.code(),
            duration_ms: started.elapsed().as_millis() as u64,
            log_report: Some(report),
        });
    }

    let mut child = Command::new("docker")
        .args([
            "run", "--name", &guard.container_name,
            "--label", "rla.ephemeral=true",
            "--memory", "256m", "--cpus", "1", "--pids-limit", "128",
            "--network", "none",
            &guard.image_tag,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to start sandbox container")?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    let out = child.wait_with_output()?;
    combined_logs.extend_from_slice(&out.stdout);
    combined_logs.extend_from_slice(&out.stderr);

    let exit_code = status.and_then(|s| s.code());
    let report = analyze_bytes(&combined_logs, &AnalyzeOptions {
        source: LogSource::Docker,
        command: Some("docker run (sandbox)".into()),
        exit_code,
        ..Default::default()
    });

    Ok(SandboxOutcome {
        passed: exit_code == Some(0),
        exit_code,
        duration_ms: started.elapsed().as_millis() as u64,
        log_report: Some(report),
    })
}