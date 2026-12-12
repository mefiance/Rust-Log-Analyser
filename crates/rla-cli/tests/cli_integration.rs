use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use rla_core::{HealthStatus, LogReport, LogSource};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_rla")
}

fn unique_temp_dir(name: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rla-int-{name}-{stamp}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn piped_stdin_exports_valid_json_report() {
    let dir = unique_temp_dir("stdin");
    let out_json = dir.join("nested").join("report.json");

    let mut child = Command::new(bin_path())
        .args(["--no-color", "--no-prompt", "-o"])
        .arg(&out_json)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla");

    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        stdin
            .write_all(
                b"api-1  | 2026-12-12T06:00:00Z ERROR bind: address already in use\n\
                  db-1   | 2026-12-12T06:00:01Z INFO database system is ready to accept connections\n",
            )
            .expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait rla");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Host port already allocated"));
    assert!(stdout.contains("Saved JSON report to"));

    let raw_json = fs::read_to_string(&out_json).expect("read json output");
    let parsed: LogReport = serde_json::from_str(&raw_json).expect("valid LogReport JSON");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.source, LogSource::Docker);
    assert_eq!(parsed.health, HealthStatus::Broken);
    assert_eq!(parsed.findings[0].id, "docker_port_in_use");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrapped_command_passes_trailing_flags_through_untouched() {
    let dir = unique_temp_dir("cmd");
    let out_json = dir.join("cmd.json");

    let output = Command::new(bin_path())
        .args(["-o"])
        .arg(&out_json)
        .args([
            "--no-prompt",
            "sh",
            "-c",
            "printf 'E1212 06:00:00.123456 1 pod.go:1] CrashLoopBackOff\\n'; exit 1",
        ])
        .output()
        .expect("run wrapped command");

    assert!(output.status.success());
    let parsed: LogReport =
        serde_json::from_str(&fs::read_to_string(&out_json).expect("read json"))
            .expect("valid json");
    assert_eq!(parsed.source, LogSource::K3s);
    assert_eq!(parsed.health, HealthStatus::Broken);
    assert_eq!(parsed.exit_code, Some(1));
    assert_eq!(parsed.findings[0].id, "k3s_crash_loop");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_input_auto_detects_os_logs() {
    let dir = unique_temp_dir("file");
    let log_file = dir.join("syslog");
    fs::write(
        &log_file,
        b"Dec 12 06:00:01 ubuntu systemd[1]: Started OpenBSD Secure Shell server.\n\
          Dec 12 06:00:02 ubuntu systemd[1]: Failed to start nginx.service.\n",
    )
    .expect("write syslog");

    let output = Command::new(bin_path())
        .args(["--no-color", "--no-prompt"])
        .arg(&log_file)
        .output()
        .expect("run file analysis");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[os]"));
    assert!(stdout.contains("systemd unit failed to start or crashed"));

    let _ = fs::remove_dir_all(&dir);
}
