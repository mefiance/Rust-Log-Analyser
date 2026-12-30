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

    #[cfg(windows)]
    let cmd_args = [
        "--no-prompt",
        "cmd",
        "/C",
        "echo E1212 06:00:00.123456 1 pod.go:1] CrashLoopBackOff&& exit 1",
    ];
    #[cfg(not(windows))]
    let cmd_args = [
        "--no-prompt",
        "sh",
        "-c",
        "printf 'E1212 06:00:00.123456 1 pod.go:1] CrashLoopBackOff\\n'; exit 1",
    ];

    let output = Command::new(bin_path())
        .args(["-o"])
        .arg(&out_json)
        .args(cmd_args)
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

#[test]
fn utf16le_powershell_log_file_is_analyzed() {
    let dir = unique_temp_dir("utf16le");
    let log_file = dir.join("docker-pwsh.log");
    let text = "api-1  | 2026-12-20T10:00:00Z ERROR bind: address already in use\r\n";
    let mut bytes = vec![0xFFu8, 0xFEu8];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(&log_file, &bytes).expect("write utf16le log");

    let output = Command::new(bin_path())
        .args(["--no-color", "--no-prompt"])
        .arg(&log_file)
        .output()
        .expect("run utf16le analysis");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[docker]"));
    assert!(stdout.contains("Host port already allocated"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn terraform_stdin_plan_and_lock_exports_analytics_json() {
    let dir = unique_temp_dir("tf-stdin");
    let out_json = dir.join("tf.json");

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
                "Terraform v1.9.8\n\
                 Note: Objects have changed outside of Terraform\n\
                   # aws_instance.web must be replaced\n\
                 Plan: 1 to add, 0 to change, 1 to destroy.\n\
                 │ Error: Error acquiring the state lock\n\
                 │   ID:        a1b2c3d4-e5f6-7890-abcd-ef1234567890\n"
                    .as_bytes(),
            )
            .expect("write terraform stdin");
    }

    let output = child.wait_with_output().expect("wait rla");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[terraform]"));
    assert!(stdout.contains("Terraform Analytics:"));
    assert!(stdout.contains("Terraform state lock could not be acquired"));

    let parsed: LogReport =
        serde_json::from_str(&fs::read_to_string(&out_json).expect("read tf json"))
            .expect("valid LogReport JSON");
    assert_eq!(parsed.source, LogSource::Terraform);
    assert_eq!(parsed.health, HealthStatus::Broken);
    assert_eq!(parsed.findings[0].id, "tf_state_lock");
    let tf = parsed.terraform.expect("terraform analytics present");
    assert_eq!(tf.version.as_deref(), Some("1.9.8"));
    assert!(tf.drift_detected);
    assert_eq!(
        tf.state_lock_id.as_deref(),
        Some("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
    );
    assert_eq!(tf.changes.to_replace, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn terraform_json_log_file_extracts_analytics() {
    let dir = unique_temp_dir("tf-json-file");
    let log_file = dir.join("terraform-apply.log");
    fs::write(
        &log_file,
        concat!(
            r#"{"@level":"info","@message":"Terraform 1.9.8","@module":"terraform.ui","terraform":"1.9.8","type":"version"}"#,
            "\n",
            r#"{"@level":"info","@message":"aws_vpc.main: Creation complete after 45s","@module":"terraform.ui","hook":{"resource":{"addr":"aws_vpc.main"},"action":"create","elapsed_seconds":45},"type":"apply_complete"}"#,
            "\n",
            r#"{"@level":"info","@message":"Apply complete! Resources: 1 added, 0 changed, 0 destroyed.","@module":"terraform.ui","changes":{"add":1,"change":0,"remove":0,"import":0,"operation":"apply"},"type":"change_summary"}"#,
            "\n"
        ),
    )
    .expect("write terraform json log");

    let out_json = dir.join("report.json");
    let output = Command::new(bin_path())
        .args(["--no-color", "--no-prompt", "-o"])
        .arg(&out_json)
        .arg(&log_file)
        .output()
        .expect("run terraform file analysis");

    assert!(output.status.success());
    let parsed: LogReport =
        serde_json::from_str(&fs::read_to_string(&out_json).expect("read report json"))
            .expect("valid LogReport JSON");
    assert_eq!(parsed.source, LogSource::Terraform);
    assert_eq!(parsed.health, HealthStatus::Healthy);
    let tf = parsed.terraform.expect("terraform analytics present");
    assert_eq!(tf.changes.added, 1);
    assert_eq!(tf.slowest_resources[0].address, "aws_vpc.main");
    assert_eq!(tf.slowest_resources[0].duration_secs, 45);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn helm_stdin_upgrade_and_atomic_rollback_exports_analytics_json() {
    let dir = unique_temp_dir("helm-stdin");
    let out_json = dir.join("helm.json");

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
                "Error: UPGRADE FAILED: template: api/templates/ingress.yaml:18:24: nil pointer evaluating interface {}.secret\n\
                 Error: release api failed, and has been rolled back due to atomic being set\n\
                 NAME: api\n\
                 NAMESPACE: prod\n\
                 REVISION: 9\n"
                    .as_bytes(),
            )
            .expect("write helm stdin");
    }

    let output = child.wait_with_output().expect("wait rla");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[helm]"));
    assert!(stdout.contains("Helm Analytics:"));
    assert!(stdout.contains("Helm release failed and was automatically rolled back"));

    let parsed: LogReport =
        serde_json::from_str(&fs::read_to_string(&out_json).expect("read helm json"))
            .expect("valid LogReport JSON");
    assert_eq!(parsed.source, LogSource::Helm);
    assert_eq!(parsed.health, HealthStatus::Broken);
    let helm = parsed.helm.expect("helm analytics present");
    assert!(helm.atomic_rollback);
    assert_eq!(helm.release.as_deref(), Some("api"));
    assert_eq!(helm.namespace.as_deref(), Some("prod"));
    assert_eq!(helm.revision, Some(9));
    assert_eq!(
        helm.failed_templates,
        vec!["api/templates/ingress.yaml:18:24"]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn helm_debug_log_file_extracts_analytics() {
    let dir = unique_temp_dir("helm-file");
    let log_file = dir.join("helm-upgrade.log");
    fs::write(
        &log_file,
        concat!(
            "upgrade.go:144: [debug] Original chart version: \"3.2.0\"\n",
            "client.go:142: [debug] creating 4 resource(s)\n",
            "client.go:298: [debug] Patch Deployment \"web\" in namespace default\n",
            "Release \"web\" has been upgraded. Happy Helming!\n",
            "NAME: web\n",
            "NAMESPACE: default\n",
            "STATUS: deployed\n",
            "REVISION: 12\n"
        ),
    )
    .expect("write helm log");

    let out_json = dir.join("report.json");
    let output = Command::new(bin_path())
        .args(["--no-color", "--no-prompt", "-o"])
        .arg(&out_json)
        .arg(&log_file)
        .output()
        .expect("run helm file analysis");

    assert!(output.status.success());
    let parsed: LogReport =
        serde_json::from_str(&fs::read_to_string(&out_json).expect("read report json"))
            .expect("valid LogReport JSON");
    assert_eq!(parsed.source, LogSource::Helm);
    assert_eq!(parsed.health, HealthStatus::Healthy);
    let helm = parsed.helm.expect("helm analytics present");
    assert_eq!(helm.chart_version.as_deref(), Some("3.2.0"));
    assert_eq!(helm.resources_created, 4);
    assert_eq!(helm.resources_updated, 1);
    assert_eq!(helm.revision, Some(12));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_subcommand_generates_shell_wrappers_for_zsh_and_powershell() {
    let zsh = Command::new(bin_path())
        .args(["init", "zsh", "--all"])
        .output()
        .expect("run rla init zsh --all");
    assert!(zsh.status.success());
    let zsh_out = String::from_utf8_lossy(&zsh.stdout);
    assert!(zsh_out.contains("RLA_BYPASS"));
    assert!(zsh_out.contains("docker()"));
    assert!(zsh_out.contains("helm()"));

    let ps = Command::new(bin_path())
        .args(["init", "powershell", "--all"])
        .output()
        .expect("run rla init powershell --all");
    assert!(ps.status.success());
    let ps_out = String::from_utf8_lossy(&ps.stdout);
    assert!(ps_out.contains("function kubectl"));
    assert!(ps_out.contains("IsOutputRedirected"));
}

#[test]
fn config_file_overrides_defaults_via_rla_config_path() {
    let dir = unique_temp_dir("config");
    let cfg_file = dir.join("config.toml");
    fs::write(
        &cfg_file,
        "mode = \"auto\"\nmax_events = 1\nthreads = 2\nauto_wrap = [\"docker\"]\n",
    )
    .expect("write config.toml");

    let cfg_out = Command::new(bin_path())
        .env("RLA_CONFIG_PATH", &cfg_file)
        .arg("config")
        .output()
        .expect("run rla config");
    assert!(cfg_out.status.success());
    let cfg_stdout = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(cfg_stdout.contains("mode = \"auto\""));
    assert!(cfg_stdout.contains("max_events = 1"));
    assert!(cfg_stdout.contains("auto_wrap = [\"docker\"]"));

    let init_out = Command::new(bin_path())
        .env("RLA_CONFIG_PATH", &cfg_file)
        .args(["init", "zsh"])
        .output()
        .expect("run rla init zsh");
    assert!(init_out.status.success());
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(init_stdout.contains("docker()"));
    assert!(!init_stdout.contains("kubectl()"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ci_mode_writes_github_step_summary_and_exits_3_on_broken_logs() {
    let dir = unique_temp_dir("ci-broken");
    let summary_path = dir.join("step_summary.md");
    fs::write(&summary_path, "## Existing Summary\n").expect("seed step summary");

    let mut child = Command::new(bin_path())
        .env("GITHUB_STEP_SUMMARY", &summary_path)
        .arg("--ci")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla --ci");

    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        stdin
            .write_all(b"api-1  | 2026-12-12T06:00:00Z ERROR bind: address already in use\n")
            .expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait rla --ci");
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("\x1b["));

    let summary = fs::read_to_string(&summary_path).expect("read step summary");
    assert!(summary.starts_with("## Existing Summary\n\n### RLA Report"));
    assert!(summary.contains("Host port already allocated"));
    assert!(summary.contains("<details>"));
    assert!(summary.contains("FAILED (exit 3)"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ci_mode_exits_0_on_healthy_logs_and_writes_summary() {
    let dir = unique_temp_dir("ci-healthy");
    let summary_path = dir.join("step_summary.md");

    let mut child = Command::new(bin_path())
        .env("GITHUB_STEP_SUMMARY", &summary_path)
        .arg("--ci")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla --ci healthy");

    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        stdin
            .write_all(b"api-1  | 2026-12-12T06:00:00Z INFO server listening on 0.0.0.0:8080\n")
            .expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait rla --ci healthy");
    assert_eq!(output.status.code(), Some(0));

    let summary = fs::read_to_string(&summary_path).expect("read step summary");
    assert!(summary.contains("#### Summary: Logs look healthy"));
    assert!(summary.contains("PASSED"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fail_on_warning_returns_4_and_fail_on_never_returns_0() {
    let dir = unique_temp_dir("fail-on");
    let summary_path = dir.join("summary.md");
    let warn_log = b"api-1  | 2026-12-12T06:00:00Z WARN retrying upstream request\n";

    let mut warn_child = Command::new(bin_path())
        .args(["--no-color", "--no-prompt", "--fail-on", "warning"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla warn");
    warn_child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(warn_log)
        .expect("write warn log");
    let warn_output = warn_child.wait_with_output().expect("wait rla warn");
    assert_eq!(warn_output.status.code(), Some(4));

    let mut err_child = Command::new(bin_path())
        .args(["--no-color", "--no-prompt", "--fail-on", "error"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla err");
    err_child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(warn_log)
        .expect("write warn log");
    let err_output = err_child.wait_with_output().expect("wait rla err");
    assert_eq!(err_output.status.code(), Some(0));

    let mut never_child = Command::new(bin_path())
        .env("GITHUB_STEP_SUMMARY", &summary_path)
        .args(["--ci", "--fail-on", "never"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla never");
    never_child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(b"api-1  | 2026-12-12T06:00:00Z ERROR bind: address already in use\n")
        .expect("write broken log");
    let never_output = never_child.wait_with_output().expect("wait rla never");
    assert_eq!(never_output.status.code(), Some(0));
    let summary = fs::read_to_string(&summary_path).expect("read summary");
    assert!(summary.contains("Host port already allocated"));
    assert!(summary.contains("PASSED"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn summary_out_and_format_markdown_work_without_github_env() {
    let dir = unique_temp_dir("summary-out");
    let summary_path = dir.join("nested").join("report.md");

    let mut child = Command::new(bin_path())
        .env_remove("GITHUB_STEP_SUMMARY")
        .args(["--format", "markdown", "--summary-out"])
        .arg(&summary_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla markdown");
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(b"api-1  | 2026-12-12T06:00:00Z ERROR bind: address already in use\n")
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait rla markdown");
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let file_md = fs::read_to_string(&summary_path).expect("read summary file");
    assert!(stdout.contains("### RLA Report — `docker` (**BROKEN**)"));
    assert_eq!(stdout, file_md);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn broken_pipe_exits_cleanly_without_error() {
    let mut payload = String::new();
    for idx in 0..20 {
        payload.push_str(&format!(
            "svc-{idx} | 2026-12-12T06:00:{:02}Z ERROR unexpected failure code-{idx} {}\n",
            idx % 60,
            "x".repeat(120)
        ));
    }

    let mut child = Command::new(bin_path())
        .args(["--no-color", "--no-prompt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rla broken pipe");

    drop(child.stdout.take());
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(payload.as_bytes())
        .expect("write payload");

    let output = child.wait_with_output().expect("wait rla broken pipe");
    assert!(
        output.status.success(),
        "status: {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
}
