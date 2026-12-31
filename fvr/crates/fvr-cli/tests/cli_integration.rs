use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fvr_core::ScanSummary;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_fvr")
}

fn unique_temp_dir(name: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fvr-int-{name}-{stamp}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn detects_yaml_dockerfile_hygiene_and_secret_issues() {
    let dir = unique_temp_dir("detect");
    let aws_fake = format!("{}{}", "AKIA", "1234567890ABCDEF");
    fs::write(
        dir.join("Dockerfile"),
        format!(
            "from alpine:3.20\r\ncoppy app /app\r\nENV AWS_ACCESS_KEY_ID={aws_fake}\r\nUSER nobody"
        ),
    )
    .expect("write dockerfile");
    fs::write(
        dir.join("compose.yml"),
        "services:\n  api:\n\timage: nginx:1.27\n    enviroment:\n      A: 1\n      A: 2\n",
    )
    .expect("write compose");

    let output = Command::new(bin_path())
        .arg("--no-color")
        .arg(&dir)
        .output()
        .expect("run fvr");

    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("-->"));
    assert!(stdout.contains("docker_unknown_instruction"));
    assert!(stdout.contains("hygiene_hardcoded_secret"));
    assert!(!stdout.contains("1234567890ABCDEF"));
    assert!(stdout.contains("yaml_tab_indentation"));
    assert!(stdout.contains("yaml_typo_key"));
    assert!(stdout.contains("yaml_duplicate_key"));
    assert!(stdout.contains("hygiene_crlf_line_endings"));
    assert!(stdout.contains("hygiene_missing_eof_newline"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fix_dry_run_does_not_modify_and_fix_repairs_safe_issues() {
    let dir = unique_temp_dir("fix");
    let df = dir.join("Dockerfile");
    let yml = dir.join("docker-compose.yml");
    let df_orig = "from alpine:3.20  \r\ncoppy app /app\r\nUSER nobody";
    let yml_orig = "services:\n  api:\n\timage: nginx:1.27\n    enviroment:\n      FOO: bar";
    fs::write(&df, df_orig).expect("write df");
    fs::write(&yml, yml_orig).expect("write yml");

    let dry = Command::new(bin_path())
        .args(["--no-color", "--fix", "--dry-run"])
        .arg(&dir)
        .output()
        .expect("run dry run");
    assert_eq!(dry.status.code(), Some(3));
    assert_eq!(fs::read_to_string(&df).expect("read df"), df_orig);
    assert_eq!(fs::read_to_string(&yml).expect("read yml"), yml_orig);

    let fixed = Command::new(bin_path())
        .args(["--no-color", "--fix"])
        .arg(&dir)
        .output()
        .expect("run fix");
    assert_eq!(fixed.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&fixed.stdout);
    assert!(stdout.contains("fixed:"));

    assert_eq!(
        fs::read_to_string(&df).expect("read df after"),
        "FROM alpine:3.20\nCOPY app /app\nUSER nobody\n"
    );
    assert_eq!(
        fs::read_to_string(&yml).expect("read yml after"),
        "services:\n  api:\n    image: nginx:1.27\n    environment:\n      FOO: bar\n"
    );

    let recheck = Command::new(bin_path())
        .args(["--no-color"])
        .arg(&dir)
        .output()
        .expect("run recheck");
    assert_eq!(recheck.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fail_on_warning_and_json_format_work() {
    let dir = unique_temp_dir("warn-json");
    let df = dir.join("Dockerfile");
    fs::write(&df, "FROM ubuntu:latest\nRUN echo ok\n").expect("write df");

    let default_run = Command::new(bin_path())
        .args(["--no-color"])
        .arg(&df)
        .output()
        .expect("run default");
    assert_eq!(default_run.status.code(), Some(0));

    let warn_run = Command::new(bin_path())
        .args(["--no-color", "--fail-on", "warning"])
        .arg(&df)
        .output()
        .expect("run warn");
    assert_eq!(warn_run.status.code(), Some(4));

    let json_run = Command::new(bin_path())
        .args(["--format", "json"])
        .arg(&df)
        .output()
        .expect("run json");
    assert_eq!(json_run.status.code(), Some(0));
    let summary: ScanSummary = serde_json::from_slice(&json_run.stdout).expect("valid json");
    assert_eq!(summary.schema_version, 1);
    assert_eq!(summary.files_scanned, 1);
    assert_eq!(summary.total_errors, 0);
    assert!(summary.total_warnings >= 2);

    let _ = fs::remove_dir_all(&dir);
}

fn init_temp_git_repo(name: &str) -> std::path::PathBuf {
    let dir = unique_temp_dir(name);
    for args in [
        &["init"][..],
        &["config", "user.name", "test"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "commit.gpgsign", "false"][..],
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .status()
            .expect("run git setup");
        assert!(status.success(), "git {args:?} failed");
    }
    dir
}

#[test]
fn hook_install_status_and_uninstall_preserve_existing_hook() {
    let dir = init_temp_git_repo("hook-lifecycle");
    let hooks_dir = dir.join(".git").join("hooks");
    fs::create_dir_all(&hooks_dir).expect("create hooks dir");
    let hook_path = hooks_dir.join("pre-commit");
    fs::write(&hook_path, "#!/bin/sh\necho custom-check\n").expect("seed hook");

    let install1 = Command::new(bin_path())
        .args(["hook", "install"])
        .current_dir(&dir)
        .output()
        .expect("run hook install");
    assert!(
        install1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&install1.stderr)
    );

    let install2 = Command::new(bin_path())
        .args(["hook", "install"])
        .current_dir(&dir)
        .output()
        .expect("run hook install twice");
    assert!(install2.status.success());

    let content = fs::read_to_string(&hook_path).expect("read hook");
    assert!(content.contains("echo custom-check"));
    assert_eq!(content.matches("# >>> fvr pre-commit hook >>>").count(), 1);

    let status = Command::new(bin_path())
        .args(["hook", "status"])
        .current_dir(&dir)
        .output()
        .expect("run hook status");
    assert!(status.status.success());
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(status_out.contains("fvr_installed = true"));

    let uninstall = Command::new(bin_path())
        .args(["hook", "uninstall"])
        .current_dir(&dir)
        .output()
        .expect("run hook uninstall");
    assert!(uninstall.status.success());

    let after = fs::read_to_string(&hook_path).expect("read hook after uninstall");
    assert!(after.contains("echo custom-check"));
    assert!(!after.contains("# >>> fvr pre-commit hook >>>"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn staged_mode_only_checks_staged_config_files() {
    let dir = init_temp_git_repo("staged");
    let df = dir.join("Dockerfile");
    let yml = dir.join("compose.yml");
    fs::write(&df, "FROM alpine:3.20\nUSER nobody\n").expect("write clean df");
    fs::write(&yml, "services:\n  api:\n\timage: nginx:1.27\n").expect("write broken yml");

    let add_df = Command::new("git")
        .args(["add", "Dockerfile"])
        .current_dir(&dir)
        .status()
        .expect("git add Dockerfile");
    assert!(add_df.success());

    let clean_run = Command::new(bin_path())
        .args(["--no-color", "--staged"])
        .current_dir(&dir)
        .output()
        .expect("run fvr --staged clean");
    assert_eq!(clean_run.status.code(), Some(0));

    let add_yml = Command::new("git")
        .args(["add", "compose.yml"])
        .current_dir(&dir)
        .status()
        .expect("git add compose.yml");
    assert!(add_yml.success());

    let broken_run = Command::new(bin_path())
        .args(["--no-color", "--staged"])
        .current_dir(&dir)
        .output()
        .expect("run fvr --staged broken");
    assert_eq!(broken_run.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&broken_run.stdout).contains("yaml_tab_indentation"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn installed_pre_commit_hook_blocks_broken_commit_and_allows_fixed_commit() {
    let dir = init_temp_git_repo("hook-commit");
    let df = dir.join("Dockerfile");
    fs::write(&df, "from alpine:3.20\ncoppy app /app\nUSER nobody").expect("write broken df");

    let install = Command::new(bin_path())
        .args(["hook", "install", "--no-interactive"])
        .current_dir(&dir)
        .output()
        .expect("install hook");
    assert!(install.status.success());

    let add = Command::new("git")
        .args(["add", "Dockerfile"])
        .current_dir(&dir)
        .status()
        .expect("git add");
    assert!(add.success());

    let blocked = Command::new("git")
        .args(["commit", "-m", "broken"])
        .current_dir(&dir)
        .output()
        .expect("git commit broken");
    assert!(!blocked.status.success());

    let bypass = Command::new("git")
        .env("FVR_SKIP", "1")
        .args(["commit", "-m", "bypass"])
        .current_dir(&dir)
        .output()
        .expect("git commit bypass");
    assert!(
        bypass.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bypass.stderr)
    );

    let fix = Command::new(bin_path())
        .args(["--no-color", "--fix"])
        .arg(&df)
        .current_dir(&dir)
        .output()
        .expect("fix df");
    assert_eq!(fix.status.code(), Some(0));

    let readd = Command::new("git")
        .args(["add", "Dockerfile"])
        .current_dir(&dir)
        .status()
        .expect("git readd");
    assert!(readd.success());

    let fixed_commit = Command::new("git")
        .args(["commit", "-m", "fixed"])
        .current_dir(&dir)
        .output()
        .expect("git commit fixed");
    assert!(
        fixed_commit.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fixed_commit.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}
