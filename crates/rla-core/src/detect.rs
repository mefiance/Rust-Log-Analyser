use std::path::Path;

use crate::rules::contains_ascii_ignore_case;
use crate::scan::{for_each_line_fast, strip_ansi_cow};
use crate::source::LogSource;

pub fn detect_from_command(cmd_args: &[String]) -> Option<LogSource> {
    let first = cmd_args.first()?;
    let bin = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first.as_str())
        .to_ascii_lowercase();
    let normalized = bin
        .strip_suffix(".exe")
        .or_else(|| bin.strip_suffix(".cmd"))
        .or_else(|| bin.strip_suffix(".bat"))
        .unwrap_or(bin.as_str());

    match normalized {
        "docker" | "docker-compose" | "podman" | "podman-compose" => Some(LogSource::Docker),
        "k3s" | "kubectl" | "crictl" | "k9s" => Some(LogSource::K3s),
        "helm" | "helmfile" => Some(LogSource::Helm),
        "git" => Some(LogSource::Git),
        "terraform" | "tofu" | "terragrunt" | "tf" => Some(LogSource::Terraform),
        "journalctl" => {
            let mentions_k3s = cmd_args
                .iter()
                .any(|arg| contains_ascii_ignore_case(arg.as_bytes(), b"k3s"));
            if mentions_k3s {
                Some(LogSource::K3s)
            } else {
                Some(LogSource::Os)
            }
        }
        "powershell" | "pwsh" => {
            let mentions_event_log = cmd_args.iter().any(|arg| {
                let bytes = arg.as_bytes();
                contains_ascii_ignore_case(bytes, b"get-winevent")
                    || contains_ascii_ignore_case(bytes, b"get-eventlog")
            });
            if mentions_event_log {
                Some(LogSource::Os)
            } else {
                None
            }
        }
        "dmesg" | "apt" | "apt-get" | "dpkg" | "systemctl" | "service" | "ufw" | "wevtutil" => {
            Some(LogSource::Os)
        }
        _ => None,
    }
}

pub fn detect_from_path(path: &Path) -> Option<LogSource> {
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if lower.contains("terraform")
        || lower.contains("tofu")
        || lower.contains("terragrunt")
        || lower.ends_with("tf.log")
        || lower.ends_with(".tfplan.log")
        || lower.ends_with("tf-plan.log")
        || lower.ends_with("tf-apply.log")
    {
        return Some(LogSource::Terraform);
    }
    if lower.contains("helm") || lower.contains("helmfile") {
        return Some(LogSource::Helm);
    }
    if lower.contains("k3s") || lower.contains("kubelet") || lower.contains("containerd") {
        return Some(LogSource::K3s);
    }
    if lower.contains("docker") || lower.contains("compose") {
        return Some(LogSource::Docker);
    }
    if lower.contains("syslog")
        || lower.contains("kern.log")
        || lower.contains("auth.log")
        || lower.contains("dpkg.log")
        || lower.contains("apt/")
        || lower.contains("journal")
        || lower.contains("dmesg")
        || lower.contains("eventlog")
        || lower.contains("windowsupdate")
        || lower.ends_with("cbs.log")
        || lower.ends_with("setupact.log")
    {
        return Some(LogSource::Os);
    }
    if lower.contains(".git") || lower.ends_with("git.log") {
        return Some(LogSource::Git);
    }
    None
}

pub fn detect_from_content(data: &[u8]) -> LogSource {
    let sample_limit = data.len().min(32 * 1024);
    let sample = &data[..sample_limit];

    let mut docker_score = 0u32;
    let mut k3s_score = 0u32;
    let mut os_score = 0u32;
    let mut git_score = 0u32;
    let mut terraform_score = 0u32;
    let mut helm_score = 0u32;
    let mut seen_lines = 0usize;

    for_each_line_fast(sample, |line| {
        if seen_lines >= 64 {
            return;
        }
        let clean = strip_ansi_cow(line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            return;
        }
        seen_lines += 1;
        let b = trimmed.as_bytes();

        if trimmed == "╷"
            || trimmed == "╵"
            || trimmed.starts_with("│ Error:")
            || trimmed.starts_with("│ Warning:")
        {
            terraform_score += 5;
        }
        if contains_ascii_ignore_case(b, b"terraform")
            || contains_ascii_ignore_case(b, b"opentofu")
            || contains_ascii_ignore_case(b, b"terraform-provider-")
            || trimmed.contains("\"@module\":\"terraform.ui\"")
            || trimmed.contains("\"@module\": \"terraform.ui\"")
            || (trimmed.starts_with("Plan: ") && trimmed.contains(" to add"))
            || trimmed.starts_with("Apply complete! Resources:")
            || trimmed.starts_with("Destroy complete! Resources:")
            || trimmed.contains("Refreshing state...")
            || trimmed.contains("Creation complete after")
            || trimmed.contains("Modifications complete after")
            || trimmed.contains("Destruction complete after")
            || trimmed.contains("will be created")
            || trimmed.contains("will be destroyed")
            || trimmed.contains("will be updated in-place")
            || trimmed.contains("must be replaced")
            || contains_ascii_ignore_case(b, b"error acquiring the state lock")
        {
            terraform_score += 4;
        }

        if trimmed.contains("  | ") || trimmed.contains(" | ") {
            docker_score += 3;
        }
        if contains_ascii_ignore_case(b, b"docker")
            || contains_ascii_ignore_case(b, b"compose")
            || contains_ascii_ignore_case(b, b"manifest unknown")
            || contains_ascii_ignore_case(b, b"pull access denied")
        {
            docker_score += 3;
        }

        if contains_ascii_ignore_case(b, b"error: installation failed:")
            || contains_ascii_ignore_case(b, b"error: upgrade failed:")
            || contains_ascii_ignore_case(b, b"error: rollback failed:")
            || contains_ascii_ignore_case(b, b"error: uninstall failed:")
            || contains_ascii_ignore_case(b, b"happy helming!")
            || contains_ascii_ignore_case(b, b"chart(s) linted")
            || contains_ascii_ignore_case(b, b"yaml parse error on ")
            || contains_ascii_ignore_case(b, b"sh.helm.release.v1.")
            || contains_ascii_ignore_case(b, b"has been rolled back due to atomic being set")
            || contains_ascii_ignore_case(b, b"does not exist. installing it now")
            || contains_ascii_ignore_case(b, b"has been upgraded")
            || contains_ascii_ignore_case(b, b"upgrading release=")
            || contains_ascii_ignore_case(b, b"comparing release=")
            || contains_ascii_ignore_case(b, b"syncing release=")
            || (trimmed.contains(".go:") && trimmed.contains(": [debug] "))
            || trimmed.starts_with("STATUS: deployed")
            || trimmed.starts_with("STATUS: pending-")
            || trimmed.starts_with("REVISION: ")
        {
            helm_score += 4;
        }

        if looks_like_klog_prefix(trimmed) {
            k3s_score += 4;
        }
        if contains_ascii_ignore_case(b, b"k3s")
            || contains_ascii_ignore_case(b, b"kubelet")
            || contains_ascii_ignore_case(b, b"crashloopbackoff")
            || contains_ascii_ignore_case(b, b"imagepullbackoff")
            || contains_ascii_ignore_case(b, b"failedscheduling")
            || contains_ascii_ignore_case(b, b"apiserver")
            || contains_ascii_ignore_case(b, b"containerd")
        {
            k3s_score += 4;
        }

        if is_git_commit_header(trimmed)
            || is_git_oneline(trimmed)
            || trimmed.starts_with("Author:")
            || trimmed.starts_with("Date:")
            || trimmed.starts_with("CONFLICT (")
            || contains_ascii_ignore_case(b, b"not a git repository")
            || contains_ascii_ignore_case(b, b"non-fast-forward")
        {
            git_score += 4;
        }

        if looks_like_syslog_prefix(trimmed) || looks_like_dmesg_prefix(trimmed) {
            os_score += 3;
        }
        if contains_ascii_ignore_case(b, b"systemd[")
            || contains_ascii_ignore_case(b, b"sshd[")
            || contains_ascii_ignore_case(b, b"kernel:")
            || contains_ascii_ignore_case(b, b"oom-killer")
            || contains_ascii_ignore_case(b, b"dpkg")
            || contains_ascii_ignore_case(b, b"apt-get")
            || contains_ascii_ignore_case(b, b"ubuntu")
        {
            os_score += 3;
        }
    });

    let max_score = docker_score
        .max(k3s_score)
        .max(os_score)
        .max(git_score)
        .max(terraform_score)
        .max(helm_score);
    if max_score < 3 {
        return LogSource::Generic;
    }
    if helm_score == max_score {
        LogSource::Helm
    } else if k3s_score == max_score {
        LogSource::K3s
    } else if terraform_score == max_score {
        LogSource::Terraform
    } else if docker_score == max_score {
        LogSource::Docker
    } else if git_score == max_score {
        LogSource::Git
    } else {
        LogSource::Os
    }
}

fn looks_like_klog_prefix(line: &str) -> bool {
    let b = line.as_bytes();
    b.len() > 20
        && matches!(b[0], b'I' | b'W' | b'E' | b'F')
        && b[1..5].iter().all(u8::is_ascii_digit)
        && b[5] == b' '
        && b[6..8].iter().all(u8::is_ascii_digit)
        && b[8] == b':'
}

fn looks_like_syslog_prefix(line: &str) -> bool {
    let b = line.as_bytes();
    if b.len() < 16 {
        return false;
    }
    let months = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    months.iter().any(|m| &b[..3] == *m) && b[3] == b' ' && b[9] == b':' && b[12] == b':'
}

fn looks_like_dmesg_prefix(line: &str) -> bool {
    let b = line.as_bytes();
    if !b.starts_with(b"[") {
        return false;
    }
    let Some(close) = b.iter().position(|&c| c == b']') else {
        return false;
    };
    close > 2
        && close < 20
        && b[1..close]
            .iter()
            .all(|&c| c.is_ascii_digit() || c == b' ' || c == b'.')
}

fn is_git_commit_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("commit ") else {
        return false;
    };
    let hash = rest.split_whitespace().next().unwrap_or("");
    hash.len() >= 7 && hash.len() <= 40 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_git_oneline(line: &str) -> bool {
    let mut parts = line.splitn(2, ' ');
    let Some(hash) = parts.next() else {
        return false;
    };
    let Some(subject) = parts.next() else {
        return false;
    };
    !subject.is_empty()
        && (7..=40).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{detect_from_command, detect_from_content, detect_from_path};
    use crate::source::LogSource;

    #[test]
    fn command_detection_maps_expected_tools() {
        assert_eq!(
            detect_from_command(&["docker".into(), "compose".into(), "logs".into()]),
            Some(LogSource::Docker)
        );
        assert_eq!(
            detect_from_command(&["kubectl".into(), "logs".into(), "api".into()]),
            Some(LogSource::K3s)
        );
        assert_eq!(
            detect_from_command(&["journalctl".into(), "-u".into(), "k3s".into()]),
            Some(LogSource::K3s)
        );
        assert_eq!(
            detect_from_command(&["journalctl".into(), "-n".into(), "50".into()]),
            Some(LogSource::Os)
        );
        assert_eq!(
            detect_from_command(&["git".into(), "log".into(), "-n".into(), "10".into()]),
            Some(LogSource::Git)
        );
    }

    #[test]
    fn path_detection_recognizes_common_logs() {
        assert_eq!(
            detect_from_path(Path::new("/var/log/syslog")),
            Some(LogSource::Os)
        );
        assert_eq!(
            detect_from_path(Path::new("/var/log/k3s.log")),
            Some(LogSource::K3s)
        );
        assert_eq!(
            detect_from_path(Path::new("docker-compose.log")),
            Some(LogSource::Docker)
        );
    }

    #[test]
    fn content_detection_distinguishes_domains() {
        let docker = b"api-1  | 2026-01-01T10:00:00Z INFO server listening\n";
        assert_eq!(detect_from_content(docker), LogSource::Docker);

        let k3s = b"E1212 06:00:00.123456 1 pod_workers.go:999] Back-off restarting failed container CrashLoopBackOff\n";
        assert_eq!(detect_from_content(k3s), LogSource::K3s);

        let os = b"Dec 12 06:00:01 ubuntu systemd[1]: Failed to start nginx.service.\n";
        assert_eq!(detect_from_content(os), LogSource::Os);

        let git = b"commit 9f8e7d6c5b4a32109876543210fedcba98765432\nAuthor: Dev <dev@example.com>\nDate: Mon Dec 12 2026\n\n    fix: build\n";
        assert_eq!(detect_from_content(git), LogSource::Git);
    }

    #[test]
    fn windows_commands_and_backslash_paths_are_detected() {
        assert_eq!(
            detect_from_command(&[
                r"C:\Program Files\Docker\Docker\resources\bin\docker.exe".into(),
                "compose".into(),
                "logs".into(),
            ]),
            Some(LogSource::Docker)
        );
        assert_eq!(
            detect_from_command(&["docker-compose.cmd".into(), "logs".into()]),
            Some(LogSource::Docker)
        );
        assert_eq!(
            detect_from_command(&["kubectl.exe".into(), "logs".into(), "web".into()]),
            Some(LogSource::K3s)
        );
        assert_eq!(
            detect_from_command(&["git.exe".into(), "status".into()]),
            Some(LogSource::Git)
        );
        assert_eq!(
            detect_from_command(&["wevtutil.exe".into(), "qe".into(), "System".into()]),
            Some(LogSource::Os)
        );
        assert_eq!(
            detect_from_command(&[
                "powershell.exe".into(),
                "-Command".into(),
                "Get-WinEvent -LogName System".into(),
            ]),
            Some(LogSource::Os)
        );
        assert_eq!(
            detect_from_path(Path::new(r"C:\logs\apt\term.log")),
            Some(LogSource::Os)
        );
        assert_eq!(
            detect_from_path(Path::new(r"C:\Windows\Logs\CBS\CBS.log")),
            Some(LogSource::Os)
        );
    }

    #[test]
    fn terraform_commands_paths_and_content_are_detected() {
        assert_eq!(
            detect_from_command(&["terraform".into(), "plan".into()]),
            Some(LogSource::Terraform)
        );
        assert_eq!(
            detect_from_command(&["terraform.exe".into(), "apply".into()]),
            Some(LogSource::Terraform)
        );
        assert_eq!(
            detect_from_command(&["tofu".into(), "plan".into()]),
            Some(LogSource::Terraform)
        );
        assert_eq!(
            detect_from_command(&["terragrunt".into(), "run-all".into(), "plan".into()]),
            Some(LogSource::Terraform)
        );
        assert_eq!(
            detect_from_path(Path::new("/tmp/prod.tfplan.log")),
            Some(LogSource::Terraform)
        );
        assert_eq!(
            detect_from_path(Path::new(r"C:\logs\terraform-apply.log")),
            Some(LogSource::Terraform)
        );

        let cli =
            b"  # aws_instance.web will be created\nPlan: 1 to add, 0 to change, 0 to destroy.\n";
        assert_eq!(detect_from_content(cli), LogSource::Terraform);

        let ansi = b"\x1b[31m\xe2\x94\x82 Error: Error acquiring the state lock\x1b[0m\n";
        assert_eq!(detect_from_content(ansi), LogSource::Terraform);

        let json = br#"{"@level":"info","@message":"Terraform 1.9.8","@module":"terraform.ui","type":"version"}"#;
        assert_eq!(detect_from_content(json), LogSource::Terraform);
    }

    #[test]
    fn helm_commands_paths_and_content_are_detected() {
        assert_eq!(
            detect_from_command(&["helm".into(), "upgrade".into(), "api".into()]),
            Some(LogSource::Helm)
        );
        assert_eq!(
            detect_from_command(&["helm.exe".into(), "lint".into(), ".".into()]),
            Some(LogSource::Helm)
        );
        assert_eq!(
            detect_from_command(&["helmfile".into(), "apply".into()]),
            Some(LogSource::Helm)
        );
        assert_eq!(
            detect_from_path(Path::new("/tmp/helm-upgrade.log")),
            Some(LogSource::Helm)
        );
        assert_eq!(
            detect_from_path(Path::new(r"C:\logs\helmfile-sync.log")),
            Some(LogSource::Helm)
        );

        let upgrade = b"Release \"api\" has been upgraded. Happy Helming!\nSTATUS: deployed\n";
        assert_eq!(detect_from_content(upgrade), LogSource::Helm);

        let debug = b"client.go:142: [debug] creating 3 resource(s)\n";
        assert_eq!(detect_from_content(debug), LogSource::Helm);

        let helmfile = b"Upgrading release=payments, chart=charts/payments, namespace=prod\n";
        assert_eq!(detect_from_content(helmfile), LogSource::Helm);
    }
}
