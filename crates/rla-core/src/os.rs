use std::sync::OnceLock;

use crate::rules::{ErrorRule, EventRule, RuleSet, infer_severity_from_text};
use crate::source::{ParsedLine, Severity};

static OS_RULES: OnceLock<RuleSet> = OnceLock::new();

static OS_ERROR_RULES: &[ErrorRule] = &[
    ErrorRule {
        id: "os_oom_killer",
        severity: Severity::Critical,
        title: "Linux kernel Out-of-Memory (OOM) killer invoked",
        explanation: "System RAM and swap were exhausted, forcing the kernel to kill a process.",
        common_fix: "Inspect the killed process in `dmesg -T | grep -i oom`, add memory or swap, or apply cgroup/systemd `MemoryMax` limits.",
        triggers: &[
            "out of memory: killed process",
            "invoked oom-killer",
            "oom-killer",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_disk_full",
        severity: Severity::Critical,
        title: "Filesystem disk space exhausted (ENOSPC)",
        explanation: "A mounted filesystem has no free blocks or inodes remaining.",
        common_fix: "Check `df -h` and `df -i`, clean old logs (`sudo journalctl --vacuum-size=200M`) and `apt clean`, or expand the volume.",
        triggers: &["no space left on device", "enospc"],
        required_all: &[],
    },
    ErrorRule {
        id: "os_filesystem_io_error",
        severity: Severity::Critical,
        title: "Storage I/O error or filesystem remounted read-only",
        explanation: "The kernel detected disk/NVMe read/write errors or corrupted metadata and may have remounted the filesystem read-only.",
        common_fix: "Check SMART health (`sudo smartctl -a /dev/sdX`), inspect `dmesg -T`, back up critical data, and run `fsck` from recovery.",
        triggers: &[
            "remounting filesystem read-only",
            "read-only file system",
            "i/o error",
            "blk_update_request: i/o error",
            "ext4-fs error",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_systemd_unit_failed",
        severity: Severity::Error,
        title: "systemd unit failed to start or crashed",
        explanation: "A managed Linux service entered the `failed` state.",
        common_fix: "Inspect the failing unit with `sudo systemctl status <unit>` and `sudo journalctl -xeu <unit>`.",
        triggers: &[
            "failed to start ",
            "entered failed state",
            "main process exited, code=exited",
            "start request repeated too quickly",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_ssh_auth_failure",
        severity: Severity::Warning,
        title: "SSH / PAM authentication failure",
        explanation: "One or more login attempts failed password or public-key verification.",
        common_fix: "Confirm username/SSH key permissions (`chmod 600 ~/.ssh/authorized_keys`) or review repeated brute-force IPs with `fail2ban` / `ufw`.",
        triggers: &[
            "authentication failure",
            "failed password for",
            "invalid user ",
            "connection closed by authenticating user",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_apt_lock",
        severity: Severity::Warning,
        title: "apt / dpkg lock held by another process",
        explanation: "Another package operation (such as `unattended-upgrades`) currently holds the dpkg/apt lock.",
        common_fix: "Wait for `unattended-upgrades` to finish (`ps aux | grep -E 'apt|dpkg'`) before retrying `apt`.",
        triggers: &[
            "could not get lock",
            "unable to lock directory",
            "waiting for cache lock",
            "dpkg frontend lock",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_apt_broken_deps",
        severity: Severity::Error,
        title: "dpkg / apt package installation or dependency failure",
        explanation: "A package post-install script failed or dependencies are unmet.",
        common_fix: "Run `sudo dpkg --configure -a` followed by `sudo apt-get install -f` and inspect `/var/log/apt/term.log`.",
        triggers: &[
            "unmet dependencies",
            "subprocess installed post-installation script returned error",
            "errors were encountered while processing",
            "dpkg: error processing",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_segfault",
        severity: Severity::Critical,
        title: "Process crashed with segmentation fault",
        explanation: "A user-space binary accessed invalid memory and triggered SIGSEGV.",
        common_fix: "Check which binary crashed (`dmesg -T`), verify shared library compatibility, or inspect coredumps (`coredumpctl`).",
        triggers: &["segfault at ", "general protection fault", "traps: "],
        required_all: &[],
    },
    ErrorRule {
        id: "os_network_link_down",
        severity: Severity::Error,
        title: "Network interface down or DNS resolver failure",
        explanation: "A network link lost carrier or `systemd-resolved` failed upstream DNS queries.",
        common_fix: "Check `ip link`, `netplan` / NetworkManager configuration, and `resolvectl status`.",
        triggers: &[
            "link is not ready",
            "carrier lost",
            "temporary failure in name resolution",
            "no route to host",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_permission_or_apparmor",
        severity: Severity::Error,
        title: "Permission denied / AppArmor / sudo authorization failure",
        explanation: "An operation was blocked by UNIX permissions, sudoers policy, or an AppArmor profile.",
        common_fix: "Check file ACLs/ownership, verify sudoers rules, or inspect AppArmor denials (`aa-status` / `dmesg | grep apparmor`).",
        triggers: &[
            "apparmor=\"denied\"",
            "user not in sudoers",
            "operation not permitted",
            "permission denied",
        ],
        required_all: &[],
    },
    ErrorRule {
        id: "os_too_many_open_files",
        severity: Severity::Error,
        title: "Too many open files (EMFILE / ulimit exhausted)",
        explanation: "A service exceeded its file descriptor limit (`RLIMIT_NOFILE`).",
        common_fix: "Raise `LimitNOFILE=` in the systemd unit override or `/etc/security/limits.conf` and reload systemd.",
        triggers: &["too many open files", "file-max limit"],
        required_all: &[],
    },
];

static OS_EVENT_RULES: &[EventRule] = &[
    EventRule {
        id: "os_cron_session_noise",
        category: "noise",
        summary: "Routine CRON / PAM session housekeeping",
        triggers: &[
            "pam_unix(cron:session)",
            "session opened for user",
            "session closed for user",
            "anacron",
            "systemd-timesyncd",
        ],
        is_noise: true,
    },
    EventRule {
        id: "os_systemd_started",
        category: "service",
        summary: "Systemd service started / reloaded",
        triggers: &["started ", "reloaded ", "reached target ", "listening on "],
        is_noise: false,
    },
    EventRule {
        id: "os_apt_ok",
        category: "packages",
        summary: "Package installed or upgraded",
        triggers: &["status installed ", "setting up ", "unpacking "],
        is_noise: false,
    },
    EventRule {
        id: "os_network_up",
        category: "network",
        summary: "Network link up / lease acquired",
        triggers: &[
            "link becomes ready",
            "gained carrier",
            "dhcp4 ",
            "bound to ",
        ],
        is_noise: false,
    },
];

/// Returns the compiled Linux / Ubuntu OS rule set.
pub fn rules() -> &'static RuleSet {
    OS_RULES.get_or_init(|| RuleSet::compile(OS_ERROR_RULES, OS_EVENT_RULES))
}

/// Parses syslog, journald, dmesg, and apt/dpkg log lines zero-copy.
pub fn parse_line(raw: &str) -> ParsedLine<'_> {
    // dmesg format: `[   12.345678] kernel: ...`
    if raw.starts_with('[')
        && let Some(close) = raw.find("] ")
        && close > 2
        && close < 24
    {
        let ts = raw[1..close].trim();
        let msg = raw[close + 2..].trim_start();
        let (component, message) = split_syslog_proc(msg);
        return ParsedLine {
            timestamp: Some(ts),
            component,
            severity: infer_severity_from_text(message),
            message,
            raw,
        };
    }

    // Standard syslog format: `Dec 12 06:00:01 host proc[123]: message`
    if raw.len() > 16 && looks_like_bsd_syslog(raw) {
        let timestamp = Some(&raw[..15]);
        let after_ts = raw[15..].trim_start();
        // Skip hostname token.
        if let Some(space) = after_ts.find(' ') {
            let after_host = after_ts[space + 1..].trim_start();
            let (component, message) = split_syslog_proc(after_host);
            return ParsedLine {
                timestamp,
                component,
                severity: infer_severity_from_text(message),
                message,
                raw,
            };
        }
    }

    // ISO-8601 journald export: `2026-12-12T06:00:01+02:00 host proc[123]: message`
    if raw.len() > 24
        && raw.as_bytes()[4] == b'-'
        && raw.as_bytes()[10] == b'T'
        && let Some(space) = raw.find(' ')
    {
        let timestamp = Some(&raw[..space]);
        let after_ts = raw[space + 1..].trim_start();
        if let Some(space2) = after_ts.find(' ') {
            let after_host = after_ts[space2 + 1..].trim_start();
            let (component, message) = split_syslog_proc(after_host);
            return ParsedLine {
                timestamp,
                component,
                severity: infer_severity_from_text(message),
                message,
                raw,
            };
        }
    }

    ParsedLine {
        timestamp: None,
        component: None,
        severity: infer_severity_from_text(raw),
        message: raw,
        raw,
    }
}

fn looks_like_bsd_syslog(line: &str) -> bool {
    let b = line.as_bytes();
    b.len() >= 16 && b[3] == b' ' && b[9] == b':' && b[12] == b':'
}

fn split_syslog_proc(s: &str) -> (Option<&str>, &str) {
    if let Some(colon) = s.find(": ") {
        let prefix = &s[..colon];
        if !prefix.is_empty() && prefix.len() <= 48 && !prefix.contains(' ') {
            return (Some(prefix), s[colon + 2..].trim_start());
        }
    }
    (None, s)
}

#[cfg(test)]
mod tests {
    use super::{parse_line, rules};
    use crate::source::Severity;

    #[test]
    fn parses_syslog_and_detects_systemd_failure() {
        let line = "Dec 12 06:00:01 ubuntu-prod systemd[1]: Failed to start nginx.service - A high performance web server.";
        let parsed = parse_line(line);
        assert_eq!(parsed.timestamp, Some("Dec 12 06:00:01"));
        assert_eq!(parsed.component, Some("systemd[1]"));
        assert_eq!(parsed.severity, Severity::Error);

        let rule = rules()
            .match_error(parsed.raw)
            .expect("matches systemd fail");
        assert_eq!(rule.id, "os_systemd_unit_failed");
    }

    #[test]
    fn parses_dmesg_and_matches_oom() {
        let line =
            "[ 1042.881234] kernel: Out of memory: Killed process 2145 (java) total-vm:4194304kB";
        let parsed = parse_line(line);
        assert_eq!(parsed.timestamp, Some("1042.881234"));
        assert_eq!(parsed.component, Some("kernel"));
        assert_eq!(parsed.severity, Severity::Critical);

        let rule = rules().match_error(parsed.raw).expect("matches oom");
        assert_eq!(rule.id, "os_oom_killer");
    }
}
